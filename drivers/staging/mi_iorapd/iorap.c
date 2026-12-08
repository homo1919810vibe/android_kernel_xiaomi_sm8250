// SPDX-License-Identifier: GPL-2.0
/*
 * Xiaomi launch boost preread interface: /dev/iorap_dev
 *
 * iorapd (/system_ext/bin/iorapd) is started by init.launch_boost.rc.  Its
 * main() does open("/dev/iorap_dev", O_RDWR); when the package manager is
 * about to launch a package it issues an ioctl asking which file ranges
 * should be faulted in first, then calls
 * posix_fadvise(fd, off, len, POSIX_FADV_WILLNEED) itself from a SCHED_FIFO
 * thread.  All I/O therefore stays in userspace; the driver only answers
 * the query.
 *
 * Without this node iorapd dies on open() and init restarts it every five
 * seconds, so launch boost never happens.
 *
 * Protocol
 * --------
 * Recovered from the iorapd binary and from Xiaomi's vendor lb.ko.
 *
 *   Every command is _IOWR('L', nr, 264), nr in 1..19:
 *
 *       0xc1084c01 .. 0xc1084c13
 *
 *   nr 1  LB_GET_PREREAD_SIZE   reports the required buffer size
 *   nr 7  LB_GET_PREREAD_INFO   fills header + inline entry array
 *
 *   (nr 7 is confirmed: iorapd builds exactly 0xc1084c07 around the
 *   "LB_GET_PREREAD_INFO" log message.  nr 1 is inferred from lb.ko's
 *   preread_size handler being the only other sizing entry point.)
 *
 *   The argument block begins with a 0x108 byte header:
 *
 *       struct lb_hdr {
 *               u32  reserved;          +0x000
 *               u32  count;             +0x004  driver -> caller
 *               u32  flags;             +0x008
 *               char package[0xFC];     +0x00C  caller -> driver
 *       };                                      total 0x108 = 264
 *
 *   When the header is followed by an inline entry array, each entry is
 *
 *       struct lb_entry {
 *               u8   pad0[0x10];        +0x000
 *               u64  file_size;         +0x010
 *               u64  offset;            +0x018
 *               char path[0x100];       +0x020
 *               u8   pad1[0x08];        +0x120
 *       };                                      total 0x128
 *
 *   lb.ko's size command computes
 *
 *       total = 0x130 + nr_entries * 0x128
 *
 *   which is this header rounded up to 0x130 plus the entry array.  The
 *   caller allocates that much and passes a pointer to it.
 *
 * What this driver reports
 * ------------------------
 * Xiaomi's lb.ko hooks mm/ to record the pages a launch actually touched and
 * replays them next time ("real_timing").  Reimplementing that here would
 * mean porting a whole PTE collection framework plus two GKI vendor hooks
 * that do not exist on 4.19.
 *
 * This driver implements the static variant that the same vendor driver
 * offers and that iorapd logs as "file_sequential": for the requested
 * package it walks /data/app and reports every file a cold start must fault
 * in -- the APKs, the compiled odex/vdex and the native libraries.  Those
 * are where nearly all of a cold start's major faults come from, and it
 * needs nothing outside ordinary vfs helpers.
 *
 * Failure is harmless: when the package cannot be resolved the driver
 * reports count = 0, iorapd logs "no preread info" and skips the preread
 * for that launch, exactly as it does today.
 */

#define pr_fmt(fmt) "iorap_dev: " fmt

#include <linux/dcache.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/ioctl.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

/* Command range decoded from lb.ko: _IOWR('L', 1..19, 264). */
#define LB_CMD_FIRST		0xc1084c01u
#define LB_CMD_LAST		0xc1084c13u
#define LB_CMD_NR(cmd)		((cmd) & 0xffu)

#define LB_NR_PREREAD_SIZE	1
#define LB_NR_PREREAD_INFO	7

/* Header, 0x108 bytes. */
#define LB_HDR_SIZE		0x108
#define LB_HDR_PKG_OFF		0x00c
#define LB_HDR_PKG_MAX		0x0fc

/* Size field reported by the size command lives past the header. */
#define LB_SIZE_FIELD_OFF	0x110
#define LB_SIZE_WINDOW		0x118

/* Entry, 0x128 bytes. */
#define LB_ENTRY_SIZE		0x128
#define LB_ENTRY_FSIZE_OFF	0x010
#define LB_ENTRY_OFFSET_OFF	0x018
#define LB_ENTRY_PATH_OFF	0x020
#define LB_PATH_MAX		0x100

/* Header rounded up to the start of the entry array. */
#define LB_BUF_BASE		0x130

#define LB_MAX_ENTRIES		64
#define LB_MAX_DIR_NAMES	64

#define LB_APP_ROOT		"/data/app"

struct lb_hdr {
	u32  reserved;
	u32  count;
	u32  flags;
	char package[LB_HDR_PKG_MAX];
} __packed;

struct lb_file {
	char path[LB_PATH_MAX];
	u64  size;
};

struct lb_dev {
	char package[LB_HDR_PKG_MAX + 1];
	struct lb_file *files;
	u32 nr_files;
};

/* ------------------------------------------------------------------ */
/* directory helpers                                                    */
/* ------------------------------------------------------------------ */

struct lb_dirlist {
	struct dir_context ctx;
	char **names;
	u32    max;
	u32    nr;
};

static int lb_filldir(struct dir_context *ctx, const char *name, int namelen,
		      loff_t offset, u64 ino, unsigned int d_type)
{
	struct lb_dirlist *dl = container_of(ctx, struct lb_dirlist, ctx);
	char *copy;

	if (dl->nr >= dl->max)
		return 1;		/* stop iterating */

	copy = kstrndup(name, namelen, GFP_KERNEL);
	if (!copy)
		return 1;

	dl->names[dl->nr++] = copy;
	return 0;
}

static int lb_list_dir(const char *path, char **names, u32 max, u32 *nr_out)
{
	struct lb_dirlist dl = {
		.ctx = {
			.actor = lb_filldir,
			.pos   = 0,
		},
		.names = names,
		.max   = max,
		.nr    = 0,
	};
	struct file *f;
	int ret;

	f = filp_open(path, O_RDONLY | O_DIRECTORY, 0);
	if (IS_ERR(f))
		return PTR_ERR(f);

	ret = iterate_dir(f, &dl.ctx);
	filp_close(f, NULL);

	*nr_out = dl.nr;

	/* Returning 1 is our own "buffer full" stop, not an error. */
	if (ret == 1)
		ret = 0;

	return ret;
}

static void lb_free_names(char **names, u32 nr)
{
	u32 i;

	for (i = 0; i < nr; i++)
		kfree(names[i]);
}

static bool lb_wanted(const char *name)
{
	static const char * const suffix[] = {
		".apk", ".odex", ".vdex", ".art", ".so",
	};
	size_t len = strlen(name);
	int i;

	for (i = 0; i < ARRAY_SIZE(suffix); i++) {
		size_t sl = strlen(suffix[i]);

		if (len > sl && !strcmp(name + len - sl, suffix[i]))
			return true;
	}
	return false;
}

/*
 * vfs_stat() takes a __user path, which is useless here, so go through
 * kern_path() + vfs_getattr() instead.
 */
static u64 lb_size_of(const char *path)
{
	struct kstat st;
	struct path p;
	u64 size = 0;

	if (kern_path(path, LOOKUP_FOLLOW, &p))
		return 0;

	if (!vfs_getattr(&p, &st, STATX_SIZE, 0) && S_ISREG(st.mode))
		size = (u64)st.size;

	path_put(&p);
	return size;
}

static void lb_add_file(struct lb_dev *dev, const char *path)
{
	size_t len = strlen(path);
	u64 size;

	if (dev->nr_files >= LB_MAX_ENTRIES)
		return;
	if (len >= LB_PATH_MAX)
		return;

	size = lb_size_of(path);
	if (!size)
		return;

	strcpy(dev->files[dev->nr_files].path, path);
	dev->files[dev->nr_files].size = size;
	dev->nr_files++;
}

/* Scan one directory and add every wanted regular file to dev. */
static void lb_scan_into(struct lb_dev *dev, const char *dir)
{
	char **names;
	u32 nr = 0;
	u32 i;

	names = kcalloc(LB_MAX_DIR_NAMES, sizeof(char *), GFP_KERNEL);
	if (!names)
		return;

	if (!lb_list_dir(dir, names, LB_MAX_DIR_NAMES, &nr)) {
		for (i = 0; i < nr; i++) {
			char full[320];

			if (!lb_wanted(names[i]))
				continue;
			snprintf(full, sizeof(full), "%s/%s", dir, names[i]);
			lb_add_file(dev, full);
		}
	}

	lb_free_names(names, nr);
	kfree(names);
}

/*
 * Locate /data/app/~~<hash>==/<package>-<hash>/ and collect its files.
 *
 * /data/app holds two levels of indirection:
 *
 *	/data/app/~~0excd1jxWal85AOFYRbjQQ==/com.miui.home-NzFJKiGTE10x2vC9VWWF2Q==/
 *	    base.apk
 *	    split_*.apk
 *	    lib/arm64/<name>.so
 *	    oat/arm64/<name>.odex, <name>.vdex
 *
 * The hash components are not derivable, so both levels are scanned for the
 * "<package>-" prefix that installd uses when it creates the directory.
 */
static void lb_collect(struct lb_dev *dev)
{
	char **tops;
	u32 nr_tops = 0;
	u32 i, j;
	char prefix[LB_HDR_PKG_MAX + 2];

	dev->nr_files = 0;
	if (!dev->package[0])
		return;

	tops = kcalloc(LB_MAX_DIR_NAMES, sizeof(char *), GFP_KERNEL);
	if (!tops)
		return;

	if (lb_list_dir(LB_APP_ROOT, tops, LB_MAX_DIR_NAMES, &nr_tops)) {
		lb_free_names(tops, nr_tops);
		kfree(tops);
		return;
	}

	snprintf(prefix, sizeof(prefix), "%s-", dev->package);

	for (i = 0; i < nr_tops && !dev->nr_files; i++) {
		char stage[256];
		char **subs;
		u32 nr_subs = 0;

		if (strncmp(tops[i], "~~", 2))
			continue;

		snprintf(stage, sizeof(stage), LB_APP_ROOT "/%s", tops[i]);

		subs = kcalloc(LB_MAX_DIR_NAMES, sizeof(char *), GFP_KERNEL);
		if (!subs)
			continue;

		if (lb_list_dir(stage, subs, LB_MAX_DIR_NAMES, &nr_subs)) {
			lb_free_names(subs, nr_subs);
			kfree(subs);
			continue;
		}

		for (j = 0; j < nr_subs && !dev->nr_files; j++) {
			char dir[256];
			char sub[288];

			if (strncmp(subs[j], prefix, strlen(prefix)))
				continue;

			snprintf(dir, sizeof(dir), "%s/%s", stage, subs[j]);

			/* base.apk and split_*.apk */
			lb_scan_into(dev, dir);

			/* native libraries */
			snprintf(sub, sizeof(sub), "%s/lib/arm64", dir);
			lb_scan_into(dev, sub);

			/* ahead-of-time compiled code */
			snprintf(sub, sizeof(sub), "%s/oat/arm64", dir);
			lb_scan_into(dev, sub);
		}

		lb_free_names(subs, nr_subs);
		kfree(subs);
	}

	lb_free_names(tops, nr_tops);
	kfree(tops);

	pr_debug("%s: %u files\n", dev->package, dev->nr_files);
}

/* ------------------------------------------------------------------ */
/* ioctl handlers                                                       */
/* ------------------------------------------------------------------ */

static int lb_read_hdr(struct lb_dev *dev, const void __user *arg,
		       struct lb_hdr *hdr)
{
	if (copy_from_user(hdr, arg, LB_HDR_SIZE))
		return -EFAULT;

	hdr->package[LB_HDR_PKG_MAX - 1] = '\0';

	if (strncmp(dev->package, hdr->package, LB_HDR_PKG_MAX)) {
		strncpy(dev->package, hdr->package, LB_HDR_PKG_MAX);
		dev->package[LB_HDR_PKG_MAX] = '\0';
		lb_collect(dev);
	}

	return 0;
}

static int lb_preread_size(struct lb_dev *dev, void __user *arg)
{
	struct lb_hdr hdr;
	u8 win[LB_SIZE_WINDOW];
	u64 size;
	int ret;

	ret = lb_read_hdr(dev, arg, &hdr);
	if (ret)
		return ret;

	size = LB_BUF_BASE + (u64)dev->nr_files * LB_ENTRY_SIZE;

	memset(win, 0, sizeof(win));
	hdr.count = dev->nr_files;
	hdr.flags = 0;
	hdr.reserved = 0;
	memcpy(win, &hdr, LB_HDR_SIZE);
	memcpy(win + LB_SIZE_FIELD_OFF, &size, sizeof(size));

	if (copy_to_user(arg, win, sizeof(win)))
		return -EFAULT;

	return 0;
}

static int lb_preread_info(struct lb_dev *dev, void __user *arg)
{
	struct lb_hdr hdr;
	size_t total;
	u8 *buf;
	u32 i;
	int ret;

	ret = lb_read_hdr(dev, arg, &hdr);
	if (ret)
		return ret;

	total = LB_BUF_BASE + (size_t)dev->nr_files * LB_ENTRY_SIZE;

	buf = vzalloc(total);
	if (!buf)
		return -ENOMEM;

	hdr.count = dev->nr_files;
	hdr.flags = 0;
	hdr.reserved = 0;
	memcpy(buf, &hdr, LB_HDR_SIZE);

	for (i = 0; i < dev->nr_files; i++) {
		u8 *e = buf + LB_BUF_BASE + (size_t)i * LB_ENTRY_SIZE;
		size_t plen = strlen(dev->files[i].path) + 1;
		u64 offset = 0;

		if (plen > LB_PATH_MAX)
			plen = LB_PATH_MAX;

		memcpy(e + LB_ENTRY_FSIZE_OFF, &dev->files[i].size,
		       sizeof(u64));
		memcpy(e + LB_ENTRY_OFFSET_OFF, &offset, sizeof(u64));
		memcpy(e + LB_ENTRY_PATH_OFF, dev->files[i].path, plen);
	}

	if (copy_to_user(arg, buf, total)) {
		vfree(buf);
		return -EFAULT;
	}

	vfree(buf);
	return 0;
}

static long lb_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct lb_dev *dev = file->private_data;

	if (cmd < LB_CMD_FIRST || cmd > LB_CMD_LAST)
		return -ENOTTY;

	switch (LB_CMD_NR(cmd)) {
	case LB_NR_PREREAD_SIZE:
		return lb_preread_size(dev, (void __user *)arg);

	case LB_NR_PREREAD_INFO:
		return lb_preread_info(dev, (void __user *)arg);

	default:
		/*
		 * The remaining numbers belong to the vendor PTE collector
		 * (snapshot / preread / interrupt / clear).  ENOTTY makes
		 * iorapd treat that engine as absent and fall back to the
		 * sequential path implemented above.
		 */
		return -ENOTTY;
	}
}

/* ------------------------------------------------------------------ */
/* device                                                               */
/* ------------------------------------------------------------------ */

static int lb_open(struct inode *inode, struct file *file)
{
	struct lb_dev *dev;

	dev = kzalloc(sizeof(*dev), GFP_KERNEL);
	if (!dev)
		return -ENOMEM;

	dev->files = kcalloc(LB_MAX_ENTRIES, sizeof(struct lb_file),
			     GFP_KERNEL);
	if (!dev->files) {
		kfree(dev);
		return -ENOMEM;
	}

	file->private_data = dev;
	return 0;
}

static int lb_release(struct inode *inode, struct file *file)
{
	struct lb_dev *dev = file->private_data;

	if (dev) {
		kfree(dev->files);
		kfree(dev);
	}
	file->private_data = NULL;
	return 0;
}

static const struct file_operations lb_fops = {
	.owner		= THIS_MODULE,
	.llseek		= no_llseek,
	.open		= lb_open,
	.release	= lb_release,
	.unlocked_ioctl	= lb_ioctl,
	.compat_ioctl	= lb_ioctl,
};

static struct miscdevice lb_miscdev = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "iorap_dev",
	.fops	= &lb_fops,
	.mode	= 0666,
};

static int __init lb_init(void)
{
	int ret;

	ret = misc_register(&lb_miscdev);
	if (ret) {
		pr_err("failed to register /dev/%s: %d\n",
		       lb_miscdev.name, ret);
		return ret;
	}

	pr_info("registered /dev/%s (minor %d)\n",
		lb_miscdev.name, lb_miscdev.minor);
	return 0;
}
module_init(lb_init);

static void __exit lb_exit(void)
{
	misc_deregister(&lb_miscdev);
}
module_exit(lb_exit);

MODULE_DESCRIPTION("Xiaomi launch boost preread interface");
MODULE_LICENSE("GPL v2");

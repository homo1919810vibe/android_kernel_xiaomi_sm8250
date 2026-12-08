// SPDX-License-Identifier: GPL-2.0
/*
 * mi_iorapd - minimal reimplementation of the Xiaomi launch-boost driver.
 *
 * The ROM's /system_ext/bin/iorapd talks to a vendor driver this kernel does
 * not ship.  Without it iorapd exits immediately, init treats the failed pid
 * write as fatal and the device soft-reboots.
 *
 * ABI recovered from the reconstructed vendor source (lb.h, lb_main.c,
 * lb_cold.c) and corroborated against strings in the shipped lb.ko:
 *
 *   ioctl, all shaped as _IOWR('L', nr, 0x108), base 0xc1084c01:
 *     0xc1084c01  LB_COLLECT_START        arg: struct lb_owner
 *     0xc1084c03  LB_CLEAR                arg: struct lb_owner
 *     0xc1084c05  LB_LAUNCH_FINISH        arg: struct lb_owner
 *     0xc1084c06  LB_LAUNCH_ABORT         arg: struct lb_owner
 *     0xc1084c07  LB_GET_PREREAD_SIZE     arg: struct lb_app_preread_info_size
 *     0xc1084c08  LB_GET_PREREAD_INFO     arg: struct lb_app_preread_info
 *     0xc1084c10  LB_PTE_SNAPSHOT         arg: struct lb_owner
 *     0xc1084c11  LB_PTE_PREREAD          arg: struct lb_owner
 *     0xc1084c13  LB_PTE_INTERRUPT        arg: struct lb_owner
 *     0x80044c14  LB_GET_VERSION          arg: u32
 *
 *   /dev/iorap_dev                read/write, ioctl interface above
 *   /proc/iorap_node/collect      read-only status
 *   /proc/iorap_node/hot_collect  read-only status
 *
 * Limitation: the vendor driver hooks the page-cache tracepoints to record
 * which pages of a file were actually resident, then reports a per-file
 * bitmap.  Those hooks are not available here, so every candidate file is
 * reported as fully collected (all bitmap bits set) and iorapd advises the
 * whole file.  That is whole-file readahead, not page-precise prefetch.
 */

#define pr_fmt(fmt) "mi_iorapd: " fmt

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/miscdevice.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/version.h>
#include <linux/stat.h>
#include <linux/namei.h>
#include <linux/dcache.h>
#include <linux/timekeeping.h>
#include <linux/seq_file.h>
#include <linux/proc_fs.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/limits.h>

/* ------------------------------------------------------------------ */
/* ABI                                                                 */
/* ------------------------------------------------------------------ */

#define LB_IOCTL_BASE		0xc1084c01UL
#define LB_COLLECT_START	(LB_IOCTL_BASE + 0)
#define LB_CLEAR		(LB_IOCTL_BASE + 2)
#define LB_LAUNCH_FINISH	(LB_IOCTL_BASE + 4)
#define LB_LAUNCH_ABORT		(LB_IOCTL_BASE + 5)
#define LB_GET_PREREAD_SIZE	(LB_IOCTL_BASE + 6)
#define LB_GET_PREREAD_INFO	(LB_IOCTL_BASE + 7)
#define LB_PTE_SNAPSHOT		(LB_IOCTL_BASE + 15)
#define LB_PTE_PREREAD		(LB_IOCTL_BASE + 16)
#define LB_PTE_INTERRUPT	(LB_IOCTL_BASE + 18)
#define LB_GET_VERSION		0x80044c14UL
#define LB_VERSION		0x30000

#define LB_PKG_MAX		256
#define LB_PATH_MAX		256
#define LB_MAX_FILES		96
#define LB_MAX_BUF		(8U * 1024U * 1024U)
#define LB_MAX_DIR_DEPTH	3
#define LB_PATHBUF		512

struct lb_owner {
	u32 uid;
	int pid;
	char package_name[LB_PKG_MAX];
};

struct lb_cmd_app_info {
	bool is_real_timing;
	struct lb_owner owner;
} __attribute__((aligned(8)));

struct lb_app_preread_info_size {
	struct lb_cmd_app_info app_info;
	size_t info_size;
} __attribute__((aligned(8)));

struct lb_file_seq_info {
	struct timespec64 mtime;
	unsigned long ino;
	loff_t nr_pages;
	char path[LB_PATH_MAX];
	unsigned int bitmap_longs;
	unsigned long bitmaps[];
};

struct lb_real_timing_preread {
	unsigned int file_nums;
	unsigned int paths_buffer_size;
	unsigned int i_mtimes_buffer_size;
	unsigned int range_nums;
	unsigned int ranges_buffer_size;
};

struct lb_app_preread_info {
	struct lb_cmd_app_info app_info;
	size_t preread_info_buf_size;
	union {
		struct { unsigned int file_num; } file_sequential;
		struct lb_real_timing_preread real_timing;
	} __attribute__((aligned(8)));
};

/* iorapd reads the buffer size straight off the argument */
#define LB_BUF_SIZE_OFF	offsetof(struct lb_app_preread_info, preread_info_buf_size)

/* ------------------------------------------------------------------ */
/* state                                                               */
/* ------------------------------------------------------------------ */

struct lb_file {
	struct list_head list;
	struct timespec64 mtime;
	unsigned long ino;
	loff_t nr_pages;
	unsigned int bitmap_longs;
	char path[LB_PATH_MAX];
};

static DEFINE_MUTEX(lb_lock);
static char lb_pkg[LB_PKG_MAX];
static u32 lb_uid;
static int lb_pid;
static bool lb_have_app;
static LIST_HEAD(lb_files);
static unsigned int lb_nr_files;

/* diagnostics, surfaced through /proc/iorap_node/collect */
static atomic_t lb_size_calls = ATOMIC_INIT(0);
static atomic_t lb_info_calls = ATOMIC_INIT(0);
static atomic_t lb_entries_sent = ATOMIC_INIT(0);
static atomic_t lb_collect_calls = ATOMIC_INIT(0);

/* ------------------------------------------------------------------ */
/* directory walking                                                   */
/* ------------------------------------------------------------------ */

enum lb_kind {
	LB_K_ANY,	/* every regular file */
	LB_K_APK,	/* *.apk */
	LB_K_SO,	/* *.so */
};

struct lb_dir_ctx {
	int (*actor)(struct lb_dir_ctx *c, const char *name, unsigned int type);
	char dir[LB_PATHBUF];
	enum lb_kind kind;
};

struct lb_iter {
	struct dir_context ctx;
	struct lb_dir_ctx *dc;
};

static int lb_add_file(const char *path);

static int lb_actor(struct dir_context *ctx, const char *name, int namelen,
		    loff_t off, u64 ino, unsigned int d_type)
{
	struct lb_iter *it = container_of(ctx, struct lb_iter, ctx);

	return it->dc->actor(it->dc, name, d_type);
}

static int lb_list_dir(struct lb_dir_ctx *dc)
{
	struct lb_iter it;
	struct file *f;
	int ret;

	f = filp_open(dc->dir, O_RDONLY | O_DIRECTORY, 0);
	if (IS_ERR(f))
		return PTR_ERR(f);

	it.dc = dc;
	it.ctx.actor = lb_actor;
	it.ctx.pos = 0;

	ret = iterate_dir(f, &it.ctx);
	fput(f);
	return ret;
}

static bool lb_suffix(const char *n, const char *s)
{
	size_t ln = strlen(n), ls = strlen(s);

	return ln > ls && !strcmp(n + ln - ls, s);
}

static bool lb_wanted(enum lb_kind kind, const char *name)
{
	switch (kind) {
	case LB_K_APK:
		return lb_suffix(name, ".apk");
	case LB_K_SO:
		return lb_suffix(name, ".so");
	default:
		return true;
	}
}

static int lb_actor_add(struct lb_dir_ctx *c, const char *name, unsigned int type)
{
	char path[LB_PATHBUF];

	if (!(type == DT_REG || type == DT_UNKNOWN))
		return 0;
	if (!lb_wanted(c->kind, name))
		return 0;
	snprintf(path, sizeof(path), "%s/%s", c->dir, name);
	lb_add_file(path);
	return 0;
}

/* <pkg>/<sub>/arm64 */
static void lb_scan_arch(const char *parent, const char *sub)
{
	struct lb_dir_ctx dc;
	char dir[LB_PATHBUF];

	snprintf(dir, sizeof(dir), "%s/%s/arm64", parent, sub);
	dc.actor = lb_actor_add;
	dc.kind = LB_K_ANY;
	strscpy(dc.dir, dir, LB_PATHBUF);
	lb_list_dir(&dc);
}

/* <pkg>-<suffix> directory */
static int lb_actor_pkg(struct lb_dir_ctx *c, const char *name, unsigned int type)
{
	char dir[LB_PATHBUF];
	const char *dash;
	size_t plen;

	if (!(type == DT_DIR || type == DT_UNKNOWN))
		return 0;
	dash = strchr(name, '-');
	if (!dash)
		return 0;
	plen = dash - name;
	if (plen != strlen(lb_pkg) || strncmp(name, lb_pkg, plen))
		return 0;

	snprintf(dir, sizeof(dir), "%s/%s", c->dir, name);

	/* base.apk / split_config.*.apk live directly here */
	{
		struct lb_dir_ctx dc;

		dc.actor = lb_actor_add;
		dc.kind = LB_K_APK;
		strscpy(dc.dir, dir, LB_PATHBUF);
		lb_list_dir(&dc);
	}

	/* compiled code and libraries */
	lb_scan_arch(dir, "oat");
	lb_scan_arch(dir, "lib");
	return 0;
}

/* /data/app/~~<hash>==/ */
static int lb_actor_hash(struct lb_dir_ctx *c, const char *name, unsigned int type)
{
	struct lb_dir_ctx dc;

	if (!(type == DT_DIR || type == DT_UNKNOWN))
		return 0;

	dc.actor = lb_actor_pkg;
	snprintf(dc.dir, sizeof(dc.dir), "%s/%s", c->dir, name);
	lb_list_dir(&dc);
	return 0;
}

static int lb_add_file(const char *path)
{
	struct lb_file *e;
	struct kstat st;
	struct path p;
	loff_t pages;
	int ret;

	if (lb_nr_files >= LB_MAX_FILES)
		return 0;
	if (strlen(path) >= LB_PATH_MAX)
		return 0;

	ret = kern_path(path, LOOKUP_FOLLOW, &p);
	if (ret)
		return 0;
	ret = vfs_getattr(&p, &st, STATX_SIZE | STATX_INO | STATX_MTIME, 0);
	path_put(&p);
	if (ret || !S_ISREG(st.mode))
		return 0;

	pages = DIV_ROUND_UP_ULL((u64)st.size, PAGE_SIZE);
	if (pages <= 0)
		return 0;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return -ENOMEM;

	e->mtime = st.mtime;
	e->ino = st.ino;
	e->nr_pages = pages;
	/* claim every page is resident so iorapd advises the whole file */
	e->bitmap_longs = DIV_ROUND_UP(pages, 64);
	strscpy(e->path, path, LB_PATH_MAX);

	list_add_tail(&e->list, &lb_files);
	lb_nr_files++;
	return 0;
}

static void lb_free_files(void)
{
	struct lb_file *f, *tmp;

	list_for_each_entry_safe(f, tmp, &lb_files, list) {
		list_del(&f->list);
		kfree(f);
	}
	lb_nr_files = 0;
}

static void lb_reset(void)
{
	lb_free_files();
	lb_pkg[0] = '\0';
	lb_uid = 0;
	lb_pid = 0;
	lb_have_app = false;
}

static void lb_scan_package(void)
{
	static const char *roots[] = { "/data/app", "/data/app-private" };
	struct lb_dir_ctx dc;
	int i;

	lb_free_files();

	for (i = 0; i < (int)ARRAY_SIZE(roots); i++) {
		dc.actor = lb_actor_hash;
		strscpy(dc.dir, roots[i], LB_PATHBUF);
		lb_list_dir(&dc);
		if (lb_nr_files)
			break;
	}
}

/* ------------------------------------------------------------------ */
/* report                                                              */
/* ------------------------------------------------------------------ */

static size_t lb_entry_size(const struct lb_file *f)
{
	return sizeof(struct lb_file_seq_info) +
	       (size_t)f->bitmap_longs * sizeof(unsigned long);
}

static size_t lb_total_size(void)
{
	struct lb_file *f;
	size_t sz = sizeof(struct lb_app_preread_info);

	list_for_each_entry(f, &lb_files, list)
		sz += lb_entry_size(f);
	return sz;
}

static void lb_fill_info(struct lb_app_preread_info *info)
{
	struct lb_file *f;
	struct lb_file_seq_info *pf;
	size_t off = sizeof(*info);
	size_t bytes;

	info->file_sequential.file_num = 0;

	list_for_each_entry(f, &lb_files, list) {
		bytes = lb_entry_size(f);
		if (off + bytes > info->preread_info_buf_size)
			break;

		pf = (struct lb_file_seq_info *)((char *)info + off);
		memset(pf, 0, bytes);
		pf->mtime = f->mtime;
		pf->ino = f->ino;
		pf->nr_pages = f->nr_pages;
		strscpy(pf->path, f->path, LB_PATH_MAX);
		pf->bitmap_longs = f->bitmap_longs;
		if (f->bitmap_longs)
			memset(pf->bitmaps, 0xff,
			       (size_t)f->bitmap_longs * sizeof(unsigned long));

		info->file_sequential.file_num++;
		off += bytes;
	}
}

/* ------------------------------------------------------------------ */
/* ioctl                                                               */
/* ------------------------------------------------------------------ */

static long lb_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *argp = (void __user *)arg;
	struct lb_owner owner;
	struct lb_app_preread_info_size sz;
	struct lb_app_preread_info *info;
	size_t buf_size, need;
	u32 version;
	int ret = 0;

	switch (cmd) {
	case LB_COLLECT_START:
		if (copy_from_user(&owner, argp, sizeof(owner)))
			return -EFAULT;
		owner.package_name[LB_PKG_MAX - 1] = '\0';
		if (!owner.package_name[0])
			return -EINVAL;

		mutex_lock(&lb_lock);
		lb_reset();
		strscpy(lb_pkg, owner.package_name, LB_PKG_MAX);
		lb_uid = owner.uid;
		lb_pid = owner.pid;
		lb_have_app = true;
		lb_scan_package();
		mutex_unlock(&lb_lock);

		atomic_inc(&lb_collect_calls);
		pr_info("collect: uid=%u pid=%d pkg=%s files=%u\n",
			owner.uid, owner.pid, owner.package_name, lb_nr_files);
		return 0;

	case LB_CLEAR:
		mutex_lock(&lb_lock);
		lb_reset();
		mutex_unlock(&lb_lock);
		return 0;

	case LB_LAUNCH_FINISH:
	case LB_LAUNCH_ABORT:
		return 0;

	case LB_GET_PREREAD_SIZE:
		if (copy_from_user(&sz, argp, sizeof(sz)))
			return -EFAULT;
		sz.app_info.owner.package_name[LB_PKG_MAX - 1] = '\0';

		mutex_lock(&lb_lock);
		/* vendor semantics: -1 unknown app, -2 known but no files */
		if (!lb_have_app ||
		    strcmp(sz.app_info.owner.package_name, lb_pkg)) {
			mutex_unlock(&lb_lock);
			return -1;
		}
		if (list_empty(&lb_files)) {
			mutex_unlock(&lb_lock);
			return -2;
		}
		need = lb_total_size();
		if (need > LB_MAX_BUF) {
			mutex_unlock(&lb_lock);
			return -ENOMEM;
		}
		sz.info_size = need;
		if (atomic_inc_return(&lb_size_calls) <= 5)
			pr_info("size: pkg=%s need=%zu\n",
				sz.app_info.owner.package_name, need);
		mutex_unlock(&lb_lock);

		if (copy_to_user(argp, &sz, sizeof(sz)))
			return -EFAULT;
		return 0;

	case LB_GET_PREREAD_INFO:
		if (get_user(buf_size,
			     (unsigned long __user *)(arg + LB_BUF_SIZE_OFF)))
			return -EFAULT;
		if (!buf_size || buf_size > LB_MAX_BUF)
			return -EINVAL;

		info = vmalloc(buf_size);
		if (!info)
			return -ENOMEM;

		if (copy_from_user(info, argp, sizeof(*info))) {
			vfree(info);
			return -EFAULT;
		}
		info->app_info.owner.package_name[LB_PKG_MAX - 1] = '\0';
		info->preread_info_buf_size = buf_size;

		mutex_lock(&lb_lock);
		if (!lb_have_app) {
			mutex_unlock(&lb_lock);
			vfree(info);
			return -1;
		}
		lb_fill_info(info);
		atomic_inc(&lb_info_calls);
		atomic_add(info->file_sequential.file_num, &lb_entries_sent);
		if (atomic_read(&lb_info_calls) <= 5)
			pr_info("info: pkg=%s files=%u\n",
				info->app_info.owner.package_name,
				info->file_sequential.file_num);
		mutex_unlock(&lb_lock);

		need = lb_total_size();
		if (need > buf_size)
			need = buf_size;
		if (copy_to_user(argp, info, need))
			ret = -EFAULT;
		vfree(info);
		return ret;

	case LB_GET_VERSION:
		version = LB_VERSION;
		if (copy_to_user(argp, &version, sizeof(version)))
			return -EFAULT;
		return 0;

	case LB_PTE_SNAPSHOT:
	case LB_PTE_PREREAD:
	case LB_PTE_INTERRUPT:
		/* page-table collection is not implemented */
		return 0;

	default:
		return -ENOIOCTLCMD;
	}
}

static const struct file_operations lb_fops = {
	.owner		= THIS_MODULE,
	.unlocked_ioctl	= lb_ioctl,
	.compat_ioctl	= lb_ioctl,
	.llseek		= noop_llseek,
};

static struct miscdevice lb_miscdev = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "iorap_dev",
	.fops	= &lb_fops,
	.mode	= 0666,
};

/* ------------------------------------------------------------------ */
/* proc status nodes                                                   */
/* ------------------------------------------------------------------ */

static int lb_collect_show(struct seq_file *m, void *v)
{
	struct lb_file *f;
	unsigned int i = 0;

	mutex_lock(&lb_lock);
	seq_printf(m, "iorap version: %u.%u.%u\n", 3, 0, 0);
	seq_printf(m, "mi_iorapd: file_sequential mode, apps: %u\n",
		   lb_have_app ? 1U : 0U);
	seq_printf(m, "calls: collect=%d size=%d info=%d, entries_sent=%d\n",
		   atomic_read(&lb_collect_calls), atomic_read(&lb_size_calls),
		   atomic_read(&lb_info_calls), atomic_read(&lb_entries_sent));
	if (!lb_have_app || list_empty(&lb_files)) {
		seq_puts(m, "file sequential collect app is empty\n");
	} else {
		seq_printf(m, "app:%s, uid:%u, file num: %u\n",
			   lb_pkg, lb_uid, lb_nr_files);
		list_for_each_entry(f, &lb_files, list)
			seq_printf(m, "[%u] %s pages:%lld\n", i++, f->path,
				   (long long)f->nr_pages);
	}
	mutex_unlock(&lb_lock);
	return 0;
}

static int lb_collect_open(struct inode *inode, struct file *file)
{
	return single_open(file, lb_collect_show, NULL);
}

static const struct file_operations lb_collect_fops = {
	.owner		= THIS_MODULE,
	.open		= lb_collect_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static int lb_hot_collect_show(struct seq_file *m, void *v)
{
	seq_puts(m, "mi_iorapd: hot collect not implemented\n");
	return 0;
}

static int lb_hot_collect_open(struct inode *inode, struct file *file)
{
	return single_open(file, lb_hot_collect_show, NULL);
}

static const struct file_operations lb_hot_collect_fops = {
	.owner		= THIS_MODULE,
	.open		= lb_hot_collect_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static struct proc_dir_entry *lb_proc_dir;

/* ------------------------------------------------------------------ */
/* init                                                                */
/* ------------------------------------------------------------------ */

static int __init lb_init(void)
{
	int ret;

	ret = misc_register(&lb_miscdev);
	if (ret) {
		pr_err("misc_register failed: %d\n", ret);
		return ret;
	}

	lb_proc_dir = proc_mkdir("iorap_node", NULL);
	if (!lb_proc_dir) {
		pr_err("proc_mkdir iorap_node failed\n");
		goto err_misc;
	}
	if (!proc_create("collect", 0444, lb_proc_dir, &lb_collect_fops)) {
		pr_err("proc_create collect failed\n");
		goto err_dir;
	}
	if (!proc_create("hot_collect", 0444, lb_proc_dir,
			 &lb_hot_collect_fops)) {
		pr_err("proc_create hot_collect failed\n");
		remove_proc_entry("collect", lb_proc_dir);
		goto err_dir;
	}

	pr_info("registered /dev/%s minor %d, /proc/iorap_node, version 3.0.0\n",
		lb_miscdev.name, lb_miscdev.minor);
	return 0;

err_dir:
	remove_proc_entry("iorap_node", NULL);
err_misc:
	misc_deregister(&lb_miscdev);
	return -ENOMEM;
}

static void __exit lb_exit(void)
{
	remove_proc_entry("hot_collect", lb_proc_dir);
	remove_proc_entry("collect", lb_proc_dir);
	remove_proc_entry("iorap_node", NULL);
	misc_deregister(&lb_miscdev);
	mutex_lock(&lb_lock);
	lb_reset();
	mutex_unlock(&lb_lock);
}

module_init(lb_init);
module_exit(lb_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Xiaomi launch-boost (iorap) compatibility driver");
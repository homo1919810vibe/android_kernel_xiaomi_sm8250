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
#include <linux/jiffies.h>
#include <linux/moduleparam.h>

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

#define LB_MAX_APPS		16

struct lb_app {
	struct list_head node;
	struct list_head files;
	char pkg[LB_PKG_MAX];
	u32 uid;
	int pid;
	unsigned int nr_files;
	unsigned long last_preread;
};

static DEFINE_MUTEX(lb_lock);
static LIST_HEAD(lb_apps);
static unsigned int lb_nr_apps;

/* diagnostics, surfaced through /proc/iorap_node/collect */
static atomic_t lb_size_calls = ATOMIC_INIT(0);
static atomic_t lb_info_calls = ATOMIC_INIT(0);
static atomic_t lb_entries_sent = ATOMIC_INIT(0);
static atomic_t lb_collect_calls = ATOMIC_INIT(0);
static atomic_t lb_size_miss = ATOMIC_INIT(0);
static atomic_t lb_info_miss = ATOMIC_INIT(0);
static atomic_t lb_ioctl_calls = ATOMIC_INIT(0);
static atomic_t lb_pte_calls = ATOMIC_INIT(0);
static atomic_t lb_pte_snapshot = ATOMIC_INIT(0);
static atomic_t lb_pte_preread = ATOMIC_INIT(0);
static atomic_t lb_pte_interrupt = ATOMIC_INIT(0);
static atomic_t lb_preread_files = ATOMIC_INIT(0);
static atomic_t lb_preread_bytes = ATOMIC_INIT(0);
static atomic_t lb_preread_skipped = ATOMIC_INIT(0);
static atomic_t lb_unknown_calls = ATOMIC_INIT(0);
static u32 lb_last_cmd;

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
	struct lb_app *app;
};

struct lb_iter {
	struct dir_context ctx;
	struct lb_dir_ctx *dc;
};

static int lb_add_file(struct lb_app *app, const char *path);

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
	lb_add_file(c->app, path);
	return 0;
}

/* <pkg>/<sub>/arm64 */
static void lb_scan_arch(struct lb_app *app, const char *parent,
			 const char *sub)
{
	struct lb_dir_ctx dc;
	char dir[LB_PATHBUF];

	snprintf(dir, sizeof(dir), "%s/%s/arm64", parent, sub);
	dc.actor = lb_actor_add;
	dc.kind = LB_K_ANY;
	dc.app = app;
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
	if (!c->app)
		return 0;
	if (plen != strlen(c->app->pkg) || strncmp(name, c->app->pkg, plen))
		return 0;

	snprintf(dir, sizeof(dir), "%s/%s", c->dir, name);

	/* base.apk / split_config.*.apk live directly here */
	{
		struct lb_dir_ctx dc;

		dc.actor = lb_actor_add;
		dc.kind = LB_K_APK;
		dc.app = c->app;
		strscpy(dc.dir, dir, LB_PATHBUF);
		lb_list_dir(&dc);
	}

	/* compiled code and libraries */
	lb_scan_arch(c->app, dir, "oat");
	lb_scan_arch(c->app, dir, "lib");
	return 0;
}

/* /data/app/~~<hash>==/ */
static int lb_actor_hash(struct lb_dir_ctx *c, const char *name, unsigned int type)
{
	struct lb_dir_ctx dc;

	if (!(type == DT_DIR || type == DT_UNKNOWN))
		return 0;

	dc.actor = lb_actor_pkg;
	dc.app = c->app;
	snprintf(dc.dir, sizeof(dc.dir), "%s/%s", c->dir, name);
	lb_list_dir(&dc);
	return 0;
}

static int lb_add_file(struct lb_app *app, const char *path)
{
	struct lb_file *e;
	struct kstat st;
	struct path p;
	loff_t pages;
	int ret;

	if (!app || app->nr_files >= LB_MAX_FILES)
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

	list_add_tail(&e->list, &app->files);
	app->nr_files++;
	return 0;
}

static void lb_app_free_files(struct lb_app *app)
{
	struct lb_file *f, *tmp;

	list_for_each_entry_safe(f, tmp, &app->files, list) {
		list_del(&f->list);
		kfree(f);
	}
	app->nr_files = 0;
}

static void lb_app_remove(struct lb_app *app)
{
	lb_app_free_files(app);
	list_del(&app->node);
	lb_nr_apps--;
	kfree(app);
}

static void lb_apps_free_all(void)
{
	struct lb_app *a, *tmp;

	list_for_each_entry_safe(a, tmp, &lb_apps, node)
		lb_app_remove(a);
}

/* look the app up, moving it to the front so the oldest entry is evicted */
static struct lb_app *lb_app_find(const char *pkg)
{
	struct lb_app *a;

	list_for_each_entry(a, &lb_apps, node) {
		if (!strcmp(a->pkg, pkg)) {
			list_move(&a->node, &lb_apps);
			return a;
		}
	}
	return NULL;
}

static struct lb_app *lb_app_get_or_add(const char *pkg, u32 uid, int pid)
{
	struct lb_app *a;

	a = lb_app_find(pkg);
	if (a) {
		a->uid = uid;
		a->pid = pid;
		lb_app_free_files(a);
		return a;
	}

	if (lb_nr_apps >= LB_MAX_APPS) {
		struct lb_app *last = list_last_entry(&lb_apps, struct lb_app, node);

		lb_app_remove(last);
	}

	a = kzalloc(sizeof(*a), GFP_KERNEL);
	if (!a)
		return NULL;

	strscpy(a->pkg, pkg, LB_PKG_MAX);
	a->uid = uid;
	a->pid = pid;
	INIT_LIST_HEAD(&a->files);
	list_add(&a->node, &lb_apps);
	lb_nr_apps++;
	return a;
}

static void lb_scan_package(struct lb_app *app)
{
	static const char *roots[] = { "/data/app", "/data/app-private" };
	struct lb_dir_ctx dc;
	int i;

	if (!app)
		return;
	lb_app_free_files(app);

	for (i = 0; i < (int)ARRAY_SIZE(roots); i++) {
		dc.actor = lb_actor_hash;
		dc.app = app;
		strscpy(dc.dir, roots[i], LB_PATHBUF);
		lb_list_dir(&dc);
		if (app->nr_files)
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

static size_t lb_total_size(struct lb_app *app)
{
	struct lb_file *f;
	size_t sz = sizeof(struct lb_app_preread_info);

	list_for_each_entry(f, &app->files, list)
		sz += lb_entry_size(f);
	return sz;
}

static void lb_fill_info(struct lb_app *app, struct lb_app_preread_info *info)
{
	struct lb_file *f;
	struct lb_file_seq_info *pf;
	size_t off = sizeof(*info);
	size_t bytes;

	info->file_sequential.file_num = 0;

	list_for_each_entry(f, &app->files, list) {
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
/* preread                                                             */
/* ------------------------------------------------------------------ */

/*
 * POSIX_FADV_WILLNEED, from uapi/linux/fadvise.h.  Spelled out because the
 * kernel does not expose that header to modules.
 */
#define LB_FADV_WILLNEED	3

/* per-file and per-call caps: the vendor only prereads the pages that were
 * resident, we cannot tell which those were, so advise the file head instead
 * of dumping a whole 600 MB apk into the page cache.
 */
/* derived from total RAM at init, overridable through module params */
static u64 lb_file_cap = 32ULL * 1024 * 1024;
static u64 lb_call_cap = 256ULL * 1024 * 1024;
static unsigned int lb_file_cap_mb;
static unsigned int lb_call_cap_mb;
static unsigned int lb_min_interval_ms = 3000;

module_param_named(file_cap_mb, lb_file_cap_mb, uint, 0644);
module_param_named(call_cap_mb, lb_call_cap_mb, uint, 0644);
module_param_named(min_interval_ms, lb_min_interval_ms, uint, 0644);

static void lb_preread_app(struct lb_app *app)
{
	struct lb_file *f;
	loff_t budget;
	unsigned int files = 0;
	loff_t bytes = 0;

	if (lb_min_interval_ms &&
	    time_before(jiffies, app->last_preread +
				msecs_to_jiffies(lb_min_interval_ms))) {
		atomic_inc(&lb_preread_skipped);
		return;
	}
	app->last_preread = jiffies;
	budget = (loff_t)lb_call_cap;

	list_for_each_entry(f, &app->files, list) {
		struct file *fp;
		loff_t len;

		if (budget <= 0)
			break;

		fp = filp_open(f->path, O_RDONLY, 0);
		if (IS_ERR(fp))
			continue;

		len = (loff_t)f->nr_pages * PAGE_SIZE;
		if (len > (loff_t)lb_file_cap)
			len = (loff_t)lb_file_cap;
		if (len > budget)
			len = budget;

		vfs_fadvise(fp, 0, len, LB_FADV_WILLNEED);
		fput(fp);

		files++;
		bytes += len;
		budget -= len;
	}

	atomic_add(files, &lb_preread_files);
	atomic_add((int)(bytes >> PAGE_SHIFT), &lb_preread_bytes);
	pr_info("preread: pkg=%s files=%u bytes=%lld\n",
		app->pkg, files, (long long)bytes);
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

	atomic_inc(&lb_ioctl_calls);
	WRITE_ONCE(lb_last_cmd, cmd);

	switch (cmd) {
	case LB_COLLECT_START:
		if (copy_from_user(&owner, argp, sizeof(owner)))
			return -EFAULT;
		owner.package_name[LB_PKG_MAX - 1] = '\0';
		if (!owner.package_name[0])
			return -EINVAL;

		mutex_lock(&lb_lock);
		{
			struct lb_app *app = lb_app_get_or_add(owner.package_name,
							       owner.uid, owner.pid);

			if (!app) {
				mutex_unlock(&lb_lock);
				return -ENOMEM;
			}
			lb_scan_package(app);
			atomic_inc(&lb_collect_calls);
			pr_info("collect: uid=%u pid=%d pkg=%s files=%u\n",
				owner.uid, owner.pid, app->pkg, app->nr_files);
		}
		mutex_unlock(&lb_lock);
		return 0;

	case LB_CLEAR:
		if (copy_from_user(&owner, argp, sizeof(owner)))
			return -EFAULT;
		owner.package_name[LB_PKG_MAX - 1] = '\0';
		mutex_lock(&lb_lock);
		{
			struct lb_app *app = lb_app_find(owner.package_name);

			if (app)
				lb_app_remove(app);
		}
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
		{
			struct lb_app *app =
				lb_app_find(sz.app_info.owner.package_name);

			/* vendor semantics: -1 unknown app, -2 known but no files */
			if (!app) {
				atomic_inc(&lb_size_miss);
				mutex_unlock(&lb_lock);
				return -1;
			}
			need = lb_total_size(app);
			if (!need || list_empty(&app->files)) {
				mutex_unlock(&lb_lock);
				return -2;
			}
			if (need > LB_MAX_BUF) {
				mutex_unlock(&lb_lock);
				return -ENOMEM;
			}
			sz.info_size = need;
			atomic_inc(&lb_size_calls);
			if (atomic_read(&lb_size_calls) <= 5)
				pr_info("size: pkg=%s need=%zu\n", app->pkg, need);
		}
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
		{
			struct lb_app *app =
				lb_app_find(info->app_info.owner.package_name);

			if (!app) {
				atomic_inc(&lb_info_miss);
				mutex_unlock(&lb_lock);
				vfree(info);
				return -1;
			}
			lb_fill_info(app, info);
			atomic_inc(&lb_info_calls);
			atomic_add(info->file_sequential.file_num,
				   &lb_entries_sent);
			if (atomic_read(&lb_info_calls) <= 5)
				pr_info("info: pkg=%s files=%u\n", app->pkg,
					info->file_sequential.file_num);
			need = lb_total_size(app);
		}
		mutex_unlock(&lb_lock);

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
		atomic_inc(&lb_pte_calls);
		atomic_inc(&lb_pte_snapshot);
		return 0;

	case LB_PTE_PREREAD:
		atomic_inc(&lb_pte_calls);
		atomic_inc(&lb_pte_preread);
		if (copy_from_user(&owner, argp, sizeof(owner)))
			return -EFAULT;
		owner.package_name[LB_PKG_MAX - 1] = '\0';
		mutex_lock(&lb_lock);
		{
			struct lb_app *app = lb_app_find(owner.package_name);

			if (app)
				lb_preread_app(app);
		}
		mutex_unlock(&lb_lock);
		return 0;

	case LB_PTE_INTERRUPT:
		atomic_inc(&lb_pte_calls);
		atomic_inc(&lb_pte_interrupt);
		return 0;

	default:
		atomic_inc(&lb_unknown_calls);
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
	struct lb_app *a;

	mutex_lock(&lb_lock);
	seq_printf(m, "iorap version: %u.%u.%u\n", 3, 0, 0);
	seq_printf(m, "mi_iorapd: file_sequential mode, apps: %u\n", lb_nr_apps);
	seq_printf(m, "calls: collect=%d size=%d(info) info=%d(info), miss=%d/%d\n",
		   atomic_read(&lb_collect_calls), atomic_read(&lb_size_calls),
		   atomic_read(&lb_info_calls), atomic_read(&lb_size_miss),
		   atomic_read(&lb_info_miss));
	seq_printf(m, "entries_sent=%d\n", atomic_read(&lb_entries_sent));
	seq_printf(m, "ioctl: total=%d last=0x%08x pte=%d unknown=%d\n",
		   atomic_read(&lb_ioctl_calls), READ_ONCE(lb_last_cmd),
		   atomic_read(&lb_pte_calls), atomic_read(&lb_unknown_calls));
	seq_printf(m, "pte: snapshot=%d preread=%d interrupt=%d\n",
		   atomic_read(&lb_pte_snapshot), atomic_read(&lb_pte_preread),
		   atomic_read(&lb_pte_interrupt));
	seq_printf(m, "preread: files=%d pages=%d skipped=%d\n",
		   atomic_read(&lb_preread_files), atomic_read(&lb_preread_bytes),
		   atomic_read(&lb_preread_skipped));
	seq_printf(m, "caps: file=%lluMB call=%lluMB interval=%ums\n",
		   lb_file_cap >> 20, lb_call_cap >> 20, lb_min_interval_ms);
	if (list_empty(&lb_apps)) {
		seq_puts(m, "file sequential collect app is empty\n");
	} else {
		list_for_each_entry(a, &lb_apps, node) {
			struct lb_file *f;
			unsigned int i = 0;

			seq_printf(m, "app:%s, uid:%u, files:%u\n",
				   a->pkg, a->uid, a->nr_files);
			list_for_each_entry(f, &a->files, list)
				seq_printf(m, "  [%u] %s pages:%lld\n", i++,
					   f->path, (long long)f->nr_pages);
		}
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

	{
		unsigned long total_mb = ((unsigned long)totalram_pages << PAGE_SHIFT) >> 20;
		unsigned int f, c;

		if (!total_mb)
			total_mb = 4096;
		/* 1/256 of RAM per file, 1/32 per call, clamped to sane bounds */
		f = total_mb / 256;
		if (f < 8)
			f = 8;
		if (f > 64)
			f = 64;
		c = total_mb / 32;
		if (c < 64)
			c = 64;
		if (c > 512)
			c = 512;

		if (lb_file_cap_mb)
			f = lb_file_cap_mb;
		if (lb_call_cap_mb)
			c = lb_call_cap_mb;

		lb_file_cap = (u64)f * 1024 * 1024;
		lb_call_cap = (u64)c * 1024 * 1024;
		pr_info("ram %luMB -> file cap %uMB, call cap %uMB, interval %ums\n",
			total_mb, f, c, lb_min_interval_ms);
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
	lb_apps_free_all();
	mutex_unlock(&lb_lock);
}

module_init(lb_init);
module_exit(lb_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Xiaomi launch-boost (iorap) compatibility driver");
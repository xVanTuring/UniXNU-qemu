/* SPDX-License-Identifier: MIT */
/*
 * FairPlayPager.c -- Opt-in XNU in-kernel transparent per-page
 * FairPlay decryption driver (apple_protect_pager / text_crypter_create).
 *
 * Allows unmodified Apple App Store cryptid=1 Mach-O executables and
 * Frameworks to execute directly in RAM on page-in while preserving 100%
 * intact on-disk ciphertext, LC_ENCRYPTION_INFO_64.cryptid=1, Apple CMS
 * certificate chain, CodeDirectory, entitlements, and TeamIdentifier.
 *
 * Architecture & Hard Invariants:
 *   - Pure integer (FP_ARITH=0), zero 128-bit division, zero Z_NOFAIL.
 *   - Control plane: root-only (0600, uid==0) /dev/unixnu_fp character device
 *     accepting UNIXNU_FP_IOC_{REGISTER,UNREGISTER,FLUSH_ALL,GET_STATS}.
 *     copyin() of variable-length 32B/page records occurs strictly OUTSIDE
 *     g_fp_rwlock; temporary buffers and work16 keys are securely wiped before
 *     release.
 *   - Attach path (text_crypter_create): resolves cd->filename via short-lived
 *     vnode_lookup -> vnode_getattr(va_fsid, va_fileid, va_data_size) ->
 *     immediate vnode_put (zero vnode_t retained across lifetime). Returns an
 *     opaque generation-stamped handle in ci->crypt_ops (immune to XNU
 *     apple_protect_pager_setup dedup & early-fail crypt_end asymmetries).
 *   - Hot path (page_decrypt): acquires brief shared rwlock (~20 ns) to copy
 *     a 224B stack-local UnixnuFpPageSnapshot, drops rwlock, then performs
 *     completely lock-free, 0-alloc, 0-printf AES-128 + MD5 + AES-128-CBC 4 KB
 *     page decryption and wipes stack key material. Returns KERN_MEMORY_ERROR
 *     on fatal mismatch (paired with vm-apple-protect-decrypt-err.patch for
 *     clean SIGBUS instead of an infinite KERN_ABORTED retry loop).
 *   - Boot-arg kill-switch: unixnu-fp-pager=1 opts in and installs text_crypter_create hook (default 0).
 *   - Read-only telemetry: sysctl kern.unixnu_fp_stats (non-secret counters only).
 */

#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/page_decrypt.h>
#include <kern/startup.h>
#include <libkern/libkern.h>
#include <mach/kern_return.h>
#include <mach/mach_types.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/ioccom.h>
#include <sys/kauth.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/vnode.h>

#include "FairPlayPagerCore.h"

#define UNIXNU_FP_IORETURN_NOT_PRIVILEGED ((int)0xE00002C1u)

static TUNABLE(uint32_t, unixnu_fp_pager, "unixnu-fp-pager", 0);

static LCK_GRP_DECLARE(g_fp_lck_grp, "unixnu-fairplay");
static LCK_RW_DECLARE(g_fp_rwlock, &g_fp_lck_grp);

static UnixnuFpRegistry g_fp_reg;
static bool g_fp_ready = false;
static bool g_fp_hook_installed = false;
static uint64_t g_fp_crypt_end_count = 0ULL;

static void *
unixnu_fp_kalloc_cb(size_t bytes, void *ctx)
{
	(void)ctx;
	if (bytes == 0u || bytes > UNIXNU_FP_MAX_TOTAL_REC_MEM) {
		return NULL;
	}
	return kalloc_data((vm_size_t)bytes, Z_WAITOK);
}

static void
unixnu_fp_kfree_cb(void *ptr, size_t bytes, void *ctx)
{
	(void)ctx;
	if (ptr != NULL && bytes > 0u) {
		kfree_data(ptr, (vm_size_t)bytes);
	}
}

static void
unixnu_fp_lock_excl_cb(void *ctx)
{
	(void)ctx;
	lck_rw_lock_exclusive(&g_fp_rwlock);
}

static void
unixnu_fp_unlock_excl_cb(void *ctx)
{
	(void)ctx;
	lck_rw_unlock_exclusive(&g_fp_rwlock);
}

static int
unixnu_fp_err_to_errno(int32_t rc)
{
	switch (rc) {
	case UNIXNU_FP_OK:
		return 0;
	case UNIXNU_FP_ERR_INVAL:
	case UNIXNU_FP_ERR_FORMAT:
		return EINVAL;
	case UNIXNU_FP_ERR_BOUNDS:
		return E2BIG;
	case UNIXNU_FP_ERR_NOT_FOUND:
		return ENOENT;
	case UNIXNU_FP_ERR_FULL:
		return ENOSPC;
	case UNIXNU_FP_ERR_NOMEM:
		return ENOMEM;
	case UNIXNU_FP_ERR_EXISTS:
		return EEXIST;
	case UNIXNU_FP_ERR_BUSY:
		return EBUSY;
	default:
		return EIO;
	}
}

/* ============================================================================
 * XNU apple_protect_pager Callbacks (Hot Path: 0 alloc, 0 printf, FP_ARITH=0)
 * ============================================================================ */

static int
unixnu_fp_page_decrypt(const void *src_vaddr, void *dst_vaddr,
    unsigned long long src_offset, void *crypt_ops)
{
	if (!g_fp_ready || src_vaddr == NULL || dst_vaddr == NULL || crypt_ops == NULL) {
		unixnu_fp_note_decrypt_err(NULL, &g_fp_reg.stats);
		return KERN_MEMORY_ERROR;
	}

	uint64_t handle = (uint64_t)(uintptr_t)crypt_ops;
	UnixnuFpPageSnapshot snap;

	lck_rw_lock_shared(&g_fp_rwlock);
	int32_t rc = unixnu_fp_snapshot_page_unlocked(
	    &g_fp_reg, handle, (uint64_t)src_offset, &snap);
	lck_rw_unlock_shared(&g_fp_rwlock);

	if (rc == UNIXNU_FP_ERR_UNENCRYPTED) {
		if (dst_vaddr != src_vaddr) {
			memcpy(dst_vaddr, src_vaddr, UNIXNU_FP_PAGE_SIZE);
		}
		return 0;
	}
	if (rc != UNIXNU_FP_OK) {
		unixnu_fp_note_decrypt_err(NULL, &g_fp_reg.stats);
		return KERN_MEMORY_ERROR;
	}

	rc = unixnu_fp_decrypt_page_with_snap_and_wipe(
	    &snap, (const uint8_t *)src_vaddr, (uint8_t *)dst_vaddr, &g_fp_reg.stats);
	return (rc == UNIXNU_FP_OK) ? 0 : KERN_MEMORY_ERROR;
}

static void
unixnu_fp_crypt_end(void *crypt_ops)
{
	(void)crypt_ops;
	(void)__atomic_fetch_add(&g_fp_crypt_end_count, 1ULL, __ATOMIC_RELAXED);
}

static int
unixnu_fp_text_crypter_create(struct pager_crypt_info *ci,
    const char *id, void *crypt_data)
{
	if (!g_fp_ready || unixnu_fp_pager == 0u || ci == NULL ||
	    id == NULL || crypt_data == NULL) {
		return UNIXNU_FP_IORETURN_NOT_PRIVILEGED;
	}
	if (strcmp(id, "com.apple.unfree") != 0) {
		return UNIXNU_FP_IORETURN_NOT_PRIVILEGED;
	}

	const crypt_file_data_t *cd = (const crypt_file_data_t *)crypt_data;
	if (cd->filename == NULL || cd->filename[0] != '/') {
		(void)__atomic_fetch_add(&g_fp_reg.stats.miss_attach, 1ULL, __ATOMIC_RELAXED);
		return UNIXNU_FP_IORETURN_NOT_PRIVILEGED;
	}

	vnode_t vp = NULLVP;
	vfs_context_t vctx = vfs_context_kernel();
	if (vnode_lookup(cd->filename, 0, &vp, vctx) != 0 || vp == NULLVP) {
		(void)__atomic_fetch_add(&g_fp_reg.stats.miss_attach, 1ULL, __ATOMIC_RELAXED);
		return UNIXNU_FP_IORETURN_NOT_PRIVILEGED;
	}

	struct vnode_attr va;
	VATTR_INIT(&va);
	VATTR_WANTED(&va, va_fsid);
	VATTR_WANTED(&va, va_fileid);
	VATTR_WANTED(&va, va_data_size);
	int ga_err = vnode_getattr(vp, &va, vctx);

	int32_t fsid0 = 0;
	uint64_t fileid = 0ULL;
	uint64_t file_size = 0ULL;
	bool attr_ok = false;

	if (ga_err == 0 &&
	    VATTR_IS_SUPPORTED(&va, va_fileid) &&
	    VATTR_IS_SUPPORTED(&va, va_data_size)) {
		if (VATTR_IS_SUPPORTED(&va, va_fsid)) {
			fsid0 = (int32_t)va.va_fsid;
			attr_ok = true;
		} else if (vnode_mount(vp) != NULL) {
			fsid0 = vfs_statfs(vnode_mount(vp))->f_fsid.val[0];
			attr_ok = true;
		}
		fileid = va.va_fileid;
		file_size = va.va_data_size;
	}
	vnode_put(vp);

	if (!attr_ok || fileid == 0ULL) {
		(void)__atomic_fetch_add(&g_fp_reg.stats.miss_attach, 1ULL, __ATOMIC_RELAXED);
		return UNIXNU_FP_IORETURN_NOT_PRIVILEGED;
	}

	lck_rw_lock_shared(&g_fp_rwlock);
	uint64_t handle = unixnu_fp_lookup_handle_unlocked(
	    &g_fp_reg, fsid0, 0, fileid, file_size,
	    (uint32_t)cd->cputype, (uint32_t)cd->cpusubtype);
	lck_rw_unlock_shared(&g_fp_rwlock);

	if (handle == 0ULL) {
		return UNIXNU_FP_IORETURN_NOT_PRIVILEGED;
	}

	ci->page_decrypt = unixnu_fp_page_decrypt;
	ci->crypt_end = unixnu_fp_crypt_end;
	ci->crypt_ops = (void *)(uintptr_t)handle;
	ci->crypt_refcnt = 0;
	return 0;
}

/* ============================================================================
 * /dev/unixnu_fp Root-Only Control-Plane Character Device
 * ============================================================================ */

static bool
unixnu_fp_caller_is_root(void)
{
	return kauth_cred_getuid(kauth_cred_get()) == 0;
}

static int
unixnu_fp_dev_open(__unused dev_t dev, __unused int flags,
    __unused int devtype, __unused struct proc *p)
{
	if (!g_fp_ready) {
		return ENXIO;
	}
	if (!unixnu_fp_caller_is_root()) {
		return EPERM;
	}
	return 0;
}

static int
unixnu_fp_dev_close(__unused dev_t dev, __unused int flags,
    __unused int devtype, __unused struct proc *p)
{
	return 0;
}

static int
unixnu_fp_dev_ioctl(__unused dev_t dev, u_long cmd, caddr_t data,
    int fflag, __unused struct proc *p)
{
	if (!g_fp_ready) {
		return ENXIO;
	}
	if (!unixnu_fp_caller_is_root()) {
		return EPERM;
	}

	switch (cmd) {
	case UNIXNU_FP_IOC_REGISTER: {
		if ((fflag & FWRITE) == 0) {
			return EPERM;
		}
		struct unixnu_fp_reg_req *req = (struct unixnu_fp_reg_req *)data;
		if (!g_fp_hook_installed) {
			/*
			 * Refuse registration when unixnu-fp-pager=0 so RW_FPDEC_BACKEND_AUTO
			 * detects the inactive pager via ENXIO and falls back cleanly to
			 * offline decryption instead of leaving an unlaunchable cryptid=1 binary.
			 */
			unixnu_fp_secure_zero(req->work16, sizeof(req->work16));
			return ENXIO;
		}
		int32_t vrc = unixnu_fp_validate_reg_req(req);
		if (vrc != UNIXNU_FP_OK) {
			unixnu_fp_secure_zero(req->work16, sizeof(req->work16));
			return unixnu_fp_err_to_errno(vrc);
		}

		size_t rec_bytes = (size_t)req->records_bytes;
		void *kbuf = kalloc_data((vm_size_t)rec_bytes, Z_WAITOK);
		if (kbuf == NULL) {
			unixnu_fp_secure_zero(req->work16, sizeof(req->work16));
			return ENOMEM;
		}

		int cerr = copyin((user_addr_t)req->records_user_addr, kbuf, rec_bytes);
		if (cerr != 0) {
			unixnu_fp_secure_zero(kbuf, rec_bytes);
			kfree_data(kbuf, (vm_size_t)rec_bytes);
			unixnu_fp_secure_zero(req->work16, sizeof(req->work16));
			return cerr;
		}

		int32_t rc = unixnu_fp_registry_register_req(
		    &g_fp_reg, req, (const UnixnuFpPageRecord *)kbuf, NULL);

		unixnu_fp_secure_zero(kbuf, rec_bytes);
		kfree_data(kbuf, (vm_size_t)rec_bytes);
		unixnu_fp_secure_zero(req->work16, sizeof(req->work16));
		return unixnu_fp_err_to_errno(rc);
	}

	case UNIXNU_FP_IOC_UNREGISTER: {
		if ((fflag & FWRITE) == 0) {
			return EPERM;
		}
		const struct unixnu_fp_unreg_req *req = (const struct unixnu_fp_unreg_req *)data;
		int32_t rc = unixnu_fp_registry_unregister_req(&g_fp_reg, req, NULL);
		return unixnu_fp_err_to_errno(rc);
	}

	case UNIXNU_FP_IOC_FLUSH_ALL:
		if ((fflag & FWRITE) == 0) {
			return EPERM;
		}
		(void)unixnu_fp_registry_flush_all(&g_fp_reg);
		return 0;

	case UNIXNU_FP_IOC_GET_STATS:
		unixnu_fp_export_uapi_stats(&g_fp_reg, (struct unixnu_fp_stats *)data);
		return 0;

	default:
		return ENOTTY;
	}
}

static const struct cdevsw unixnu_fp_cdevsw = {
	.d_open = unixnu_fp_dev_open,
	.d_close = unixnu_fp_dev_close,
	.d_read = eno_rdwrt,
	.d_write = eno_rdwrt,
	.d_ioctl = unixnu_fp_dev_ioctl,
	.d_stop = eno_stop,
	.d_reset = eno_reset,
	.d_select = eno_select,
	.d_mmap = eno_mmap,
	.d_strategy = eno_strat,
	.d_type = 0,
};

/* ============================================================================
 * Read-Only Sysctl Telemetry (kern.unixnu_fp_stats — Non-Secret Counters Only)
 * ============================================================================ */

static int
sysctl_unixnu_fp_stats(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	char buf[256];
	struct unixnu_fp_stats st;

	memset(&st, 0, sizeof(st));
	if (g_fp_ready) {
		unixnu_fp_export_uapi_stats(&g_fp_reg, &st);
	}
	uint64_t ends = __atomic_load_n(&g_fp_crypt_end_count, __ATOMIC_RELAXED);

	(void)snprintf(buf, sizeof(buf),
	    "enabled=%u hook=%u reg=%u max=%u pages=%llu mem=%llu hit=%llu miss=%llu dec=%llu err=%llu idem=%llu unreg=%llu end=%llu",
	    unixnu_fp_pager ? 1u : 0u,
	    g_fp_hook_installed ? 1u : 0u,
	    st.reg_count,
	    st.max_entries,
	    (unsigned long long)st.total_pages,
	    (unsigned long long)st.total_rec_bytes,
	    (unsigned long long)st.hit_attach,
	    (unsigned long long)st.miss_attach,
	    (unsigned long long)st.pages_decrypted,
	    (unsigned long long)st.decrypt_errors,
	    (unsigned long long)st.idempotent_hits,
	    (unsigned long long)st.unreg_count,
	    (unsigned long long)ends);

	return sysctl_io_string(req, buf, sizeof(buf), 0, NULL);
}

SYSCTL_PROC(_kern, OID_AUTO, unixnu_fp_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_unixnu_fp_stats, "A",
    "Opt-in in-kernel FairPlay apple_protect_pager telemetry");

/* ============================================================================
 * Boot Initialization Entry Point (called from kernel startup)
 * ============================================================================ */

void
unixnu_fairplay_pager_init(void)
{
	if (g_fp_ready) {
		return;
	}

	UnixnuFpMemOps mem_ops = {
		.alloc_fn = unixnu_fp_kalloc_cb,
		.free_fn = unixnu_fp_kfree_cb,
		.ctx = NULL,
	};
	UnixnuFpLockOps lock_ops = {
		.lock_fn = unixnu_fp_lock_excl_cb,
		.unlock_fn = unixnu_fp_unlock_excl_cb,
		.ctx = NULL,
	};

	if (unixnu_fp_registry_init(&g_fp_reg, &mem_ops, &lock_ops) != UNIXNU_FP_OK) {
		printf("unixnu-fp: registry init failed\n");
		return;
	}

	g_fp_ready = true;

	int major = cdevsw_add(-1, &unixnu_fp_cdevsw);
	if (major < 0 ||
	    devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0600,
	        "unixnu_fp") == NULL) {
		printf("unixnu-fp: failed to create /dev/unixnu_fp\n");
	}

	if (unixnu_fp_pager != 0u) {
		text_crypter_create_hook_set(unixnu_fp_text_crypter_create);
		g_fp_hook_installed = true;
		printf("unixnu-fp: /dev/unixnu_fp ready + text_crypter_create hook installed (max=%u, budget=%u MiB)\n",
		    UNIXNU_FP_MAX_ENTRIES, UNIXNU_FP_MAX_TOTAL_REC_MEM / (1024u * 1024u));
	} else {
		printf("unixnu-fp: /dev/unixnu_fp ready (text_crypter_create disabled via unixnu-fp-pager=0)\n");
	}
}

// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Speculor guard programs.
 *
 * One decision function per hook, each attachable two ways (ADR 0003):
 *   T1  - BPF-LSM program on the hook          (lsm/<hook>)
 *   T1b - fmod_ret program on security_<fn>     (works without "bpf" in the
 *                                                active LSM list)
 * The loader enables at most one program per hook.
 *
 * Hooks:
 *   socket_create          address family, type, protocol (scalars)
 *   userns_create          creation of a user namespace (kernel 6.1+)
 *   kernel_module_request  module autoload, by requested name
 *
 * Canary: while the agent arms canary_tgid, every hook reports an extra
 * GE_CANARY event for that process or its direct children, whatever the
 * policy. The agent uses it to prove a hook really runs after attaching
 * ("attaching proves nothing"). Canary events never change a verdict.
 *
 * Scope: target_tgid limits every rule to one process and its direct
 * children (used by the lab); 0 applies the rules to every process.
 */

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define EPERM 1
#define MAX_FAMILY 64
#define MODULE_NAME_LEN 56
#define BTRFS_SUPER_MAGIC 0x9123683E

enum guard_action {
	GA_NONE = 0,
	GA_AUDIT = 1,
	GA_DENY = 2,
};

enum guard_tier {
	GT_T1 = 1,
	GT_T1B = 2,
};

enum guard_hook {
	GH_SOCKET_CREATE = 1,
	GH_USERNS_CREATE = 2,
	GH_KERNEL_MODULE_REQUEST = 3,
};

enum guard_event_kind {
	GE_DECISION = 1,
	GE_CANARY = 2,
};

struct guard_scope {
	__u32 target_tgid;
	__u32 canary_tgid;
};

/* Layout is mirrored by src/guard.rs (GuardEvent::parse); keep both in sync. */
struct guard_event {
	__u64 exe_ino;
	__u32 exe_dev;
	__u32 tgid;
	__u32 uid;
	__u8 kind;
	__u8 hook;
	__u8 tier;
	__u8 action;
	__u8 denied;
	__u8 reserved[3];
	__s32 family;
	__s32 type;
	__s32 protocol;
	char comm[16];
	char name[MODULE_NAME_LEN];
	/* Identity facts (ADR 0004). */
	__u64 cgroup_id;
	__u64 fs_magic;
	__u32 exe_gen;
	/* Device stat(2) reports for the executable: the btrfs subvolume's
	 * anonymous device on btrfs, the superblock's elsewhere. 0 = unknown. */
	__u32 exe_stat_dev;
	__u32 euid;
	__u32 reserved2;
};

_Static_assert(sizeof(struct guard_event) == 144, "struct guard_event layout changed");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct guard_scope);
} guard_scope SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_FAMILY);
	__type(key, __u32);
	__type(value, __u8);
} socket_rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} userns_rule SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, char[MODULE_NAME_LEN]);
	__type(value, __u8);
} kmod_rules SEC(".maps");

/* Action for module names without an exact rule. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} kmod_default SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} guard_events SEC(".maps");

/* Events lost because the ring buffer was full. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} guard_dropped SEC(".maps");

struct caller {
	__u32 tgid;
	__u32 ptgid;
	__u32 target_tgid;
	__u32 canary_tgid;
};

static __always_inline void caller_load(struct caller *c)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u32 zero = 0;
	struct guard_scope *scope = bpf_map_lookup_elem(&guard_scope, &zero);

	c->tgid = bpf_get_current_pid_tgid() >> 32;
	c->ptgid = BPF_CORE_READ(task, real_parent, tgid);
	c->target_tgid = scope ? scope->target_tgid : 0;
	c->canary_tgid = scope ? scope->canary_tgid : 0;
}

static __always_inline int caller_is(const struct caller *c, __u32 tgid)
{
	return tgid && (c->tgid == tgid || c->ptgid == tgid);
}

static __always_inline int in_scope(const struct caller *c)
{
	return !c->target_tgid || caller_is(c, c->target_tgid);
}

/*
 * The device stat(2) reports for an inode. btrfs reports a per-subvolume
 * anonymous device; inode numbers repeat across subvolumes of one
 * superblock, so the superblock device alone is not an identity (ADR 0004).
 * btrfs may be built in or a module: CO-RE resolves btrfs_inode in either
 * BTF, and if btrfs is not loaded the identity is reported as unknown.
 */
static __always_inline __u32 exe_stat_dev(struct inode *exe, __u32 sb_dev, __u64 magic)
{
	struct btrfs_inode *bi;

	if (magic != BTRFS_SUPER_MAGIC)
		return sb_dev;
	if (!bpf_core_type_exists(struct btrfs_inode))
		return 0;
	bi = (struct btrfs_inode *)((char *)exe - bpf_core_field_offset(struct btrfs_inode, vfs_inode));
	return BPF_CORE_READ(bi, root, anon_dev);
}

/* Reserves and pre-fills an event; the caller adds hook details and submits. */
static __always_inline struct guard_event *event_start(const struct caller *c, __u8 kind,
							__u8 hook, __u8 tier)
{
	struct guard_event *e = bpf_ringbuf_reserve(&guard_events, sizeof(*e), 0);
	struct task_struct *task;
	struct super_block *sb;
	struct inode *exe;
	__u32 zero = 0;

	if (!e) {
		__u64 *lost = bpf_map_lookup_elem(&guard_dropped, &zero);

		if (lost)
			__sync_fetch_and_add(lost, 1);
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));
	task = (struct task_struct *)bpf_get_current_task();
	exe = BPF_CORE_READ(task, mm, exe_file, f_inode);
	sb = BPF_CORE_READ(exe, i_sb);
	e->exe_ino = BPF_CORE_READ(exe, i_ino);
	e->exe_dev = BPF_CORE_READ(sb, s_dev);
	e->exe_gen = BPF_CORE_READ(exe, i_generation);
	e->fs_magic = BPF_CORE_READ(sb, s_magic);
	e->exe_stat_dev = exe_stat_dev(exe, e->exe_dev, e->fs_magic);
	e->euid = BPF_CORE_READ(task, cred, euid.val);
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->tgid = c->tgid;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->kind = kind;
	e->hook = hook;
	e->tier = tier;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	return e;
}

/* ---- socket_create ------------------------------------------------------ */

static __always_inline void socket_event(const struct caller *c, __u8 kind, __u8 tier,
					 __u8 action, int family, int type, int protocol)
{
	struct guard_event *e = event_start(c, kind, GH_SOCKET_CREATE, tier);

	if (!e)
		return;
	e->action = action;
	e->denied = action == GA_DENY && kind == GE_DECISION;
	e->family = family;
	e->type = type;
	e->protocol = protocol;
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int guard_socket(int family, int type, int protocol, int kern, __u8 tier)
{
	struct caller c = {};
	__u8 *action;
	__u32 key;

	/* Sockets the kernel creates for itself are never filtered. */
	if (kern)
		return 0;
	caller_load(&c);
	if (caller_is(&c, c.canary_tgid))
		socket_event(&c, GE_CANARY, tier, GA_NONE, family, type, protocol);

	if (family < 0 || family >= MAX_FAMILY)
		return 0;
	key = family;
	action = bpf_map_lookup_elem(&socket_rules, &key);
	if (!action || *action == GA_NONE || !in_scope(&c))
		return 0;

	socket_event(&c, GE_DECISION, tier, *action, family, type, protocol);
	return *action == GA_DENY ? -EPERM : 0;
}

SEC("lsm/socket_create")
int BPF_PROG(t1_socket_create, int family, int type, int protocol, int kern, int ret)
{
	/* A previous BPF-LSM program already denied: keep its verdict. */
	if (ret)
		return ret;
	return guard_socket(family, type, protocol, kern, GT_T1);
}

SEC("fmod_ret/security_socket_create")
int BPF_PROG(t1b_socket_create, int family, int type, int protocol, int kern, int ret)
{
	/* Non-zero skips security_socket_create and becomes its return value. */
	if (ret)
		return ret;
	return guard_socket(family, type, protocol, kern, GT_T1B);
}

/* ---- userns_create ------------------------------------------------------ */

static __always_inline void userns_event(const struct caller *c, __u8 kind, __u8 tier, __u8 action)
{
	struct guard_event *e = event_start(c, kind, GH_USERNS_CREATE, tier);

	if (!e)
		return;
	e->action = action;
	e->denied = action == GA_DENY && kind == GE_DECISION;
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int guard_userns(__u8 tier)
{
	struct caller c = {};
	__u32 zero = 0;
	__u8 *action;

	caller_load(&c);
	if (caller_is(&c, c.canary_tgid))
		userns_event(&c, GE_CANARY, tier, GA_NONE);

	action = bpf_map_lookup_elem(&userns_rule, &zero);
	if (!action || *action == GA_NONE || !in_scope(&c))
		return 0;

	userns_event(&c, GE_DECISION, tier, *action);
	return *action == GA_DENY ? -EPERM : 0;
}

SEC("lsm/userns_create")
int BPF_PROG(t1_userns_create, const struct cred *cred, int ret)
{
	if (ret)
		return ret;
	return guard_userns(GT_T1);
}

SEC("fmod_ret/security_create_user_ns")
int BPF_PROG(t1b_userns_create, const struct cred *cred, int ret)
{
	if (ret)
		return ret;
	return guard_userns(GT_T1B);
}

/* ---- kernel_module_request ---------------------------------------------- */

static __always_inline void kmod_event(const struct caller *c, __u8 kind, __u8 tier, __u8 action,
				       const char *name)
{
	struct guard_event *e = event_start(c, kind, GH_KERNEL_MODULE_REQUEST, tier);

	if (!e)
		return;
	e->action = action;
	e->denied = action == GA_DENY && kind == GE_DECISION;
	__builtin_memcpy(e->name, name, MODULE_NAME_LEN);
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int guard_kmod(const char *requested, __u8 tier)
{
	char name[MODULE_NAME_LEN] = {};
	struct caller c = {};
	__u32 zero = 0;
	__u8 *action;

	bpf_probe_read_kernel_str(name, sizeof(name), requested);
	caller_load(&c);
	if (caller_is(&c, c.canary_tgid))
		kmod_event(&c, GE_CANARY, tier, GA_NONE, name);

	action = bpf_map_lookup_elem(&kmod_rules, name);
	if (!action)
		action = bpf_map_lookup_elem(&kmod_default, &zero);
	if (!action || *action == GA_NONE || !in_scope(&c))
		return 0;

	kmod_event(&c, GE_DECISION, tier, *action, name);
	return *action == GA_DENY ? -EPERM : 0;
}

SEC("lsm/kernel_module_request")
int BPF_PROG(t1_kernel_module_request, char *kmod_name, int ret)
{
	if (ret)
		return ret;
	return guard_kmod(kmod_name, GT_T1);
}

SEC("fmod_ret/security_kernel_module_request")
int BPF_PROG(t1b_kernel_module_request, char *kmod_name, int ret)
{
	if (ret)
		return ret;
	return guard_kmod(kmod_name, GT_T1B);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";

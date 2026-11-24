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
 * Decision: a rule (per family, for user namespaces, per module name) says
 * NONE, AUDIT or DENY. A matching allow rule (ADR 0004: executable, service
 * and/or user) lets the operation through; the decision event says so.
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
#define MODULE_WORDS (MODULE_NAME_LEN / 8)
/* Allow rules: up to ALLOW_OPS operations, ALLOW_PER_OP identities each. */
#define ALLOW_OPS 256
#define ALLOW_PER_OP 8
#define PATH_COMPONENTS 10
#define PATH_NAME_LEN 32
/* Mount points the path walk may cross, on top of PATH_COMPONENTS names. */
#define PATH_MOUNTS 4
#define BTRFS_SUPER_MAGIC 0x9123683E
#define EXT4_SUPER_MAGIC 0xEF53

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

/* Facts an allow rule can require (bitmask in allow_id.match). */
enum allow_match {
	AM_EXE = 1,
	AM_CGROUP = 2,
	AM_EUID = 4,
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
	/* An allow rule let the operation through. */
	__u8 allowed;
	__u8 reserved[2];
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
	/*
	 * Executable path, for display and for proposing rules; never matched
	 * (ADR 0004). Names leaf first, path[0] being the file itself. Decision
	 * events only.
	 */
	__u8 path_depth;
	/* PATH_COMPLETE, PATH_TOO_DEEP, PATH_NAME_CUT */
	__u8 path_flags;
	__u8 reserved3[6];
	char path[PATH_COMPONENTS][PATH_NAME_LEN];
};

enum path_flag {
	/* The walk reached the root of the mount namespace. */
	PATH_COMPLETE = 1,
	PATH_TOO_DEEP = 2,
	/* A name was longer than PATH_NAME_LEN - 1 and is cut. */
	PATH_NAME_CUT = 4,
};

_Static_assert(sizeof(struct guard_event) == 472, "struct guard_event layout changed");

/*
 * Allow rules (ADR 0004), indexed by the operation they allow. A rule for
 * kernel_module_request without a module name uses an all-zero name and
 * covers every module. Layouts are mirrored by src/guard.rs; keep in sync.
 */
struct allow_key {
	__u8 hook;
	__u8 reserved[3];
	/* socket_create: the address family; 0 otherwise. */
	__u32 family;
	char module[MODULE_NAME_LEN];
};

_Static_assert(sizeof(struct allow_key) == 64, "struct allow_key layout changed");

/* Who an allow rule lets through: every fact set in `match` must agree. */
struct allow_id {
	__u8 match;
	__u8 reserved[3];
	/* Kernel encoding of the device stat(2) reports. */
	__u32 exe_dev;
	__u64 exe_ino;
	__u32 exe_gen;
	__u32 euid;
	__u64 cgroup_id;
};

_Static_assert(sizeof(struct allow_id) == 32, "struct allow_id layout changed");

struct allow_set {
	__u32 count;
	__u32 reserved;
	struct allow_id ids[ALLOW_PER_OP];
};

_Static_assert(sizeof(struct allow_set) == 264, "struct allow_set layout changed");

union module_name {
	char c[MODULE_NAME_LEN];
	__u64 w[MODULE_WORDS];
};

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
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, ALLOW_OPS);
	__type(key, struct allow_key);
	__type(value, struct allow_set);
} allow_rules SEC(".maps");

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

/* Who is asking, as allow rules see it (ADR 0004). */
struct identity {
	__u64 exe_ino;
	__u64 fs_magic;
	__u64 cgroup_id;
	__u32 exe_dev;
	__u32 exe_stat_dev;
	__u32 exe_gen;
	__u32 euid;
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

static __always_inline void identity_load(struct identity *id)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct inode *exe = BPF_CORE_READ(task, mm, exe_file, f_inode);
	struct super_block *sb = BPF_CORE_READ(exe, i_sb);

	id->exe_ino = BPF_CORE_READ(exe, i_ino);
	id->exe_dev = BPF_CORE_READ(sb, s_dev);
	id->exe_gen = BPF_CORE_READ(exe, i_generation);
	id->fs_magic = BPF_CORE_READ(sb, s_magic);
	id->exe_stat_dev = exe_stat_dev(exe, id->exe_dev, id->fs_magic);
	id->euid = BPF_CORE_READ(task, cred, euid.val);
	id->cgroup_id = bpf_get_current_cgroup_id();
}

/* Executables on other filesystems never match by key (ADR 0004). */
static __always_inline int exe_key_usable(const struct identity *id)
{
	return id->exe_stat_dev && (id->fs_magic == EXT4_SUPER_MAGIC || id->fs_magic == BTRFS_SUPER_MAGIC);
}

static __always_inline int id_matches(const struct allow_id *r, const struct identity *id)
{
	if (r->match & AM_EXE) {
		if (!exe_key_usable(id) || r->exe_ino != id->exe_ino || r->exe_dev != id->exe_stat_dev ||
		    r->exe_gen != id->exe_gen)
			return 0;
	}
	if ((r->match & AM_CGROUP) && r->cgroup_id != id->cgroup_id)
		return 0;
	if ((r->match & AM_EUID) && r->euid != id->euid)
		return 0;
	return 1;
}

static __always_inline int set_allows(const struct allow_key *key, const struct identity *id)
{
	struct allow_set *set = bpf_map_lookup_elem(&allow_rules, key);
	int i;

	if (!set)
		return 0;
#pragma clang loop unroll(full)
	for (i = 0; i < ALLOW_PER_OP; i++) {
		if (i >= set->count)
			return 0;
		if (id_matches(&set->ids[i], id))
			return 1;
	}
	return 0;
}

/* One hash lookup per operation (two for modules: exact name, then any). */
static __always_inline int allowlisted(__u8 hook, __u32 family, const union module_name *module,
				       const struct identity *id)
{
	struct allow_key key = {};

	key.hook = hook;
	key.family = family;
	if (hook == GH_KERNEL_MODULE_REQUEST) {
		__builtin_memcpy(key.module, module->c, MODULE_NAME_LEN);
		if (set_allows(&key, id))
			return 1;
		__builtin_memset(key.module, 0, MODULE_NAME_LEN);
	}
	return set_allows(&key, id);
}

/*
 * Walks the executable's dentries up to the root of the mount namespace,
 * crossing mount points, and stores the names leaf first. Bounded and fully
 * unrolled. The result is relative to the caller's mount namespace; userspace
 * accepts it only if the file at that path has the event's key.
 */
static __always_inline void exe_path_fill(struct guard_event *e)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct file *exe = BPF_CORE_READ(task, mm, exe_file);
	struct dentry *d, *parent, *mnt_root;
	struct mount *m, *mp;
	const unsigned char *name;
	__u32 n = 0, len;
	int i;

	if (!exe)
		return;
	d = BPF_CORE_READ(exe, f_path.dentry);
	m = container_of(BPF_CORE_READ(exe, f_path.mnt), struct mount, mnt);

#pragma clang loop unroll(full)
	for (i = 0; i < PATH_COMPONENTS + PATH_MOUNTS; i++) {
		mnt_root = BPF_CORE_READ(m, mnt.mnt_root);
		parent = BPF_CORE_READ(d, d_parent);
		if (d == mnt_root || d == parent) {
			mp = BPF_CORE_READ(m, mnt_parent);
			if (mp == m || !mp) {
				e->path_flags |= PATH_COMPLETE;
				break;
			}
			d = BPF_CORE_READ(m, mnt_mountpoint);
			m = mp;
			continue;
		}
		if (n >= PATH_COMPONENTS) {
			e->path_flags |= PATH_TOO_DEEP;
			break;
		}
		name = BPF_CORE_READ(d, d_name.name);
		len = BPF_CORE_READ(d, d_name.len);
		if (len >= PATH_NAME_LEN)
			e->path_flags |= PATH_NAME_CUT;
		bpf_probe_read_kernel_str(e->path[n], PATH_NAME_LEN, name);
		n++;
		d = parent;
	}
	if (!(e->path_flags & PATH_COMPLETE))
		e->path_flags |= PATH_TOO_DEEP;
	e->path_depth = n;
}

/* Reserves and pre-fills an event; the caller adds hook details and submits. */
static __always_inline struct guard_event *event_start(const struct caller *c, const struct identity *id,
							__u8 kind, __u8 hook, __u8 tier, __u8 action,
							__u8 allowed)
{
	struct guard_event *e = bpf_ringbuf_reserve(&guard_events, sizeof(*e), 0);
	__u32 zero = 0;

	if (!e) {
		__u64 *lost = bpf_map_lookup_elem(&guard_dropped, &zero);

		if (lost)
			__sync_fetch_and_add(lost, 1);
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->exe_ino = id->exe_ino;
	e->exe_dev = id->exe_dev;
	e->exe_gen = id->exe_gen;
	e->fs_magic = id->fs_magic;
	e->exe_stat_dev = id->exe_stat_dev;
	e->euid = id->euid;
	e->cgroup_id = id->cgroup_id;
	e->tgid = c->tgid;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->kind = kind;
	e->hook = hook;
	e->tier = tier;
	e->action = action;
	e->allowed = allowed;
	e->denied = kind == GE_DECISION && action == GA_DENY && !allowed;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	if (kind == GE_DECISION)
		exe_path_fill(e);
	return e;
}

/* ---- socket_create ------------------------------------------------------ */

static __always_inline void socket_event(const struct caller *c, const struct identity *id, __u8 kind,
					 __u8 tier, __u8 action, __u8 allowed, int family, int type,
					 int protocol)
{
	struct guard_event *e = event_start(c, id, kind, GH_SOCKET_CREATE, tier, action, allowed);

	if (!e)
		return;
	e->family = family;
	e->type = type;
	e->protocol = protocol;
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int guard_socket(int family, int type, int protocol, int kern, __u8 tier)
{
	union module_name none = {};
	struct identity id = {};
	struct caller c = {};
	__u8 *action;
	__u8 allowed;
	__u32 key;

	/* Sockets the kernel creates for itself are never filtered. */
	if (kern)
		return 0;
	caller_load(&c);
	if (caller_is(&c, c.canary_tgid)) {
		identity_load(&id);
		socket_event(&c, &id, GE_CANARY, tier, GA_NONE, 0, family, type, protocol);
	}

	if (family < 0 || family >= MAX_FAMILY)
		return 0;
	key = family;
	action = bpf_map_lookup_elem(&socket_rules, &key);
	if (!action || *action == GA_NONE || !in_scope(&c))
		return 0;

	identity_load(&id);
	allowed = allowlisted(GH_SOCKET_CREATE, family, &none, &id);
	socket_event(&c, &id, GE_DECISION, tier, *action, allowed, family, type, protocol);
	return *action == GA_DENY && !allowed ? -EPERM : 0;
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

static __always_inline void userns_event(const struct caller *c, const struct identity *id, __u8 kind,
					 __u8 tier, __u8 action, __u8 allowed)
{
	struct guard_event *e = event_start(c, id, kind, GH_USERNS_CREATE, tier, action, allowed);

	if (!e)
		return;
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int guard_userns(__u8 tier)
{
	union module_name none = {};
	struct identity id = {};
	struct caller c = {};
	__u32 zero = 0;
	__u8 *action;
	__u8 allowed;

	caller_load(&c);
	if (caller_is(&c, c.canary_tgid)) {
		identity_load(&id);
		userns_event(&c, &id, GE_CANARY, tier, GA_NONE, 0);
	}

	action = bpf_map_lookup_elem(&userns_rule, &zero);
	if (!action || *action == GA_NONE || !in_scope(&c))
		return 0;

	identity_load(&id);
	allowed = allowlisted(GH_USERNS_CREATE, 0, &none, &id);
	userns_event(&c, &id, GE_DECISION, tier, *action, allowed);
	return *action == GA_DENY && !allowed ? -EPERM : 0;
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

static __always_inline void kmod_event(const struct caller *c, const struct identity *id, __u8 kind,
				       __u8 tier, __u8 action, __u8 allowed, const union module_name *name)
{
	struct guard_event *e = event_start(c, id, kind, GH_KERNEL_MODULE_REQUEST, tier, action, allowed);

	if (!e)
		return;
	__builtin_memcpy(e->name, name->c, MODULE_NAME_LEN);
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int guard_kmod(const char *requested, __u8 tier)
{
	union module_name name = {};
	struct identity id = {};
	struct caller c = {};
	__u32 zero = 0;
	__u8 *action;
	__u8 allowed;

	bpf_probe_read_kernel_str(name.c, sizeof(name.c), requested);
	caller_load(&c);
	if (caller_is(&c, c.canary_tgid)) {
		identity_load(&id);
		kmod_event(&c, &id, GE_CANARY, tier, GA_NONE, 0, &name);
	}

	action = bpf_map_lookup_elem(&kmod_rules, name.c);
	if (!action)
		action = bpf_map_lookup_elem(&kmod_default, &zero);
	if (!action || *action == GA_NONE || !in_scope(&c))
		return 0;

	identity_load(&id);
	allowed = allowlisted(GH_KERNEL_MODULE_REQUEST, 0, &name, &id);
	kmod_event(&c, &id, GE_DECISION, tier, *action, allowed, &name);
	return *action == GA_DENY && !allowed ? -EPERM : 0;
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

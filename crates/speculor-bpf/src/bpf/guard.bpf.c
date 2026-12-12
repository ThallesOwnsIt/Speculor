// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Speculor guard programs.
 *
 * One decision function per hook, each attachable two ways:
 *   T1  - BPF-LSM program on the hook          (lsm/<hook>)
 *   T1b - fmod_ret program on security_<fn>     (works without "bpf" in the
 *                                                active LSM list)
 * The loader enables at most one program per hook.
 *
 * Hooks:
 *   socket_create          address family, type, protocol (scalars); also the
 *                          operations cut inside user namespaces
 *   userns_create          creation of a user namespace (kernel 6.1+)
 *   io_uring               creation of an io_uring: the hook of io_uring_setup
 *                          (6.15+), or before it the ring's anonymous inode
 *   kernel_module_request  module autoload, by requested name; with the
 *                          matrix enabled, decided by origin
 *   kernel_read_file       module loads (READING_MODULE, _COMPRESSED): integrity gate and
 *                          shield blocks (load stage)
 *   bprm_check_security    execs started by the kernel's usermode helper:
 *                          only trusted files (executor stage)
 *   socket_setsockopt      x_tables configuration (iptables, ip6tables,
 *                          arptables, ebtables) on a socket of a network
 *                          namespace owned by a user namespace
 *   fs_context_parse_param mount parameters, both mount APIs, for a mount
 *                          set up from a user namespace: filesystems only
 *                          the host can mount, and named types
 *
 * Decision: a rule (per family, for user namespaces, per module name) says
 * NONE, AUDIT or DENY. A matching allow rule (executable, service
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
/* Directory levels the path walk follows (names beyond PATH_COMPONENTS are
 * walked and checked but not stored), and mount points it may cross. */
#define PATH_WALK 16
#define PATH_MOUNTS 4
/* Kernel return addresses kept for kernel_module_request events. */
#define STACK_FRAMES 16
#define PF_WQ_WORKER 0x00000020
#define PF_KTHREAD 0x00200000
#define CAP_SYS_MODULE 16
#define SOL_IP 0
#define SOL_IPV6 41
#define SOL_TCP 6
#define TCP_ULP 31
#define NETLINK_ROUTE 0
#define NLMSG_HDRLEN 16
/* Messages of one netlink send the program walks; a longer batch on a
 * network a user namespace owns is refused whole while the cut is on. */
#define NETLINK_SEND_MAX_MSGS 64
/* include/linux/fs.h: the filesystem can be mounted by root in a user
 * namespace. */
#define FS_USERNS_MOUNT 8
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
	GH_KERNEL_READ_FILE = 4,
	GH_BPRM_CHECK = 5,
	GH_SOCKET_SETSOCKOPT = 6,
	GH_FS_PARAM = 7,
	GH_NETLINK_SEND = 8,
	GH_FILE_IOCTL = 9,
	GH_IO_URING = 10,
};

/* Origin classes of the request matrix, in events. */
enum kmod_class {
	KC_USER_PRIV = 1,
	KC_USER_UNPRIV = 2,
	KC_KERNEL_INTERNAL = 3,
	KC_KERNEL_HANDOFF = 4,
	KC_KERNEL_UNKNOWN = 5,
};

/* Event `reason` bits. */
enum guard_reason {
	/* kernel_module_request: the module is in the risky class. */
	GR_RISKY = 1,
	/* kernel_read_file, bprm_check_security: the file failed the
	 * integrity check (not in the trusted tree, or writable by others). */
	GR_UNTRUSTED = 2,
	/* kernel_read_file: an active shield blocks this module. */
	GR_BLOCKED = 4,
	/* socket_create, socket_setsockopt: cut only inside a network namespace
	 * owned by a user namespace (userns_inside). */
	GR_USERNS = 8,
	/* fs_context_parse_param: a filesystem only the host can mount (no
	 * FS_USERNS_MOUNT), so the mount could never succeed from here. */
	GR_HOSTFS = 16,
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
	/* Identity facts. */
	__u64 cgroup_id;
	__u64 fs_magic;
	__u32 exe_gen;
	/* Device stat(2) reports for the executable: the btrfs subvolume's
	 * anonymous device on btrfs, the superblock's elsewhere. 0 = unknown. */
	__u32 exe_stat_dev;
	__u32 euid;
	__u32 reserved2;
	/*
	 * Executable path, for display and for proposing rules; never matched.
	 * Names leaf first, path[0] being the file itself. Decision
	 * events only.
	 */
	__u8 path_depth;
	/* PATH_COMPLETE, PATH_TOO_DEEP, PATH_NAME_CUT */
	__u8 path_flags;
	__u8 reserved3[6];
	char path[PATH_COMPONENTS][PATH_NAME_LEN];
	/* Origin facts, decision events only. */
	__u8 origin; /* OR_* bits */
	/* Frames in `stack`; kernel_module_request only. */
	__u8 stack_depth;
	/* Request matrix origin class (KC_*), when the matrix decided. */
	__u8 kclass;
	/* GR_* bits explaining the decision. */
	__u8 reason;
	__u8 reserved4[4];
	__u64 cap_effective;
	/*
	 * Kernel threads: the work function a workqueue worker is running, or
	 * the kthread's thread function. 0 when unknown. Not forgeable from
	 * userspace.
	 */
	__u64 kfunc;
	/* Kernel call chain that reached the hook, innermost first. */
	__u64 stack[STACK_FRAMES];
};

enum origin_flag {
	OR_KTHREAD = 1,
	OR_WQ_WORKER = 2,
	/* Credentials belong to the initial user namespace. */
	OR_INIT_USERNS = 4,
	/* CAP_SYS_MODULE effective in the initial user namespace: the caller
	 * could load modules itself, so autoload gives it nothing. */
	OR_CAP_SYS_MODULE = 8,
};

enum path_flag {
	/* The walk reached the root of the mount namespace. */
	PATH_COMPLETE = 1,
	PATH_TOO_DEEP = 2,
	/* A name was longer than PATH_NAME_LEN - 1 and is cut. */
	PATH_NAME_CUT = 4,
	/* The file is not owned by root, or group/others may write it. */
	PATH_UNTRUSTED_FILE = 8,
	/* Same for a directory above it. */
	PATH_UNTRUSTED_DIR = 16,
	/* The walk ended at /lib/modules or /usr/lib/modules. */
	PATH_MODULE_TREE = 32,
};

_Static_assert(sizeof(struct guard_event) == 624, "struct guard_event layout changed");

/*
 * Allow rules, indexed by the operation they allow. A rule for
 * kernel_module_request without a module name uses an all-zero name and
 * covers every module. Layouts are mirrored by src/guard.rs; keep in sync.
 */
struct allow_key {
	__u8 hook;
	/* socket_create: 1 when the rule names a protocol, 0 for any protocol. */
	__u8 has_protocol;
	__u8 reserved[2];
	/* socket_create: the address family; 0 otherwise. */
	__u32 family;
	/* socket_create, when has_protocol: the protocol. */
	__s32 protocol;
	__u32 reserved2;
	char module[MODULE_NAME_LEN];
};

_Static_assert(sizeof(struct allow_key) == 72, "struct allow_key layout changed");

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

/*
 * Socket operations cut for callers inside a user namespace,
 * by family and protocol; USERNS_ANY_PROTOCOL covers every protocol of the
 * family. These are capability-gated surfaces (nf_tables needs
 * CAP_NET_ADMIN) that an unprivileged user reaches only through a user
 * namespace; callers in the initial user namespace keep them. Layout
 * mirrored by src/guard.rs.
 */
#define USERNS_ANY_PROTOCOL (-1)

/* Families with at least one entry in userns_inside: the common case (none)
 * costs one array lookup per socket. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_FAMILY);
	__type(key, __u32);
	__type(value, __u8);
} userns_families SEC(".maps");

struct userns_op {
	__u32 family;
	__s32 protocol;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct userns_op);
	__type(value, __u8);
} userns_inside SEC(".maps");

/*
 * Transport protocols cut for everyone inside a family that stays open
 * (SCTP and DCCP over IPv4 and IPv6), keyed like userns_inside. The
 * family is flagged in protocol_families, so a socket of any other family
 * costs one array lookup. Layout mirrored by src/guard.rs.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_FAMILY);
	__type(key, __u32);
	__type(value, __u8);
} protocol_families SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32);
	__type(key, struct userns_op);
	__type(value, __u8);
} socket_protocols SEC(".maps");

/*
 * Socket options cut the same way, by level and option name:
 * the legacy netfilter configuration (x_tables), the setsockopt twin of
 * NETLINK_NETFILTER. Layout mirrored by src/guard.rs.
 */
struct sockopt_key {
	__s32 level;
	__s32 optname;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32);
	__type(key, struct sockopt_key);
	__type(value, __u8);
} userns_sockopt SEC(".maps");

/*
 * Traffic control configuration (qdiscs, classes, filters, actions, chains
 * over rtnetlink) on networks owned by a user namespace: the
 * action, in one slot. The message types are fixed in tc_config_type().
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} netsched_cut SEC(".maps");

/*
 * Socket options cut for everyone, same key: TCP upper-layer protocols
 * (TCP_ULP: kTLS, ESP over TCP, SMC). The hook does not see the option's
 * value, so a cut on TCP_ULP covers every ULP.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	__type(key, struct sockopt_key);
	__type(value, __u8);
} sockopt_rules SEC(".maps");

/*
 * Mounts set up from a user namespace: filesystem types cut by
 * name, and in fs_cfg the action for every filesystem only the host can
 * mount. Layouts mirrored by src/guard.rs.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32);
	__type(key, char[MODULE_NAME_LEN]);
	__type(value, __u8);
} userns_fs SEC(".maps");

struct fs_cfg {
	__u8 host_only;
	__u8 reserved[7];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct fs_cfg);
} fs_cfg SEC(".maps");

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

/*
 * Request matrix. Each cell is the action for a request nobody
 * authorized, by origin and by module class ([0] other, [1] risky).
 * Authorized requests (an allow rule, an approved kernel pair) are always
 * let through. Layout mirrored by src/guard.rs (KmodMatrix).
 */
struct kmod_matrix {
	__u8 enabled;
	__u8 user_priv[2];
	__u8 user_unpriv[2];
	__u8 kernel_internal[2];
	__u8 kernel_handoff[2];
	__u8 kernel_unknown[2];
	__u8 reserved[5];
};

_Static_assert(sizeof(struct kmod_matrix) == 16, "struct kmod_matrix layout changed");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct kmod_matrix);
} kmod_matrix SEC(".maps");

/* Risky module names: exact names and prefixes (longest-prefix match). */
struct mod_prefix {
	__u32 prefixlen;
	char name[MODULE_NAME_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 256);
	__type(key, struct mod_prefix);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} kmod_risky SEC(".maps");

/* Kernel functions that serve user requests (origin H), by address. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, __u8);
} kmod_handoff SEC(".maps");

/* Approved (kernel function, module) pairs; an all-zero name approves any
 * module for that function. */
struct kpair {
	__u64 kfunc;
	char module[MODULE_NAME_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct kpair);
	__type(value, __u8);
} kmod_kernel_ok SEC(".maps");

/* Load and executor stages. Layout mirrored by src/guard.rs. */
struct load_cfg {
	/* Module file outside the trusted tree, or writable by others. */
	__u8 integrity;
	/* Module named by an active shield. */
	__u8 blocked;
	/* Usermode-helper exec of a file not owned by root or writable by
	 * others (the modprobe_path overwrite). */
	__u8 executor;
	__u8 reserved[5];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct load_cfg);
} load_cfg SEC(".maps");

/* Modules blocked by active shields, by module name ('_' for '-'), each
 * with its action: a shield in audit and one enforced can block different
 * modules. load_cfg.blocked holds the strongest, for the early exit. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, char[MODULE_NAME_LEN]);
	__type(value, __u8);
} blocked_modules SEC(".maps");

/*
 * Per-CPU scratch event for decisions that depend on the path walk. A full
 * ring buffer must not decide them, or flooding it with events would open
 * the gates; the event is copied out afterwards, and lost if it does not
 * fit.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct guard_event);
} scratch SEC(".maps");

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

/*
 * Aggregation: while enabled, a decision that agrees in
 * operation, identity and verdict with one already reported since the
 * agent last drained the map is only counted, not reported again (no event,
 * no path walk). The agent drains the map periodically, reporting the
 * counts and letting the next occurrence be reported in full. Verdicts never
 * depend on it. socket_create, userns_create, io_uring, socket_setsockopt and
 * fs_context_parse_param use it; module requests, module loads and
 * usermode-helper execs are rare and always reported. Layouts mirrored by
 * src/guard.rs (AggKey).
 */
struct agg_key {
	__u8 hook;
	__u8 action;
	__u8 allowed;
	__u8 reason;
	__u32 euid;
	__s32 family;
	__s32 type;
	__s32 protocol;
	__u32 exe_stat_dev;
	__u64 exe_ino;
	__u32 exe_gen;
	__u32 reserved;
	__u64 cgroup_id;
	char name[MODULE_NAME_LEN];
};

_Static_assert(sizeof(struct agg_key) == 104, "struct agg_key layout changed");

struct agg_val {
	__u64 count;
	__u64 last_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct agg_key);
	__type(value, struct agg_val);
} agg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} agg_on SEC(".maps");

struct caller {
	__u32 tgid;
	__u32 ptgid;
	__u32 target_tgid;
	__u32 canary_tgid;
};

/* Who is asking, as allow rules see it. */
struct identity {
	__u64 exe_ino;
	__u64 fs_magic;
	__u64 cgroup_id;
	__u32 exe_dev;
	__u32 exe_stat_dev;
	__u32 exe_gen;
	__u32 euid;
};

/*
 * The verdict as a constant return. The barrier keeps the compiler from
 * turning `deny ? -EPERM : 0` into a negation of a 0/1 value, which the
 * 6.12+ verifier cannot bound when it checks that LSM programs return a
 * value in [-4095, 0].
 */
static __always_inline int verdict(int deny)
{
	asm volatile("" : "+r"(deny));
	if (deny)
		return -EPERM;
	return 0;
}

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
 * Whether the canary is armed: only during a self-test. The hot hooks check
 * this (one array lookup) before loading the caller, which they otherwise
 * need only once a rule matched.
 */
static __always_inline int canary_armed(void)
{
	__u32 zero = 0;
	struct guard_scope *scope = bpf_map_lookup_elem(&guard_scope, &zero);

	return scope && scope->canary_tgid;
}

/*
 * The device stat(2) reports for an inode. btrfs reports a per-subvolume
 * anonymous device; inode numbers repeat across subvolumes of one
 * superblock, so the superblock device alone is not an identity.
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

/* Executables on other filesystems never match by key. */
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

/*
 * One hash lookup per operation, two for sockets (this protocol, then any
 * protocol of the family) and for modules (this name, then any module).
 */
static __always_inline int allowlisted(__u8 hook, __u32 family, int protocol,
				       const union module_name *module, const struct identity *id)
{
	struct allow_key key = {};

	key.hook = hook;
	key.family = family;
	if (hook == GH_SOCKET_CREATE) {
		key.has_protocol = 1;
		key.protocol = protocol;
		if (set_allows(&key, id))
			return 1;
		key.has_protocol = 0;
		key.protocol = 0;
	}
	if (hook == GH_KERNEL_MODULE_REQUEST || hook == GH_FS_PARAM || hook == GH_SOCKET_SETSOCKOPT) {
		__builtin_memcpy(key.module, module->c, MODULE_NAME_LEN);
		if (set_allows(&key, id))
			return 1;
		__builtin_memset(key.module, 0, MODULE_NAME_LEN);
	}
	return set_allows(&key, id);
}

static __always_inline int name_is(struct dentry *d, const char *want, __u32 want_len)
{
	char buf[8] = {};
	int i;

	if (!d || BPF_CORE_READ(d, d_name.len) != want_len)
		return 0;
	bpf_probe_read_kernel_str(buf, sizeof(buf), BPF_CORE_READ(d, d_name.name));
#pragma clang loop unroll(full)
	for (i = 0; i < 8; i++) {
		if (i >= want_len)
			break;
		if (buf[i] != want[i])
			return 0;
	}
	return 1;
}

/*
 * Walks a file's dentries up to the root of the mount namespace, crossing
 * mount points. Stores up to PATH_COMPONENTS names, leaf first, and checks
 * every level on the way: owner root, not writable by group or others
 * (PATH_UNTRUSTED_*), and whether the walk ends at /lib/modules or
 * /usr/lib/modules (PATH_MODULE_TREE). Names are relative to the caller's
 * mount namespace; userspace accepts a path only if the file there has the
 * event's key.
 *
 * A global (non-static, not inlined) function: the verifier checks it once,
 * on its own, instead of again inside every program and branch that calls
 * it. Inlined, it pushed kernel_module_request past the complexity limit of
 * the 5.15 and 6.1 verifiers (E2BIG). `fileptr` is a plain number because
 * global functions cannot take kernel pointers before 6.x.
 */
__attribute__((noinline)) int path_fill(struct guard_event *e, __u64 fileptr)
{
	struct file *f = (struct file *)fileptr;
	struct dentry *d, *parent, *mnt_root, *t0 = 0, *t1 = 0, *t2 = 0;
	struct mount *m, *mp;
	const unsigned char *name;
	struct inode *ino;
	__u32 n = 0, len, uid, crossed = 0;
	__u16 mode;
	int i;

	if (!e)
		return 0;
	e->path_depth = 0;
	e->path_flags = 0;
	if (!f)
		return 0;
	d = BPF_CORE_READ(f, f_path.dentry);
	m = container_of(BPF_CORE_READ(f, f_path.mnt), struct mount, mnt);

#pragma clang loop unroll(full)
	for (i = 0; i < PATH_WALK + PATH_MOUNTS; i++) {
		/* A mountpoint's own inode is hidden under the mount and plays
		 * no part in resolving the path; the mounted root, checked one
		 * step earlier, does. */
		if (!crossed) {
			ino = BPF_CORE_READ(d, d_inode);
			uid = BPF_CORE_READ(ino, i_uid.val);
			mode = BPF_CORE_READ(ino, i_mode);
			if (uid != 0 || (mode & 0022))
				e->path_flags |= i == 0 ? PATH_UNTRUSTED_FILE : PATH_UNTRUSTED_DIR;
		}
		crossed = 0;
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
			crossed = 1;
			continue;
		}
		if (n < PATH_COMPONENTS) {
			name = BPF_CORE_READ(d, d_name.name);
			len = BPF_CORE_READ(d, d_name.len);
			if (len >= PATH_NAME_LEN)
				e->path_flags |= PATH_NAME_CUT;
			bpf_probe_read_kernel_str(e->path[n], PATH_NAME_LEN, name);
		} else {
			e->path_flags |= PATH_TOO_DEEP;
		}
		t2 = t1;
		t1 = t0;
		t0 = d;
		n++;
		d = parent;
	}
	if (!(e->path_flags & PATH_COMPLETE)) {
		e->path_flags |= PATH_TOO_DEEP;
	} else if ((name_is(t0, "usr", 3) && name_is(t1, "lib", 3) && name_is(t2, "modules", 7)) ||
		   (name_is(t0, "lib", 3) && name_is(t1, "modules", 7))) {
		e->path_flags |= PATH_MODULE_TREE;
	}
	e->path_depth = n < PATH_COMPONENTS ? n : PATH_COMPONENTS;
	return 0;
}

/*
 * Who is behind the operation: kernel thread or not, the kernel
 * function a kernel thread runs, and whether the credentials could load a
 * module directly. Kernel threads run with the kernel's full credentials,
 * so for them the capability bits say nothing about the origin.
 */
struct origin_facts {
	__u64 caps;
	__u64 kfunc;
	__u8 flags;
};

static __always_inline void origin_read(struct origin_facts *of)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	const struct cred *cred = BPF_CORE_READ(task, cred);
	unsigned int flags = BPF_CORE_READ(task, flags);
	struct kthread *k;
	struct worker *w;

	/* kernel_cap_t is u32[2] before 6.3 and u64 after: same 8 bytes. */
	bpf_core_read(&of->caps, sizeof(of->caps), &cred->cap_effective);
	if (BPF_CORE_READ(cred, user_ns, level) == 0) {
		of->flags |= OR_INIT_USERNS;
		if (of->caps & (1ULL << CAP_SYS_MODULE))
			of->flags |= OR_CAP_SYS_MODULE;
	}
	if (!(flags & PF_KTHREAD))
		return;
	of->flags |= OR_KTHREAD;
	/* struct kthread hangs off worker_private since 5.17, off
	 * set_child_tid before. */
	if (bpf_core_field_exists(task->worker_private))
		k = BPF_CORE_READ(task, worker_private);
	else
		k = (struct kthread *)BPF_CORE_READ(task, set_child_tid);
	if (!k)
		return;
	if (flags & PF_WQ_WORKER) {
		of->flags |= OR_WQ_WORKER;
		w = BPF_CORE_READ(k, data);
		if (w)
			of->kfunc = (__u64)BPF_CORE_READ(w, current_func);
	} else if (bpf_core_field_exists(k->threadfn)) {
		of->kfunc = (__u64)BPF_CORE_READ(k, threadfn);
	}
}

static __always_inline void origin_fill(struct guard_event *e)
{
	struct origin_facts of = {};

	origin_read(&of);
	e->origin = of.flags;
	e->cap_effective = of.caps;
	e->kfunc = of.kfunc;
}

static __always_inline void event_lost(void)
{
	__u32 zero = 0;
	__u64 *lost = bpf_map_lookup_elem(&guard_dropped, &zero);

	if (lost)
		__sync_fetch_and_add(lost, 1);
}

/*
 * 1 if an equal decision was already reported since the last drain (it is
 * counted), 0 if this one must be reported (it is now recorded). Off
 * unless the agent enabled aggregation.
 */
static __always_inline int already_reported(__u8 hook, __u8 action, __u8 allowed, __u8 reason,
					    const struct identity *id, int family, int type,
					    int protocol, const union module_name *name)
{
	struct agg_val fresh = {};
	struct agg_key k = {};
	struct agg_val *v;
	__u32 zero = 0;
	__u8 *on = bpf_map_lookup_elem(&agg_on, &zero);

	if (!on || !*on)
		return 0;
	k.hook = hook;
	k.action = action;
	k.allowed = allowed;
	k.reason = reason;
	k.euid = id->euid;
	k.family = family;
	k.type = type;
	k.protocol = protocol;
	k.exe_stat_dev = id->exe_stat_dev;
	k.exe_ino = id->exe_ino;
	k.exe_gen = id->exe_gen;
	k.cgroup_id = id->cgroup_id;
	if (name)
		__builtin_memcpy(k.name, name->c, MODULE_NAME_LEN);
	v = bpf_map_lookup_elem(&agg, &k);
	if (v) {
		__sync_fetch_and_add(&v->count, 1);
		v->last_ns = bpf_ktime_get_ns();
		return 1;
	}
	fresh.last_ns = bpf_ktime_get_ns();
	bpf_map_update_elem(&agg, &k, &fresh, BPF_NOEXIST);
	return 0;
}

/* Fills the common part of an event. */
static __always_inline void event_fill(struct guard_event *e, const struct caller *c,
				       const struct identity *id, __u8 kind, __u8 hook, __u8 tier,
				       __u8 action, __u8 allowed)
{
	struct task_struct *task;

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
	if (kind == GE_DECISION) {
		task = (struct task_struct *)bpf_get_current_task();
		path_fill(e, (__u64)BPF_CORE_READ(task, mm, exe_file));
		origin_fill(e);
	}
}

/* Reserves and pre-fills an event; the caller adds hook details and submits. */
static __always_inline struct guard_event *event_start(const struct caller *c, const struct identity *id,
							__u8 kind, __u8 hook, __u8 tier, __u8 action,
							__u8 allowed)
{
	struct guard_event *e = bpf_ringbuf_reserve(&guard_events, sizeof(*e), 0);

	if (!e) {
		event_lost();
		return 0;
	}
	event_fill(e, c, id, kind, hook, tier, action, allowed);
	return e;
}

/* The per-CPU scratch event, pre-filled. Copy it out with event_output. */
static __always_inline struct guard_event *scratch_start(const struct caller *c, const struct identity *id,
							  __u8 kind, __u8 hook, __u8 tier)
{
	__u32 zero = 0;
	struct guard_event *e = bpf_map_lookup_elem(&scratch, &zero);

	if (e)
		event_fill(e, c, id, kind, hook, tier, GA_NONE, 0);
	return e;
}

static __always_inline void event_output(struct guard_event *e)
{
	if (bpf_ringbuf_output(&guard_events, e, sizeof(*e), 0))
		event_lost();
}

/* ---- socket_create ------------------------------------------------------ */

static __always_inline void socket_event(const struct caller *c, const struct identity *id, __u8 kind,
					 __u8 tier, __u8 action, __u8 allowed, int family, int type,
					 int protocol, __u8 reason)
{
	struct guard_event *e = event_start(c, id, kind, GH_SOCKET_CREATE, tier, action, allowed);

	if (!e)
		return;
	e->family = family;
	e->type = type;
	e->protocol = protocol;
	e->reason = reason;
	bpf_ringbuf_submit(e, 0);
}

/*
 * The rule for a socket created in a network namespace owned by a user
 * namespace other than the initial one, or 0. That owner is
 * what the kernel checks CAP_NET_ADMIN against, and the only way an
 * unprivileged user holds it. A new socket belongs to the creator's network
 * namespace; one owned by a child user namespace can only be entered from
 * inside it, so every caller this matches lives in a user namespace, while
 * a process in a user namespace that shares the host's network (a service
 * with PrivateUsers=) is left alone: the kernel refuses it nf_tables.
 */
static __always_inline __u8 *userns_inside_rule(int family, int protocol)
{
	struct task_struct *task;
	struct userns_op op = {};
	__u32 key = family;
	__u8 *any = bpf_map_lookup_elem(&userns_families, &key);
	__u8 *action;

	if (!any || !*any)
		return 0;
	op.family = family;
	op.protocol = protocol;
	action = bpf_map_lookup_elem(&userns_inside, &op);
	if (!action) {
		op.protocol = USERNS_ANY_PROTOCOL;
		action = bpf_map_lookup_elem(&userns_inside, &op);
	}
	if (!action)
		return 0;
	task = (struct task_struct *)bpf_get_current_task();
	if (BPF_CORE_READ(task, nsproxy, net_ns, user_ns, level) == 0)
		return 0;
	return action;
}

/*
 * The transport an IPv4 or IPv6 socket gets. Protocol 0 takes the first
 * protocol registered for the type: SCTP for SOCK_SEQPACKET, DCCP for
 * SOCK_DCCP, so socket(AF_INET, SOCK_SEQPACKET, 0) is SCTP although it
 * names no protocol. Raw sockets reach no transport (-1). Other families
 * keep the protocol as given.
 */
static __always_inline int inet_protocol(int family, int type, int protocol)
{
	if (family != 2 /* AF_INET */ && family != 10 /* AF_INET6 */)
		return protocol;
	type &= 0xf; /* SOCK_TYPE_MASK */
	if (type == 3 /* SOCK_RAW */)
		return -1;
	if (protocol == 0) {
		if (type == 5 /* SOCK_SEQPACKET */)
			return 132; /* IPPROTO_SCTP */
		if (type == 6 /* SOCK_DCCP */)
			return 33; /* IPPROTO_DCCP */
	}
	return protocol;
}

/* The rule for a transport protocol cut for everyone, or 0. */
static __always_inline __u8 *protocol_rule(int family, int protocol)
{
	struct userns_op op = {};
	__u32 key = family;
	__u8 *any = bpf_map_lookup_elem(&protocol_families, &key);

	if (!any || !*any || protocol < 0)
		return 0;
	op.family = family;
	op.protocol = protocol;
	return bpf_map_lookup_elem(&socket_protocols, &op);
}

static __always_inline int guard_socket(int family, int type, int protocol, int kern, __u8 tier)
{
	union module_name none = {};
	struct identity id = {};
	struct caller c = {};
	__u8 *action;
	__u8 allowed;
	__u8 reason = 0;
	int transport;
	__u32 key;

	/* Sockets the kernel creates for itself are never filtered. */
	if (kern)
		return 0;
	if (canary_armed()) {
		caller_load(&c);
		if (caller_is(&c, c.canary_tgid)) {
			identity_load(&id);
			socket_event(&c, &id, GE_CANARY, tier, GA_NONE, 0, family, type, protocol,
				     0);
		}
	}

	if (family < 0 || family >= MAX_FAMILY)
		return 0;
	/* Decisions, rules and events name the transport the socket gets. */
	transport = inet_protocol(family, type, protocol);
	if (transport >= 0)
		protocol = transport;
	key = family;
	action = bpf_map_lookup_elem(&socket_rules, &key);
	if (!action || *action == GA_NONE)
		/* The family stays open; maybe this transport is cut. */
		action = protocol_rule(family, transport);
	if (!action || *action == GA_NONE) {
		/* Not cut for everyone; maybe inside user namespaces. */
		action = userns_inside_rule(family, protocol);
		reason = GR_USERNS;
	}
	if (!action || *action == GA_NONE)
		return 0;
	caller_load(&c);
	if (!in_scope(&c))
		return 0;

	identity_load(&id);
	allowed = allowlisted(GH_SOCKET_CREATE, family, protocol, &none, &id);
	if (!already_reported(GH_SOCKET_CREATE, *action, allowed, reason, &id, family, type, protocol,
			      0))
		socket_event(&c, &id, GE_DECISION, tier, *action, allowed, family, type, protocol,
			     reason);
	return verdict(*action == GA_DENY && !allowed);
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

/* ---- netlink_send --------------------------------------------------------- */

/* RTM_{NEW,DEL}{QDISC,TCLASS,TFILTER,ACTION,CHAIN}: changing traffic control. */
static __always_inline int tc_config_type(__u16 type)
{
	switch (type) {
	case 36: /* RTM_NEWQDISC */
	case 37: /* RTM_DELQDISC */
	case 40: /* RTM_NEWTCLASS */
	case 41: /* RTM_DELTCLASS */
	case 44: /* RTM_NEWTFILTER */
	case 45: /* RTM_DELTFILTER */
	case 48: /* RTM_NEWACTION */
	case 49: /* RTM_DELACTION */
	case 100: /* RTM_NEWCHAIN */
	case 101: /* RTM_DELCHAIN */
		return 1;
	}
	return 0;
}

static __always_inline void netlink_event(const struct caller *c, const struct identity *id, __u8 kind,
					  __u8 tier, __u8 action, __u8 allowed, int protocol,
					  int type, __u8 reason)
{
	struct guard_event *e = event_start(c, id, kind, GH_NETLINK_SEND, tier, action, allowed);

	if (!e)
		return;
	/* The netlink protocol, and in type the message type found (0: more
	 * messages than the program walks). */
	e->family = 16;
	e->type = type;
	e->protocol = protocol;
	e->reason = reason;
	bpf_ringbuf_submit(e, 0);
}

struct nlmsg_head {
	__u32 len;
	__u16 type;
	__u16 flags;
};

static __always_inline int guard_netlink_send(struct sock *sk, struct sk_buff *skb, __u8 tier)
{
	union module_name none = {};
	struct identity id = {};
	struct nlmsg_head h;
	struct caller c = {};
	unsigned char *data;
	__u32 zero = 0;
	__u32 left, off = 0, msglen;
	__u8 *action;
	__u8 allowed;
	int protocol, type = -1, walked_all = 1, i;

	if (canary_armed()) {
		caller_load(&c);
		if (caller_is(&c, c.canary_tgid)) {
			identity_load(&id);
			netlink_event(&c, &id, GE_CANARY, tier, GA_NONE, 0,
				      BPF_CORE_READ(sk, sk_protocol), 0, 0);
		}
	}
	/* Every netlink send passes here: one lookup while nothing is cut. */
	action = bpf_map_lookup_elem(&netsched_cut, &zero);
	if (!action || *action == GA_NONE)
		return 0;
	protocol = BPF_CORE_READ(sk, sk_protocol);
	if (protocol != NETLINK_ROUTE)
		return 0;
	/* The socket's network, as for x_tables: its owner configures it from
	 * outside the user namespace too. */
	if (BPF_CORE_READ(sk, __sk_common.skc_net.net, user_ns, level) == 0)
		return 0;

	/*
	 * Every message of the batch, walked the way netlink_rcv_skb() will
	 * process it: stop at a length the kernel would stop at too, so a
	 * traffic control message cannot hide behind a harmless one.
	 */
	data = BPF_CORE_READ(skb, data);
	left = BPF_CORE_READ(skb, len);
	for (i = 0; i < NETLINK_SEND_MAX_MSGS; i++) {
		if (left < NLMSG_HDRLEN || bpf_probe_read_kernel(&h, sizeof(h), data + off)) {
			walked_all = 0;
			break;
		}
		if (h.len < NLMSG_HDRLEN || h.len > left) {
			walked_all = 0;
			break;
		}
		if (tc_config_type(h.type)) {
			type = h.type;
			break;
		}
		msglen = (h.len + 3) & ~3U;
		if (msglen > left)
			msglen = left;
		off += msglen;
		left -= msglen;
	}
	if (type < 0) {
		if (!walked_all || left < NLMSG_HDRLEN)
			return 0;
		type = 0; /* more messages than walked */
	}

	caller_load(&c);
	if (!in_scope(&c))
		return 0;
	identity_load(&id);
	allowed = allowlisted(GH_NETLINK_SEND, 0, 0, &none, &id);
	if (!already_reported(GH_NETLINK_SEND, *action, allowed, GR_USERNS, &id, 16, type, protocol,
			      0))
		netlink_event(&c, &id, GE_DECISION, tier, *action, allowed, protocol, type, GR_USERNS);
	return verdict(*action == GA_DENY && !allowed);
}

SEC("lsm/netlink_send")
int BPF_PROG(t1_netlink_send, struct sock *sk, struct sk_buff *skb, int ret)
{
	if (ret)
		return ret;
	return guard_netlink_send(sk, skb, GT_T1);
}

SEC("fmod_ret/security_netlink_send")
int BPF_PROG(t1b_netlink_send, struct sock *sk, struct sk_buff *skb, int ret)
{
	if (ret)
		return ret;
	return guard_netlink_send(sk, skb, GT_T1B);
}

/* ---- file_ioctl: setting a terminal's line discipline ------------------- */

#define TIOCSETD 0x5423

/* The action for setting a line discipline, for everyone. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} ldisc_cut SEC(".maps");

static __always_inline void ldisc_event(const struct caller *c, const struct identity *id, __u8 kind,
					__u8 tier, __u8 action, __u8 allowed, int disc)
{
	struct guard_event *e = event_start(c, id, kind, GH_FILE_IOCTL, tier, action, allowed);

	if (!e)
		return;
	/* The discipline asked for, for the record only (-1: unreadable). */
	e->family = disc;
	bpf_ringbuf_submit(e, 0);
}

/*
 * TIOCSETD attaches a line discipline's kernel code (HDLC, GSM 07.10,
 * SLIP, CAN, X.25...) to a terminal. Any user can, on a pseudo-terminal of
 * their own, and a discipline module some root process loaded serves
 * everyone. The cut is the operation itself, whatever discipline is asked
 * for: the number sits in user memory that the kernel reads again after
 * this hook, so a decision based on it could be raced by another thread.
 */
static __always_inline int guard_ldisc(unsigned int cmd, unsigned long arg, __u8 tier)
{
	union module_name none = {};
	struct identity id = {};
	struct caller c = {};
	__u32 zero = 0;
	__u8 *action;
	__u8 allowed;
	int disc = -1;

	/* Every ioctl on the system passes here: one compare for all but one. */
	if (cmd != TIOCSETD)
		return 0;
	if (bpf_probe_read_user(&disc, sizeof(disc), (void *)arg))
		disc = -1;
	if (canary_armed()) {
		caller_load(&c);
		if (caller_is(&c, c.canary_tgid)) {
			identity_load(&id);
			ldisc_event(&c, &id, GE_CANARY, tier, GA_NONE, 0, disc);
		}
	}
	action = bpf_map_lookup_elem(&ldisc_cut, &zero);
	if (!action || *action == GA_NONE)
		return 0;
	caller_load(&c);
	if (!in_scope(&c))
		return 0;
	identity_load(&id);
	allowed = allowlisted(GH_FILE_IOCTL, 0, 0, &none, &id);
	if (!already_reported(GH_FILE_IOCTL, *action, allowed, 0, &id, disc, 0, 0, &none))
		ldisc_event(&c, &id, GE_DECISION, tier, *action, allowed, disc);
	return verdict(*action == GA_DENY && !allowed);
}

SEC("lsm/file_ioctl")
int BPF_PROG(t1_file_ioctl, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
	if (ret)
		return ret;
	return guard_ldisc(cmd, arg, GT_T1);
}

SEC("fmod_ret/security_file_ioctl")
int BPF_PROG(t1b_file_ioctl, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
	if (ret)
		return ret;
	return guard_ldisc(cmd, arg, GT_T1B);
}

/*
 * 32-bit processes on a 64-bit kernel have their own hook since 6.8
 * (before, compat ioctls went through file_ioctl). Loaded only where the
 * kernel has it.
 */
SEC("lsm/file_ioctl_compat")
int BPF_PROG(t1_file_ioctl_compat, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
	if (ret)
		return ret;
	return guard_ldisc(cmd, arg, GT_T1);
}

SEC("fmod_ret/security_file_ioctl_compat")
int BPF_PROG(t1b_file_ioctl_compat, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
	if (ret)
		return ret;
	return guard_ldisc(cmd, arg, GT_T1B);
}

/* ---- socket_setsockopt -------------------------------------------------- */

static __always_inline void sockopt_event(const struct caller *c, const struct identity *id, __u8 kind,
					  __u8 tier, __u8 action, __u8 allowed, int family, int level,
					  int optname, __u8 reason)
{
	struct guard_event *e =
		event_start(c, id, kind, GH_SOCKET_SETSOCKOPT, tier, action, allowed);

	if (!e)
		return;
	/* The socket's family; the option's level and name in type and
	 * protocol. */
	e->family = family;
	e->type = level;
	e->protocol = optname;
	e->reason = reason;
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int guard_setsockopt(struct socket *sock, int level, int optname, __u8 tier)
{
	struct sockopt_key key = {};
	union module_name option = {};
	struct identity id = {};
	struct caller c = {};
	struct sock *sk;
	__u8 *action;
	__u8 allowed;
	__u8 reason = 0;
	int family;

	/*
	 * Every setsockopt passes here; most are at other levels, and of TCP's
	 * options only TCP_ULP can be cut (TCP_NODELAY and the like go by).
	 */
	if (level != SOL_IP && level != SOL_IPV6 && !(level == SOL_TCP && optname == TCP_ULP))
		return 0;
	sk = BPF_CORE_READ(sock, sk);
	if (canary_armed()) {
		caller_load(&c);
		if (caller_is(&c, c.canary_tgid)) {
			identity_load(&id);
			family = BPF_CORE_READ(sk, __sk_common.skc_family);
			sockopt_event(&c, &id, GE_CANARY, tier, GA_NONE, 0, family, level, optname,
				      0);
		}
	}
	key.level = level;
	key.optname = optname;
	action = bpf_map_lookup_elem(&sockopt_rules, &key);
	if (!action || *action == GA_NONE) {
		/* Not cut for everyone; maybe inside user namespaces. */
		action = bpf_map_lookup_elem(&userns_sockopt, &key);
		reason = GR_USERNS;
	}
	if (!action || *action == GA_NONE)
		return 0;
	caller_load(&c);
	if (!in_scope(&c))
		return 0;
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	/*
	 * The socket's network namespace, not the caller's credentials: the
	 * owner of a user namespace holds every capability in it from the
	 * outside too, so a socket handed out of the namespace (SCM_RIGHTS)
	 * could be configured from the initial one.
	 */
	if (reason == GR_USERNS && BPF_CORE_READ(sk, __sk_common.skc_net.net, user_ns, level) == 0)
		return 0;

	/* Allow rules name the option ("tcp-ulp", "xtables") or none. */
	if (level == SOL_TCP)
		__builtin_memcpy(option.c, "tcp-ulp", 8);
	else
		__builtin_memcpy(option.c, "xtables", 8);
	identity_load(&id);
	allowed = allowlisted(GH_SOCKET_SETSOCKOPT, 0, 0, &option, &id);
	if (!already_reported(GH_SOCKET_SETSOCKOPT, *action, allowed, reason, &id, family, level,
			      optname, 0))
		sockopt_event(&c, &id, GE_DECISION, tier, *action, allowed, family, level, optname,
			      reason);
	return verdict(*action == GA_DENY && !allowed);
}

SEC("lsm/socket_setsockopt")
int BPF_PROG(t1_socket_setsockopt, struct socket *sock, int level, int optname, int ret)
{
	if (ret)
		return ret;
	return guard_setsockopt(sock, level, optname, GT_T1);
}

SEC("fmod_ret/security_socket_setsockopt")
int BPF_PROG(t1b_socket_setsockopt, struct socket *sock, int level, int optname, int ret)
{
	if (ret)
		return ret;
	return guard_setsockopt(sock, level, optname, GT_T1B);
}

/* ---- fs_context_parse_param --------------------------------------------- */

static __always_inline void fs_event(const struct caller *c, const struct identity *id, __u8 kind,
				     __u8 tier, __u8 action, __u8 allowed,
				     const union module_name *type, __u8 reason)
{
	struct guard_event *e = event_start(c, id, kind, GH_FS_PARAM, tier, action, allowed);

	if (!e)
		return;
	/* The filesystem type, in the module name field. */
	__builtin_memcpy(e->name, type->c, MODULE_NAME_LEN);
	e->reason = reason;
	bpf_ringbuf_submit(e, 0);
}

/*
 * Every mount parameter, from mount(2) or fsconfig(2), reaches this hook
 * before the filesystem parses it. What counts is who created the mount
 * context (fc->cred, kept when the context is handed over a socket), not
 * the caller, and not fc->user_ns: cgroup sets that to its cgroup
 * namespace's owner, the initial one unless a new cgroup namespace was
 * made, yet the parameters reach cgroup v1's parser all the same. The check
 * that the filesystem may be mounted from a user namespace at all comes
 * only later (FSCONFIG_CMD_CREATE), so the parameters of a filesystem only
 * the host can mount are parsed for nothing but an attacker. Automounts the
 * kernel sets up (submounts) are left alone. Allowing means returning 0:
 * the BPF stub, or the security function, then returns -ENOPARAM and the
 * filesystem gets the parameter (0 from the hook would mean "taken by the
 * LSM").
 */
static __always_inline int guard_fs_param(struct fs_context *fc, __u8 tier)
{
	struct file_system_type *type = BPF_CORE_READ(fc, fs_type);
	union module_name name = {};
	struct identity id = {};
	struct caller c = {};
	struct fs_cfg *cfg;
	__u8 *action = 0;
	__u8 reason = GR_USERNS;
	__u32 zero = 0;
	__u8 allowed;

	caller_load(&c);
	bpf_probe_read_kernel_str(name.c, sizeof(name.c), BPF_CORE_READ(type, name));
	if (caller_is(&c, c.canary_tgid)) {
		identity_load(&id);
		fs_event(&c, &id, GE_CANARY, tier, GA_NONE, 0, &name, 0);
	}
	if (BPF_CORE_READ(fc, cred, user_ns, level) == 0 || !in_scope(&c))
		return 0;
	if (BPF_CORE_READ_BITFIELD_PROBED(fc, purpose) == FS_CONTEXT_FOR_SUBMOUNT)
		return 0;
	if (!(BPF_CORE_READ(type, fs_flags) & FS_USERNS_MOUNT)) {
		cfg = bpf_map_lookup_elem(&fs_cfg, &zero);
		if (cfg && cfg->host_only != GA_NONE) {
			action = &cfg->host_only;
			reason |= GR_HOSTFS;
		}
	}
	if (!action)
		action = bpf_map_lookup_elem(&userns_fs, name.c);
	if (!action || *action == GA_NONE)
		return 0;

	identity_load(&id);
	allowed = allowlisted(GH_FS_PARAM, 0, 0, &name, &id);
	if (!already_reported(GH_FS_PARAM, *action, allowed, reason, &id, 0, 0, 0, &name))
		fs_event(&c, &id, GE_DECISION, tier, *action, allowed, &name, reason);
	return verdict(*action == GA_DENY && !allowed);
}

SEC("lsm/fs_context_parse_param")
int BPF_PROG(t1_fs_param, struct fs_context *fc, struct fs_parameter *param, int ret)
{
	if (ret)
		return ret;
	return guard_fs_param(fc, GT_T1);
}

SEC("fmod_ret/security_fs_context_parse_param")
int BPF_PROG(t1b_fs_param, struct fs_context *fc, struct fs_parameter *param, int ret)
{
	if (ret)
		return ret;
	return guard_fs_param(fc, GT_T1B);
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
	allowed = allowlisted(GH_USERNS_CREATE, 0, 0, &none, &id);
	if (!already_reported(GH_USERNS_CREATE, *action, allowed, 0, &id, 0, 0, 0, 0))
		userns_event(&c, &id, GE_DECISION, tier, *action, allowed);
	return verdict(*action == GA_DENY && !allowed);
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

/* ---- io_uring ----------------------------------------------------------- */

/* The action for creating an io_uring, for everyone. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} uring_rule SEC(".maps");

static __always_inline void uring_event(const struct caller *c, const struct identity *id, __u8 kind,
					__u8 tier, __u8 action, __u8 allowed)
{
	struct guard_event *e = event_start(c, id, kind, GH_IO_URING, tier, action, allowed);

	if (!e)
		return;
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int guard_uring(__u8 tier)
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
		uring_event(&c, &id, GE_CANARY, tier, GA_NONE, 0);
	}

	action = bpf_map_lookup_elem(&uring_rule, &zero);
	if (!action || *action == GA_NONE || !in_scope(&c))
		return 0;

	identity_load(&id);
	allowed = allowlisted(GH_IO_URING, 0, 0, &none, &id);
	if (!already_reported(GH_IO_URING, *action, allowed, 0, &id, 0, 0, 0, 0))
		uring_event(&c, &id, GE_DECISION, tier, *action, allowed);
	return verdict(*action == GA_DENY && !allowed);
}

/* Since 6.15 io_uring_setup asks the LSMs before it does anything. */
SEC("lsm/uring_allowed")
int BPF_PROG(t1_uring_allowed, int ret)
{
	if (ret)
		return ret;
	return guard_uring(GT_T1);
}

SEC("fmod_ret/security_uring_allowed")
int BPF_PROG(t1b_uring_allowed, int ret)
{
	if (ret)
		return ret;
	return guard_uring(GT_T1B);
}

/*
 * Before 6.15 there is no such hook. The ring is still an anonymous inode of
 * its own, named "[io_uring]", which the LSMs are asked to label: refusing
 * that inode fails the setup, later than the hook above, once the ring's
 * memory is set up. Loaded only where the hook above is missing.
 */
#define URING_NAME_LEN 10

static __always_inline int is_uring_inode(const struct qstr *qname)
{
	const char *want = "[io_uring]";
	char buf[URING_NAME_LEN + 1] = {};
	int i;

	if (BPF_CORE_READ(qname, len) != URING_NAME_LEN)
		return 0;
	bpf_probe_read_kernel_str(buf, sizeof(buf), BPF_CORE_READ(qname, name));
#pragma clang loop unroll(full)
	for (i = 0; i < URING_NAME_LEN; i++) {
		if (buf[i] != want[i])
			return 0;
	}
	return 1;
}

SEC("lsm/inode_init_security_anon")
int BPF_PROG(t1_uring_file, struct inode *inode, const struct qstr *qname, const struct inode *context,
	     int ret)
{
	if (ret)
		return ret;
	if (!is_uring_inode(qname))
		return 0;
	return guard_uring(GT_T1);
}

SEC("fmod_ret/security_inode_init_security_anon")
int BPF_PROG(t1b_uring_file, struct inode *inode, const struct qstr *qname, const struct inode *context,
	     int ret)
{
	if (ret)
		return ret;
	if (!is_uring_inode(qname))
		return 0;
	return guard_uring(GT_T1B);
}

/* ---- kernel_module_request ---------------------------------------------- */

static __always_inline void kmod_event(void *ctx, const struct caller *c, const struct identity *id,
				       __u8 kind, __u8 tier, __u8 action, __u8 allowed,
				       const union module_name *name, __u8 kclass, __u8 reason)
{
	struct guard_event *e = event_start(c, id, kind, GH_KERNEL_MODULE_REQUEST, tier, action, allowed);
	long n;

	if (!e)
		return;
	__builtin_memcpy(e->name, name->c, MODULE_NAME_LEN);
	e->kclass = kclass;
	e->reason = reason;
	if (kind == GE_DECISION) {
		n = bpf_get_stack(ctx, e->stack, sizeof(e->stack), 0);
		if (n > 0)
			e->stack_depth = n / sizeof(__u64);
	}
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int module_risky(const union module_name *name)
{
	struct mod_prefix key = {};

	key.prefixlen = MODULE_NAME_LEN * 8;
	__builtin_memcpy(key.name, name->c, MODULE_NAME_LEN);
	return bpf_map_lookup_elem(&kmod_risky, &key) != 0;
}

static __always_inline int kernel_pair_ok(__u64 kfunc, const union module_name *name)
{
	struct kpair key = {};

	key.kfunc = kfunc;
	__builtin_memcpy(key.module, name->c, MODULE_NAME_LEN);
	if (bpf_map_lookup_elem(&kmod_kernel_ok, &key))
		return 1;
	__builtin_memset(key.module, 0, MODULE_NAME_LEN);
	return bpf_map_lookup_elem(&kmod_kernel_ok, &key) != 0;
}

/*
 * The request matrix: who asks (user with or without
 * CAP_SYS_MODULE, kernel thread by the function it runs) and what for
 * (risky or other module). Kernel threads are judged by their function,
 * never by their credentials, which always hold every capability.
 */
static __always_inline int kmod_matrix_decide(void *ctx, const struct caller *c,
					      const union module_name *name, __u8 tier,
					      const struct kmod_matrix *m)
{
	struct origin_facts of = {};
	struct identity id = {};
	__u8 risky, kclass, action, allowed = 0;

	origin_read(&of);
	risky = module_risky(name) ? 1 : 0;
	identity_load(&id);
	if (!(of.flags & OR_KTHREAD)) {
		allowed = allowlisted(GH_KERNEL_MODULE_REQUEST, 0, 0, name, &id);
		if (of.flags & OR_CAP_SYS_MODULE) {
			kclass = KC_USER_PRIV;
			action = risky ? m->user_priv[1] : m->user_priv[0];
		} else {
			kclass = KC_USER_UNPRIV;
			action = risky ? m->user_unpriv[1] : m->user_unpriv[0];
		}
	} else if (of.kfunc && bpf_map_lookup_elem(&kmod_handoff, &of.kfunc)) {
		/* Not correlated with the user it serves yet: never trusted. */
		kclass = KC_KERNEL_HANDOFF;
		action = risky ? m->kernel_handoff[1] : m->kernel_handoff[0];
	} else if (of.kfunc) {
		kclass = KC_KERNEL_INTERNAL;
		allowed = kernel_pair_ok(of.kfunc, name);
		action = risky ? m->kernel_internal[1] : m->kernel_internal[0];
	} else {
		kclass = KC_KERNEL_UNKNOWN;
		action = risky ? m->kernel_unknown[1] : m->kernel_unknown[0];
	}
	/* Authorized requests pass, and are recorded. */
	if (allowed)
		action = GA_AUDIT;
	if (action == GA_NONE)
		return 0;
	kmod_event(ctx, c, &id, GE_DECISION, tier, action, allowed, name, kclass, risky ? GR_RISKY : 0);
	return verdict(action == GA_DENY && !allowed);
}

static __always_inline int guard_kmod(void *ctx, const char *requested, __u8 tier)
{
	union module_name name = {};
	struct identity id = {};
	struct caller c = {};
	struct kmod_matrix *m;
	__u32 zero = 0;
	__u8 *action;
	__u8 allowed;

	bpf_probe_read_kernel_str(name.c, sizeof(name.c), requested);
	caller_load(&c);
	if (caller_is(&c, c.canary_tgid)) {
		identity_load(&id);
		kmod_event(ctx, &c, &id, GE_CANARY, tier, GA_NONE, 0, &name, 0, 0);
	}
	if (!in_scope(&c))
		return 0;

	m = bpf_map_lookup_elem(&kmod_matrix, &zero);
	if (m && m->enabled)
		return kmod_matrix_decide(ctx, &c, &name, tier, m);

	/* Without the matrix: per-name rules and a default (learning, lab). */
	action = bpf_map_lookup_elem(&kmod_rules, name.c);
	if (!action)
		action = bpf_map_lookup_elem(&kmod_default, &zero);
	if (!action || *action == GA_NONE)
		return 0;

	identity_load(&id);
	allowed = allowlisted(GH_KERNEL_MODULE_REQUEST, 0, 0, &name, &id);
	kmod_event(ctx, &c, &id, GE_DECISION, tier, *action, allowed, &name, 0, 0);
	return verdict(*action == GA_DENY && !allowed);
}

SEC("lsm/kernel_module_request")
int BPF_PROG(t1_kernel_module_request, char *kmod_name, int ret)
{
	if (ret)
		return ret;
	return guard_kmod(ctx, kmod_name, GT_T1);
}

SEC("fmod_ret/security_kernel_module_request")
int BPF_PROG(t1b_kernel_module_request, char *kmod_name, int ret)
{
	if (ret)
		return ret;
	return guard_kmod(ctx, kmod_name, GT_T1B);
}

/* ---- kernel_read_file (module load stage) -------------------------------- */

static __always_inline void simple_canary(const struct caller *c, __u8 hook, __u8 tier)
{
	struct identity id = {};
	struct guard_event *e;

	identity_load(&id);
	e = event_start(c, &id, GE_CANARY, hook, tier, GA_NONE, 0);
	if (e)
		bpf_ringbuf_submit(e, 0);
}

/*
 * Module loads come with READING_MODULE, and on 7.x compressed modules
 * the kernel decompresses itself come with READING_MODULE_COMPRESSED.
 * Filtering on the first alone would let every .ko.zst through. CO-RE
 * resolves the second only where it exists.
 */
static __always_inline int module_read(int id)
{
	if (id == READING_MODULE)
		return 1;
	if (bpf_core_enum_value_exists(enum kernel_read_file_id, READING_MODULE_COMPRESSED) &&
	    id == bpf_core_enum_value(enum kernel_read_file_id, READING_MODULE_COMPRESSED))
		return 1;
	return 0;
}

/*
 * Module name from the file name: up to the first '.', '-' read as '_'.
 * Read from the file's own dentry with the kernel's module-name length, not
 * from the path walk (whose components are cut at PATH_NAME_LEN), so a long
 * name is matched whole. e->name is zeroed by event_fill, as the exact-match
 * lookup in blocked_modules needs.
 */
static __always_inline void module_name_from_file(struct file *file, struct guard_event *e)
{
	const unsigned char *leaf = BPF_CORE_READ(file, f_path.dentry, d_name.name);
	char ch;
	int i, end = 0;

	if (bpf_probe_read_kernel_str(e->name, MODULE_NAME_LEN, leaf) < 0) {
		__builtin_memset(e->name, 0, MODULE_NAME_LEN);
		return;
	}
#pragma clang loop unroll(full)
	for (i = 0; i < MODULE_NAME_LEN; i++) {
		ch = e->name[i];
		if (ch == 0)
			break;
		if (ch == '.')
			end = 1;
		if (end)
			e->name[i] = 0;
		else if (ch == '-')
			e->name[i] = '_';
	}
}

/*
 * Integrity first, then shields (load stage). A module file is
 * trusted when the whole walk is owned by root, writable by no one else,
 * and ends at /lib/modules or /usr/lib/modules. The cryptographic signature
 * stays the kernel's job (module.sig_enforce).
 */
static __always_inline int guard_modload(struct file *file, int id, __u8 tier)
{
	struct identity ident = {};
	struct caller c = {};
	struct load_cfg *cfg;
	struct guard_event *e;
	__u64 fileptr = 0;
	__u32 zero = 0;
	__u8 reason = 0, action = GA_NONE;
	__u8 *blocked;

	if (!module_read(id))
		return 0;
	caller_load(&c);
	if (caller_is(&c, c.canary_tgid))
		simple_canary(&c, GH_KERNEL_READ_FILE, tier);
	cfg = bpf_map_lookup_elem(&load_cfg, &zero);
	if (!cfg || (cfg->integrity == GA_NONE && cfg->blocked == GA_NONE) || !in_scope(&c))
		return 0;

	identity_load(&ident);
	e = scratch_start(&c, &ident, GE_DECISION, GH_KERNEL_READ_FILE, tier);
	if (!e)
		return 0;
	/* The hook argument is a typed pointer, which a global function may
	 * not take: copy it out as a plain number. */
	bpf_probe_read_kernel(&fileptr, sizeof(fileptr), &file);
	path_fill(e, fileptr);
	module_name_from_file(file, e);
	if (!(e->path_flags & PATH_COMPLETE) || !(e->path_flags & PATH_MODULE_TREE) ||
	    (e->path_flags & (PATH_UNTRUSTED_FILE | PATH_UNTRUSTED_DIR)))
		reason |= GR_UNTRUSTED;
	blocked = bpf_map_lookup_elem(&blocked_modules, e->name);
	if (blocked && *blocked != GA_NONE) {
		reason |= GR_BLOCKED;
		action = *blocked;
	}
	if ((reason & GR_UNTRUSTED) && (action != GA_DENY))
		action = cfg->integrity;
	/* Trusted, unblocked loads are recorded only while auditing. */
	if (!reason && cfg->integrity == GA_AUDIT)
		action = GA_AUDIT;
	if (action == GA_NONE)
		return 0;
	e->action = action;
	e->reason = reason;
	e->denied = action == GA_DENY;
	event_output(e);
	return verdict(action == GA_DENY);
}

SEC("lsm/kernel_read_file")
int BPF_PROG(t1_kernel_read_file, struct file *file, enum kernel_read_file_id id, bool contents, int ret)
{
	if (ret)
		return ret;
	return guard_modload(file, id, GT_T1);
}

SEC("fmod_ret/security_kernel_read_file")
int BPF_PROG(t1b_kernel_read_file, struct file *file, enum kernel_read_file_id id, bool contents, int ret)
{
	if (ret)
		return ret;
	return guard_modload(file, id, GT_T1B);
}

/* ---- bprm_check_security (executor stage) -------------------------------- */

/*
 * Execs the kernel starts through its usermode helper (modprobe for module
 * autoload, core dump pipes, request-key...) run in a task with no mm yet;
 * real kernel threads never exec. The executed file must be owned by root and
 * not writable by others: overwriting modprobe_path with an attacker's file,
 * the usual last step of a kernel exploit, then fails. Usermode-helper execs
 * belong to no lab scope, so this check ignores the scope.
 */
static __always_inline int guard_exec(struct linux_binprm *bprm, __u8 tier)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct identity ident = {};
	struct caller c = {};
	struct load_cfg *cfg;
	struct guard_event *e;
	__u32 zero = 0;
	__u8 untrusted;

	caller_load(&c);
	if (caller_is(&c, c.canary_tgid))
		simple_canary(&c, GH_BPRM_CHECK, tier);
	/* Only execs from a task without an mm: before 5.19 the helper is
	 * still a kernel thread (PF_KTHREAD) at this point, so that flag must
	 * not be used to tell it apart. tgid 1 is init's first exec. */
	if (BPF_CORE_READ(task, mm) || c.tgid == 1)
		return 0;
	cfg = bpf_map_lookup_elem(&load_cfg, &zero);
	if (!cfg || cfg->executor == GA_NONE)
		return 0;

	identity_load(&ident);
	e = scratch_start(&c, &ident, GE_DECISION, GH_BPRM_CHECK, tier);
	if (!e)
		return 0;
	path_fill(e, (__u64)BPF_CORE_READ(bprm, file));
	bpf_probe_read_kernel_str(e->name, sizeof(e->name), BPF_CORE_READ(bprm, filename));
	untrusted = (e->path_flags & PATH_UNTRUSTED_FILE) ? 1 : 0;
	e->action = cfg->executor;
	e->reason = untrusted ? GR_UNTRUSTED : 0;
	e->denied = untrusted && cfg->executor == GA_DENY;
	event_output(e);
	return verdict(e->denied);
}

SEC("lsm/bprm_check_security")
int BPF_PROG(t1_bprm_check, struct linux_binprm *bprm, int ret)
{
	if (ret)
		return ret;
	return guard_exec(bprm, GT_T1);
}

SEC("fmod_ret/security_bprm_check")
int BPF_PROG(t1b_bprm_check, struct linux_binprm *bprm, int ret)
{
	if (ret)
		return ret;
	return guard_exec(bprm, GT_T1B);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * socket_create guard: audits or denies socket creation per address family.
 *
 * One decision function, attached two ways (ADR 0003):
 *   T1  - BPF-LSM program on the socket_create hook;
 *   T1b - fmod_ret program on security_socket_create (experimental: works
 *         without "bpf" in the active LSM list, if the hypothesis holds).
 * The loader enables exactly one of them.
 *
 * Arguments are scalars passed by the kernel, so there is nothing for a racing
 * thread to rewrite. The hook runs before the kernel autoloads the protocol
 * module, so a denied family never reaches its module.
 */

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define EPERM 1
#define MAX_FAMILY 64

enum socket_action {
	SG_ACTION_NONE = 0,
	SG_ACTION_AUDIT = 1,
	SG_ACTION_DENY = 2,
};

enum socket_tier {
	SG_TIER_T1 = 1,
	SG_TIER_T1B = 2,
};

struct socket_config {
	/* Only this thread group is affected; 0 means every process. */
	__u32 target_tgid;
	__u32 reserved;
};

/* Layout is mirrored by src/socket.rs; keep both in sync. */
struct socket_event {
	__u64 exe_ino;
	__u32 exe_dev;
	__u32 tgid;
	__u32 uid;
	__s32 family;
	__s32 type;
	__s32 protocol;
	__u8 action;
	__u8 tier;
	__u8 denied;
	__u8 reserved;
	char comm[16];
};

_Static_assert(sizeof(struct socket_event) == 56, "struct socket_event layout changed");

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
	__type(value, struct socket_config);
} socket_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} socket_events SEC(".maps");

/* Events lost because the ring buffer was full. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} socket_dropped SEC(".maps");

static __always_inline int decide(int family, int type, int protocol, int kern, __u8 tier)
{
	__u32 zero = 0;
	__u32 key;
	__u8 *action;
	struct socket_config *cfg;
	struct socket_event *e;
	__u32 tgid;
	int deny;

	/* Sockets the kernel creates for itself are never filtered. */
	if (kern || family < 0 || family >= MAX_FAMILY)
		return 0;

	key = family;
	action = bpf_map_lookup_elem(&socket_rules, &key);
	if (!action || *action == SG_ACTION_NONE)
		return 0;

	tgid = bpf_get_current_pid_tgid() >> 32;
	cfg = bpf_map_lookup_elem(&socket_config, &zero);
	if (cfg && cfg->target_tgid && cfg->target_tgid != tgid)
		return 0;

	deny = *action == SG_ACTION_DENY;

	e = bpf_ringbuf_reserve(&socket_events, sizeof(*e), 0);
	if (e) {
		struct task_struct *task = (struct task_struct *)bpf_get_current_task();
		struct inode *exe = BPF_CORE_READ(task, mm, exe_file, f_inode);

		e->exe_ino = BPF_CORE_READ(exe, i_ino);
		e->exe_dev = BPF_CORE_READ(exe, i_sb, s_dev);
		e->tgid = tgid;
		e->uid = (__u32)bpf_get_current_uid_gid();
		e->family = family;
		e->type = type;
		e->protocol = protocol;
		e->action = *action;
		e->tier = tier;
		e->denied = deny;
		e->reserved = 0;
		bpf_get_current_comm(e->comm, sizeof(e->comm));
		bpf_ringbuf_submit(e, 0);
	} else {
		__u64 *lost = bpf_map_lookup_elem(&socket_dropped, &zero);

		if (lost)
			__sync_fetch_and_add(lost, 1);
	}

	return deny ? -EPERM : 0;
}

SEC("lsm/socket_create")
int BPF_PROG(t1_socket_create, int family, int type, int protocol, int kern, int ret)
{
	/* A previous BPF-LSM program already denied: keep its verdict. */
	if (ret)
		return ret;
	return decide(family, type, protocol, kern, SG_TIER_T1);
}

SEC("fmod_ret/security_socket_create")
int BPF_PROG(t1b_socket_create, int family, int type, int protocol, int kern, int ret)
{
	/* Non-zero skips security_socket_create and becomes its return value. */
	if (ret)
		return ret;
	return decide(family, type, protocol, kern, SG_TIER_T1B);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";

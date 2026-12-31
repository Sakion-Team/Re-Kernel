// SPDX-License-Identifier: GPL-2.0
#ifndef RK_BINDER_STOCK_BPF_H
#define RK_BINDER_STOCK_BPF_H

/* Android 18, 64-bit Binder UAPI. No private Rust object layouts. */
#define RK_WRITE_READ       0xc0306201u
#define RK_TRANSACTION      0x40406300u
#define RK_TRANSACTION_SG   0x40486311u
#define RK_PENDING_FROZEN   0x7214u

struct rk_write_read {
	__u64 size, consumed, buffer;
	__u64 read_size, read_consumed, read_buffer;
};

struct rk_tx_data {
	__u64 handle, cookie;
	__u32 code, flags, pid, uid;
	__u64 data_size, offsets_size, buffer, offsets;
};

struct rk_write_cursor {
	__u64 next, left, transaction;
	__s32 pending_pid;
	__u32 pending_uid, pending_code;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct rk_write_cursor);
} binder_cursor SEC(".maps");

extern struct task_struct *bpf_task_from_pid(__s32 pid) __ksym;
extern void bpf_task_release(struct task_struct *p) __ksym;

static __always_inline struct rk_write_cursor *rk_cursor(__u64 flags)
{
	return bpf_task_storage_get(&binder_cursor, bpf_get_current_task_btf(), 0, flags);
}

SEC("tracepoint/rust_binder/binder_ioctl")
int rk_stock_ioctl(struct trace_event_raw_binder_ioctl *ctx)
{
	struct rk_write_read wr;
	struct rk_write_cursor *c;

	if (ctx->cmd != RK_WRITE_READ)
		return 0;
	c = rk_cursor(BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!c)
		return 0;
	/* A read-only ioctl can deliver the previous write's error, but the
	 * caller is free to reuse its old write buffer by then. */
	c->next = c->left = c->transaction = 0;
	if (bpf_probe_read_user(&wr, sizeof(wr), (void *)ctx->arg) ||
	    !wr.buffer || wr.size <= wr.consumed || wr.buffer + wr.size < wr.buffer)
		return 0;
	c->next = wr.buffer + wr.consumed;
	c->left = wr.size - wr.consumed;
	return 0;
}

SEC("tracepoint/rust_binder/binder_command")
int rk_stock_command(struct trace_event_raw_binder_command *ctx)
{
	struct rk_write_cursor *c = rk_cursor(0);
	__u32 cmd = ctx->cmd;
	/* The driver consumes a u32 command followed by _IOC_SIZE(cmd) bytes.
	 * Binder writes can contain several commands, including *_SG. */
	__u32 step = 4 + ((cmd >> 16) & 0x3fff);

	if (!c)
		return 0;
	c->pending_pid = 0;
	c->transaction = 0;
	if (step > c->left) {
		c->left = 0;
		return 0;
	}
	if (cmd == RK_TRANSACTION || cmd == RK_TRANSACTION_SG)
		c->transaction = c->next + 4;
	c->next += step;
	c->left -= step;
	return 0;
}

static __always_inline void rk_interface_name(struct rk_binder_event *b, __u64 addr)
{
	struct rk_tx_data tr;
	__u8 tmp[INTERFACETOKEN_BUFF_SIZE] = {};
	__u32 len;

	b->rpc_name[0] = 0;
	if (!addr || bpf_probe_read_user(&tr, sizeof(tr), (void *)addr) ||
	    tr.code != (__u32)b->code || !(tr.flags & TF_ONE_WAY) || !tr.buffer)
		return;
	len = tr.data_size < sizeof(tmp) ? (__u32)tr.data_size : sizeof(tmp);
	if (len < PARCEL_OFFSET + 2 || bpf_probe_read_user(tmp, len, (void *)tr.buffer))
		return;
	/* Match Re:Kernel's ASCII interface tokens, never pass delimiters
	 * from a user buffer to the line-oriented socket protocol. */
#pragma unroll
	for (int i = PARCEL_OFFSET; i + 1 < INTERFACETOKEN_BUFF_SIZE; i += 2) {
		__u8 ch = tmp[i];
		if (i + 1 >= len || tmp[i + 1] || ch <= 32 || ch > 126 || ch == ',' || ch == ';' || ch == '=')
			break;
		b->rpc_name[(i - PARCEL_OFFSET) / 2] = ch;
		b->rpc_name[(i - PARCEL_OFFSET) / 2 + 1] = 0;
	}
}

static __always_inline int rk_stock_send(__s32 pid, __u32 uid, bool reply,
					 bool oneway, __u32 code, __u64 addr)
{
	struct rk_event *e = evt_reserve();
	if (!e)
		return 0;
	e->type = RK_BINDER;
	e->binder.subtype = reply ? RK_BINDER_REPLY : RK_BINDER_TRANSACTION;
	e->binder.from_pid = bpf_get_current_pid_tgid() >> 32;
	e->binder.from_uid = (__u32)bpf_get_current_uid_gid();
	e->binder.target_pid = pid;
	e->binder.target_uid = uid;
	e->binder.oneway = oneway;
	e->binder.code = oneway ? (__s32)code : -1;
	if (oneway)
		rk_interface_name(&e->binder, addr);
	else if (reply)
		__builtin_memcpy(e->binder.rpc_name, "SYNC_BINDER_REPLY", sizeof("SYNC_BINDER_REPLY"));
	else
		__builtin_memcpy(e->binder.rpc_name, "SYNC_BINDER", sizeof("SYNC_BINDER"));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* Rejected synchronous transactions skip this tracepoint. The daemon
 * subscribes to the kernel's binder/report group for BR_FROZEN_REPLY. */
SEC("tracepoint/rust_binder/binder_transaction")
int rk_stock_transaction(struct trace_event_raw_binder_transaction *ctx)
{
	__s32 pid = ctx->to_proc;
	bool reply = ctx->reply;
	bool oneway = !reply && (ctx->flags & TF_ONE_WAY);
	struct task_struct *task;
	struct rk_write_cursor *c;
	__u32 uid;
	bool frozen;

	if (pid <= 0 || pid == (__s32)(bpf_get_current_pid_tgid() >> 32))
		return 0;
	task = bpf_task_from_pid(pid);
	if (!task)
		return 0;
	uid = task_uid(task);
	frozen = task_is_frozen(task);
	bpf_task_release(task);
	if (reply ? uid > MAX_SYSTEM_UID : uid <= MIN_USERAPP_UID)
		return 0;
	c = oneway ? rk_cursor(0) : 0;
	if (frozen)
		return rk_stock_send(pid, uid, reply, oneway, ctx->code,
				     c ? c->transaction : 0);
	/* Binder freeze and cgroup freeze are independent. A pending error
	 * stops Thread::write before the next command on this Binder thread. */
	if (c) {
		c->pending_pid = pid;
		c->pending_uid = uid;
		c->pending_code = ctx->code;
	}
	return 0;
}

SEC("tracepoint/rust_binder/binder_return")
int rk_stock_return(struct trace_event_raw_binder_return *ctx)
{
	struct rk_write_cursor *c;
	__s32 pid;

	if (ctx->cmd != RK_PENDING_FROZEN)
		return 0;
	c = rk_cursor(0);
	if (!c || !c->pending_pid)
		return 0;
	pid = c->pending_pid;
	c->pending_pid = 0;
	return rk_stock_send(pid, c->pending_uid, false, true, c->pending_code,
			     c->transaction);
}

#endif

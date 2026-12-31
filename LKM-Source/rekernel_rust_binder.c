// SPDX-License-Identifier: GPL-2.0
/* Android 18 / 7.3: consume the driver's public trace and netlink records.
 * Neither the C Binder hooks nor its async-queue cleanup apply to Rust objects.
 */
#include <linux/cpuhotplug.h>
#include <linux/kthread.h>
#include <linux/perf_event.h>
#include <linux/trace_events.h>
#include <net/genetlink.h>
#include <net/sock.h>
#include <uapi/linux/android/binder.h>
#include <uapi/linux/android/binder_netlink.h>
#include "rekernel_internal.h"

/* TP_STRUCT__entry in drivers/android/binder/rust_binder_events.h.
 * A raw tracepoint probe gets an opaque Rust transaction instead of these fields.
 */
struct rk_transaction {
	struct trace_entry common;
	int debug_id, target_node, to_proc, to_thread, reply;
	u32 code, flags;
};

static DEFINE_PER_CPU(struct perf_event *, transactions);
static struct trace_event_file *transaction_file;
static int hp_state;
static struct socket *reports;
static struct task_struct *reader;
static u16 binder_family;
static void *rxbuf;

static void emit_binder(pid_t from, uid_t uid, pid_t to, uid_t target_uid,
			const char *type, bool oneway, const char *rpc, int code)
{
	char msg[PACKET_SIZE];
	int len;

	len = scnprintf(msg, sizeof(msg),
		"type=Binder,bindertype=%s,oneway=%d,from_pid=%d,from=%u,target_pid=%d,target=%u,rpc_name=%s,code=%d;",
		type, oneway, from, uid, to, target_uid, rpc, code);
	sendMessage(msg, len);
}

static void transaction_sample(struct perf_event *event, struct perf_sample_data *sample,
			       struct pt_regs *regs)
{
	const struct rk_transaction *tx;
	struct task_struct *target;
	pid_t from = task_tgid_nr(current);
	uid_t uid;
	bool oneway;

	if (!(sample->sample_flags & PERF_SAMPLE_RAW) || !sample->raw ||
	    sample->raw->frag.size < sizeof(*tx))
		return;
	tx = sample->raw->frag.data;
	if (tx->to_proc <= 0 || tx->to_proc == from || (tx->reply != 0 && tx->reply != 1))
		return;
	rcu_read_lock();
	target = pid_task(find_pid_ns(tx->to_proc, &init_pid_ns), PIDTYPE_TGID);
	if (!target || !line_is_frozen(target)) {
		rcu_read_unlock();
		return;
	}
	uid = task_uid(target).val;
	rcu_read_unlock();
	if (tx->reply ? uid > MAX_SYSTEM_UID : uid <= MIN_USERAPP_UID)
		return;

	oneway = !tx->reply && (tx->flags & TF_ONE_WAY);
	emit_binder(from, current_uid().val, tx->to_proc, uid,
		    tx->reply ? "reply" : "transaction", oneway,
		    tx->reply ? "SYNC_BINDER_REPLY" : oneway ? "" : "SYNC_BINDER",
		    oneway ? (s32)tx->code : -1);
}

static int start_cpu(unsigned int cpu)
{
	struct perf_event_attr attr = {
		.size = sizeof(attr),
		.type = PERF_TYPE_TRACEPOINT,
		.config = transaction_file->event_call->event.type,
		.sample_type = PERF_SAMPLE_RAW,
		.sample_period = 1,
	};
	struct perf_event *event = perf_event_create_kernel_counter(&attr, cpu, NULL,
								    transaction_sample, NULL);
	if (IS_ERR(event))
		return PTR_ERR(event);
	per_cpu(transactions, cpu) = event;
	return 0;
}

static int stop_cpu(unsigned int cpu)
{
	perf_event_release_kernel(per_cpu(transactions, cpu));
	per_cpu(transactions, cpu) = NULL;
	return 0;
}

/* Rejected synchronous calls skip binder_transaction. The driver's report
 * supplies both PIDs, but no UIDs. Never substitute root for a vanished task.
 */
static void handle_report(const struct nlmsghdr *h)
{
	const struct genlmsghdr *genl = nlmsg_data(h);
	struct nlattr *a[BINDER_A_REPORT_MAX + 1] = {};
	struct task_struct *src, *dst;
	u32 from, to, flags, error;
	uid_t uid, target_uid;
	bool frozen;

	if (h->nlmsg_type != binder_family || nlmsg_len(h) < GENL_HDRLEN ||
	    genl->cmd != BINDER_CMD_REPORT || genl->version != BINDER_FAMILY_VERSION ||
	    nlmsg_parse(h, GENL_HDRLEN, a, BINDER_A_REPORT_MAX, NULL, NULL) ||
	    a[BINDER_A_REPORT_IS_REPLY])
		return;
#define READ_REPORT(field, dst) do { \
	if (!a[BINDER_A_REPORT_##field] || nla_len(a[BINDER_A_REPORT_##field]) != sizeof(u32)) \
		return; \
	dst = nla_get_u32(a[BINDER_A_REPORT_##field]); \
} while (0)
	READ_REPORT(ERROR, error);
	READ_REPORT(FROM_PID, from);
	READ_REPORT(TO_PID, to);
	READ_REPORT(FLAGS, flags);
	if (!from || !to || from == to || from > PID_MAX_LIMIT || to > PID_MAX_LIMIT)
		return;

	rcu_read_lock();
	src = pid_task(find_pid_ns(from, &init_pid_ns), PIDTYPE_TGID);
	dst = pid_task(find_pid_ns(to, &init_pid_ns), PIDTYPE_TGID);
	if (!src || !dst) {
		rcu_read_unlock();
		return;
	}
	uid = task_uid(src).val;
	target_uid = task_uid(dst).val;
	frozen = line_is_frozen(dst);
	rcu_read_unlock();
	if (target_uid <= MIN_USERAPP_UID)
		return;

	if (error == BR_FROZEN_REPLY && !(flags & TF_ONE_WAY)) {
		emit_binder(from, uid, to, target_uid, "transaction", false, "SYNC_BINDER", -1);
	} else if (error == BR_TRANSACTION_PENDING_FROZEN && (flags & TF_ONE_WAY) && !frozen) {
		/* The trace already delivered cgroup-frozen one-way transactions. */
		u32 code;

		READ_REPORT(CODE, code);
		emit_binder(from, uid, to, target_uid, "transaction", true, "", (s32)code);
	} else if (error == BR_ONEWAY_SPAM_SUSPECT && (flags & TF_ONE_WAY) && frozen) {
		emit_binder(from, uid, to, target_uid, "oneway_spam_suspect", true,
			    "ONEWAY_SPAM_SUSPECT", -1);
	}
#undef READ_REPORT
}

static int receive(void)
{
	struct sockaddr_nl peer = {};
	struct msghdr msg = { .msg_name = &peer, .msg_namelen = sizeof(peer) };
	struct kvec vec = { .iov_base = rxbuf, .iov_len = NLMSG_GOODSIZE };
	int len = kernel_recvmsg(reports, &msg, &vec, 1, vec.iov_len, MSG_DONTWAIT);

	if (len < 0)
		return len;
	if (msg.msg_namelen != sizeof(peer) || peer.nl_pid || (msg.msg_flags & MSG_TRUNC))
		return -EBADMSG;
	return len;
}

static int read_reports(void *unused)
{
	struct sock *sk = reports->sk;

	while (!kthread_should_stop()) {
		struct nlmsghdr *h;
		int left, len;

		wait_event_interruptible(*sk_sleep(sk), kthread_should_stop() ||
					 !skb_queue_empty(&sk->sk_receive_queue));
		if (kthread_should_stop())
			break;
		len = receive();
		if (len > 0)
			nlmsg_for_each_msg(h, rxbuf, len, left)
				handle_report(h);
	}
	return 0;
}

static int subscribe_reports(void)
{
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	struct msghdr msg = { .msg_name = &kernel, .msg_namelen = sizeof(kernel) };
	struct {
		struct nlmsghdr nlh;
		struct genlmsghdr genl;
		struct nlattr name;
		char family[NLA_ALIGN(sizeof(BINDER_FAMILY_NAME))];
	} req = {
		.nlh = { .nlmsg_len = sizeof(req), .nlmsg_type = GENL_ID_CTRL,
			 .nlmsg_flags = NLM_F_REQUEST, .nlmsg_seq = 1 },
		.genl = { .cmd = CTRL_CMD_GETFAMILY, .version = 1 },
		.name = { .nla_type = CTRL_ATTR_FAMILY_NAME,
			  .nla_len = NLA_HDRLEN + sizeof(BINDER_FAMILY_NAME) },
		.family = BINDER_FAMILY_NAME,
	};
	struct kvec vec = { .iov_base = &req, .iov_len = sizeof(req) };
	struct nlmsghdr *h = rxbuf;
	struct nlattr *id, *groups, *entry;
	int len, left;

	len = kernel_sendmsg(reports, &msg, &vec, 1, sizeof(req));
	if (len < 0)
		return len;
	/* The kernel handles CTRL_CMD_GETFAMILY synchronously. */
	len = receive();
	if (len < 0)
		return len;
	if (!nlmsg_ok(h, len) || h->nlmsg_type != GENL_ID_CTRL ||
	    h->nlmsg_seq != 1 || nlmsg_len(h) < GENL_HDRLEN)
		return -ENOENT;
	id = nlmsg_find_attr(h, GENL_HDRLEN, CTRL_ATTR_FAMILY_ID);
	groups = nlmsg_find_attr(h, GENL_HDRLEN, CTRL_ATTR_MCAST_GROUPS);
	if (!id || nla_len(id) != sizeof(u16) || !groups)
		return -ENOENT;
	binder_family = nla_get_u16(id);
	nla_for_each_nested(entry, groups, left) {
		struct nlattr *name = nla_find_nested(entry, CTRL_ATTR_MCAST_GRP_NAME);
		u32 group;

		if (!name || nla_strcmp(name, BINDER_MCGRP_REPORT))
			continue;
		id = nla_find_nested(entry, CTRL_ATTR_MCAST_GRP_ID);
		if (!id || nla_len(id) != sizeof(group))
			return -EINVAL;
		group = nla_get_u32(id);
		return reports->ops->setsockopt(reports, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
					       KERNEL_SOCKPTR(&group), sizeof(group));
	}
	return -ENOENT;
}

int register_binder(void)
{
	int rc;

	transaction_file = trace_get_event_file(NULL, "rust_binder", "binder_transaction");
	if (IS_ERR(transaction_file))
		return PTR_ERR(transaction_file);
	rxbuf = kmalloc(NLMSG_GOODSIZE, GFP_KERNEL);
	if (!rxbuf) {
		rc = -ENOMEM;
		goto put_file;
	}
	rc = sock_create_kern(&init_net, AF_NETLINK, SOCK_RAW, NETLINK_GENERIC, &reports);
	if (rc)
		goto free_buf;
	rc = subscribe_reports();
	if (rc) {
		pr_err("ReKernel: binder/report subscription failed: %d\n", rc);
		goto release;
	}
	reader = kthread_run(read_reports, NULL, "rekernel-report");
	if (IS_ERR(reader)) {
		rc = PTR_ERR(reader);
		goto release;
	}
	rc = cpuhp_setup_state(CPUHP_AP_ONLINE_DYN, "rekernel/binder:online", start_cpu, stop_cpu);
	if (rc < 0) {
		pr_err("ReKernel: Rust Binder trace registration failed: %d\n", rc);
		kthread_stop(reader);
		goto release;
	}
	hp_state = rc;
	pr_info("ReKernel: Rust Binder transaction + binder/report ready\n");
	return 0;
release:
	sock_release(reports);
free_buf:
	kfree(rxbuf);
put_file:
	trace_put_event_file(transaction_file);
	return rc;
}

void unregister_binder(void)
{
	cpuhp_remove_state(hp_state);
	kthread_stop(reader);
	sock_release(reports);
	kfree(rxbuf);
	trace_put_event_file(transaction_file);
}

// SPDX-License-Identifier: GPL-2.0
#ifndef RK_BINDER_REPORT_H
#define RK_BINDER_REPORT_H

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <linux/android/binder.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include "rekernel.h"

/* include/uapi/linux/android/binder_netlink.h is newer than NDK r27. */
enum {
	RK_A_ERROR = 1, RK_A_CONTEXT, RK_A_FROM_PID, RK_A_FROM_TID,
	RK_A_TO_PID, RK_A_TO_TID, RK_A_IS_REPLY, RK_A_FLAGS, RK_A_CODE,
	RK_A_DATA_SIZE,
};
#define RK_CMD_REPORT 1
#define RK_NL_BUFSIZE 16384

static const void *rk_payload(const struct nlattr *a)
{
	return (const char *)a + NLA_HDRLEN;
}

static int rk_length(const struct nlattr *a)
{
	return a->nla_len - NLA_HDRLEN;
}

#define rk_each_attr(a, data, left) \
	for (const struct nlattr *a = (const struct nlattr *)(data); \
	     (left) >= (int)NLA_HDRLEN && a->nla_len >= NLA_HDRLEN && \
	     (int)NLA_ALIGN(a->nla_len) <= (left); \
	     (left) -= NLA_ALIGN(a->nla_len), \
	     a = (const struct nlattr *)((const char *)a + NLA_ALIGN(a->nla_len)))

static const struct nlattr *rk_attr(const void *data, int left, int type)
{
	rk_each_attr(a, data, left) {
		if ((a->nla_type & NLA_TYPE_MASK) == type)
			return a;
	}
	return NULL;
}

static int rk_u32(const struct nlattr *a, __u32 *value)
{
	if (!a || rk_length(a) != 4)
		return -1;
	memcpy(value, rk_payload(a), 4);
	return 0;
}

static int rk_netlink_recv(int fd, void *buf, int flags)
{
	struct sockaddr_nl from = {};
	socklen_t len = sizeof(from);
	ssize_t n = recvfrom(fd, buf, RK_NL_BUFSIZE, flags | MSG_TRUNC,
			     (struct sockaddr *)&from, &len);
	if (n < 0)
		return -1;
	if (n > RK_NL_BUFSIZE || len != sizeof(from) || from.nl_pid != 0 ||
	    from.nl_family != AF_NETLINK) {
		errno = EBADMSG;
		return -1;
	}
	return (int)n;
}

static int rk_get_family(int fd, const char *name, const char *group, __u16 *family)
{
	struct {
		struct nlmsghdr h;
		struct genlmsghdr g;
		struct nlattr a;
		char name[GENL_NAMSIZ];
	} req = {
		.h = { .nlmsg_type = GENL_ID_CTRL, .nlmsg_flags = NLM_F_REQUEST, .nlmsg_seq = 1 },
		.g = { .cmd = CTRL_CMD_GETFAMILY, .version = 2 },
		.a = { .nla_type = CTRL_ATTR_FAMILY_NAME },
	};
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	__u32 buf[RK_NL_BUFSIZE / 4], id;
	const struct nlmsghdr *h = (const void *)buf;
	if (strlen(name) >= sizeof(req.name)) {
		errno = EINVAL;
		return -1;
	}
	strcpy(req.name, name);
	req.a.nla_len = NLA_HDRLEN + strlen(name) + 1;
	req.h.nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN + NLA_ALIGN(req.a.nla_len);
	if (sendto(fd, &req, req.h.nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof(kernel)) < 0)
		return -1;
	int n = rk_netlink_recv(fd, buf, 0);
	if (n < 0)
		return -1;
	errno = EPROTO;
	if (!NLMSG_OK(h, n) || h->nlmsg_seq != 1)
		return -1;
	if (h->nlmsg_type == NLMSG_ERROR && h->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
		const struct nlmsgerr *err = NLMSG_DATA(h);
		errno = -err->error;
		return -1;
	}
	if (h->nlmsg_type != GENL_ID_CTRL || h->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
		return -1;
	const void *data = (const char *)NLMSG_DATA(h) + GENL_HDRLEN;
	int left = h->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
	const struct nlattr *fam = rk_attr(data, left, CTRL_ATTR_FAMILY_ID);
	const struct nlattr *groups = rk_attr(data, left, CTRL_ATTR_MCAST_GROUPS);
	if (!fam || rk_length(fam) != 2 || !groups)
		return -1;
	memcpy(family, rk_payload(fam), 2);
	left = rk_length(groups);
	rk_each_attr(g, rk_payload(groups), left) {
		const struct nlattr *label = rk_attr(rk_payload(g), rk_length(g), CTRL_ATTR_MCAST_GRP_NAME);
		const struct nlattr *num = rk_attr(rk_payload(g), rk_length(g), CTRL_ATTR_MCAST_GRP_ID);
		if (label && rk_length(label) == (int)strlen(group) + 1 &&
		    !memcmp(rk_payload(label), group, strlen(group) + 1) &&
		    !rk_u32(num, &id) && id > 0 && id <= INT32_MAX)
			return (int)id;
	}
	errno = ENOENT;
	return -1;
}

static int rk_report_open(__u16 *family)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
	struct timeval timeout = { .tv_sec = 2 };
	if (fd < 0)
		return -1;
	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0) {
		int id = rk_get_family(fd, "binder", "report", family);
		if (id > 0 && setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &id, sizeof(id)) == 0)
			return fd;
	}
	int err = errno;
	close(fd);
	errno = err;
	return -1;
}

/* The report has process IDs but no UIDs. Do not substitute UID 0 on error. */
static int rk_real_uid(__u32 pid)
{
	char path[64], line[256];
	int uid = -1;
	snprintf(path, sizeof(path), "/proc/%u/status", pid);
	FILE *f = fopen(path, "re");
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f))
		if (sscanf(line, "Uid: %d", &uid) == 1)
			break;
	fclose(f);
	return uid;
}

/* Optional estimate. The stats file is global and can be costly to generate.
 * Match both PID and Binder context; do not guess between two open FDs. */
static int rk_low_space(FILE *f, __u32 pid, const char *context, __u32 data_size)
{
	char line[512], name[256];
	unsigned proc = 0;
	int match = 0, found = 0, low = 0;
	unsigned long long free_bytes;
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "proc %u", &proc) == 1)
			match = 0;
		else if (sscanf(line, "context %255s", name) == 1)
			match = proc == pid && !strcmp(name, context);
		else if (match && sscanf(line, "  free oneway space: %llu", &free_bytes) == 1) {
			found++;
			low = free_bytes < (1u << 17) ||
			      free_bytes < 3 * (((__u64)data_size + 7) & ~7ULL);
		}
	}
	return !ferror(f) && found == 1 && low;
}

static int rk_sample_pressure(__u32 pid, const struct nlattr *context, __u32 size)
{
	static __u64 next_sample_ms;
	const char *path = getenv("RK_BINDER_STATS");
	struct timespec now;
	if (!path || !*path || !context || rk_length(context) < 2 ||
	    !memchr(rk_payload(context), 0, rk_length(context)) ||
	    clock_gettime(CLOCK_MONOTONIC, &now))
		return 0;
	__u64 ms = (__u64)now.tv_sec * 1000 + now.tv_nsec / 1000000;
	if (ms < next_sample_ms)
		return 0;
	next_sample_ms = ms + 250;
	FILE *f = fopen(path, "re");
	if (!f) {
		static int warned;
		if (!warned)
			perror("Binder stats unavailable");
		warned = 1;
		return 0;
	}
	int low = rk_low_space(f, pid, rk_payload(context), size);
	fclose(f);
	return low;
}

/* Called only for complete kernel datagrams, already checked by NLMSG_OK. */
static int rk_report_event(const struct nlmsghdr *h, __u16 family, struct rk_event *e)
{
	const struct genlmsghdr *msg = NLMSG_DATA(h);
	const struct nlattr *attr[RK_A_DATA_SIZE + 1] = {};
	__u32 error, from, to, flags, size;
	if (h->nlmsg_type != family || h->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN) ||
	    msg->cmd != RK_CMD_REPORT || msg->version != 1)
		return 0;
	int left = h->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
	rk_each_attr(a, (const char *)msg + GENL_HDRLEN, left) {
		unsigned type = a->nla_type & NLA_TYPE_MASK;
		if (type <= RK_A_DATA_SIZE)
			attr[type] = a;
	}
	if (left || attr[RK_A_IS_REPLY] || rk_u32(attr[RK_A_ERROR], &error) ||
	    rk_u32(attr[RK_A_FROM_PID], &from) || rk_u32(attr[RK_A_TO_PID], &to) ||
	    rk_u32(attr[RK_A_FLAGS], &flags) || !from || !to || from == to ||
	    from > INT32_MAX || to > INT32_MAX)
		return 0;
	memset(e, 0, sizeof(*e));
	struct rk_binder_event *b = &e->binder;
	if (error == BR_FROZEN_REPLY && !(flags & TF_ONE_WAY)) {
		b->subtype = RK_BINDER_TRANSACTION;
		strcpy(b->rpc_name, "SYNC_BINDER");
	} else if (error == BR_TRANSACTION_PENDING_FROZEN && (flags & TF_ONE_WAY) &&
		   !rk_u32(attr[RK_A_DATA_SIZE], &size) &&
		   rk_sample_pressure(to, attr[RK_A_CONTEXT], size)) {
		/* The transaction itself is emitted only by the BPF side. */
		b->subtype = RK_BINDER_FREE_BUFFER_FULL;
		b->oneway = 1;
		strcpy(b->rpc_name, "FREE_BUFFER_FULL");
	} else {
		return 0;
	}
	e->type = RK_BINDER;
	b->from_pid = from;
	b->target_pid = to;
	b->from_uid = rk_real_uid(from);
	b->target_uid = rk_real_uid(to);
	b->code = -1;
	return b->from_uid >= 0 && b->target_uid >= 0 &&
	       (b->oneway || b->target_uid > 10000);
}

#endif

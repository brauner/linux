// SPDX-License-Identifier: GPL-2.0
/*
 * What splice() and sendfile() from a socket into a pipe return and when
 * they block, for every kind of socket that implements it differently.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <linux/bpf.h>
#include <linux/genetlink.h>
#include <linux/kcm.h>
#include <linux/netlink.h>
#include <linux/smc.h>
#include <linux/tls.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>

#include "../kselftest_harness.h"
#include "../pipe/pipe_util.h"

#ifndef IPPROTO_MPTCP
#define IPPROTO_MPTCP 262
#endif
#ifndef AF_SMC
#define AF_SMC 43
#endif
#ifndef AF_KCM
#define AF_KCM 41
#endif
#ifndef SOL_TLS
#define SOL_TLS 282
#endif
#ifndef TCP_ULP
#define TCP_ULP 31
#endif

#define RCVTIMEO_MS	200
#define QUICK_MS	100
#define SPLICE_LEN	(1 << 16)

enum sock_kind {
	SOCK_KIND_UNIX_STREAM,
	SOCK_KIND_UNIX_SEQPACKET,
	SOCK_KIND_UNIX_DGRAM,
	SOCK_KIND_TCP,
	SOCK_KIND_UDP,
	SOCK_KIND_MPTCP,
	SOCK_KIND_SMC,
	SOCK_KIND_TLS,
	SOCK_KIND_KCM,
};

static void set_rcvtimeo(int fd, int ms)
{
	struct timeval tv = { .tv_sec = ms / 1000, .tv_usec = (ms % 1000) * 1000 };

	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

/* A connected pair over loopback: sv[0] receives, sv[1] sends. */
static int inet_pair(int family, int type, int proto, int sv[2])
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	socklen_t len = sizeof(addr);
	int ls;

	ls = socket(family, type, proto);
	if (ls < 0)
		return -errno;
	if (bind(ls, (struct sockaddr *)&addr, sizeof(addr)) ||
	    getsockname(ls, (struct sockaddr *)&addr, &len))
		goto err;
	if (type == SOCK_DGRAM) {
		sv[0] = ls;
		sv[1] = socket(family, type, proto);
		if (sv[1] < 0 || connect(sv[1], (struct sockaddr *)&addr, sizeof(addr)))
			goto err;
		return 0;
	}
	if (listen(ls, 1))
		goto err;
	sv[1] = socket(family, type, proto);
	if (sv[1] < 0 || connect(sv[1], (struct sockaddr *)&addr, sizeof(addr)))
		goto err;
	sv[0] = accept(ls, NULL, NULL);
	if (sv[0] < 0)
		goto err;
	close(ls);
	return 0;
err:
	len = errno;
	close(ls);
	return -len;
}

static int tls_pair(int sv[2])
{
	struct tls12_crypto_info_aes_gcm_128 ci = {
		.info.version = TLS_1_2_VERSION,
		.info.cipher_type = TLS_CIPHER_AES_GCM_128,
	};
	int ret;

	ret = inet_pair(AF_INET, SOCK_STREAM, 0, sv);
	if (ret)
		return ret;
	if (setsockopt(sv[0], IPPROTO_TCP, TCP_ULP, "tls", sizeof("tls")) ||
	    setsockopt(sv[1], IPPROTO_TCP, TCP_ULP, "tls", sizeof("tls")))
		return -errno;
	if (setsockopt(sv[0], SOL_TLS, TLS_RX, &ci, sizeof(ci)) ||
	    setsockopt(sv[1], SOL_TLS, TLS_TX, &ci, sizeof(ci)))
		return -errno;
	return 0;
}

/* KCM on top of TCP. Every TCP segment is one message. */
static int kcm_pair(int sv[2], int *tcp_rx)
{
	struct bpf_insn prog[] = {
		/* r0 = skb->len */
		{ .code = BPF_LDX | BPF_MEM | BPF_W, .dst_reg = BPF_REG_0,
		  .src_reg = BPF_REG_1, .off = offsetof(struct __sk_buff, len) },
		{ .code = BPF_JMP | BPF_EXIT },
	};
	union bpf_attr attr = {
		.prog_type = BPF_PROG_TYPE_SOCKET_FILTER,
		.insns = (unsigned long)prog,
		.insn_cnt = ARRAY_SIZE(prog),
		.license = (unsigned long)"GPL",
	};
	struct kcm_attach attach;
	int tcp[2], kcm, bpf, ret;

	kcm = socket(AF_KCM, SOCK_SEQPACKET, KCMPROTO_CONNECTED);
	if (kcm < 0)
		return -errno;
	bpf = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
	if (bpf < 0)
		return -errno;
	ret = inet_pair(AF_INET, SOCK_STREAM, 0, tcp);
	if (ret)
		return ret;
	attach.fd = tcp[0];
	attach.bpf_fd = bpf;
	if (ioctl(kcm, SIOCKCMATTACH, &attach))
		return -errno;
	close(bpf);
	*tcp_rx = tcp[0];
	sv[0] = kcm;
	sv[1] = tcp[1];
	return 0;
}

struct genl_req {
	struct nlmsghdr nh;
	struct genlmsghdr gh;
	char attrs[128];
};

static void genl_attr(struct genl_req *req, int type, const void *data, int len)
{
	struct nlattr *na = (void *)req + NLMSG_ALIGN(req->nh.nlmsg_len);

	na->nla_type = type;
	na->nla_len = NLA_HDRLEN + len;
	memcpy((char *)na + NLA_HDRLEN, data, len);
	req->nh.nlmsg_len = NLMSG_ALIGN(req->nh.nlmsg_len) + NLA_ALIGN(na->nla_len);
}

static int genl_talk(int fd, struct genl_req *req, char *reply, int size)
{
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	struct nlmsghdr *nh = (void *)reply;
	int n;

	if (sendto(fd, req, req->nh.nlmsg_len, 0, (void *)&sa, sizeof(sa)) < 0)
		return -errno;
	n = recv(fd, reply, size, 0);
	if (n < 0)
		return -errno;
	if (nh->nlmsg_type == NLMSG_ERROR)
		return ((struct nlmsgerr *)NLMSG_DATA(nh))->error;
	return n;
}

/*
 * Add or remove an SMC user EID. SMC only uses its loopback device if there
 * is one. Without it every connection falls back to TCP.
 */
static int smc_ueid(bool add)
{
	char eid[SMC_MAX_EID_LEN + 1], reply[4096];
	struct genl_req req = {};
	int fd, n, len, family = -1;
	struct nlattr *na;

	memset(eid, ' ', SMC_MAX_EID_LEN);
	memcpy(eid, "KSELFTEST", strlen("KSELFTEST"));
	eid[SMC_MAX_EID_LEN] = 0;

	fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
	if (fd < 0)
		return -errno;

	req.nh.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
	req.nh.nlmsg_type = GENL_ID_CTRL;
	req.nh.nlmsg_flags = NLM_F_REQUEST;
	req.gh.cmd = CTRL_CMD_GETFAMILY;
	req.gh.version = 1;
	genl_attr(&req, CTRL_ATTR_FAMILY_NAME, SMC_GENL_FAMILY_NAME,
		  sizeof(SMC_GENL_FAMILY_NAME));
	n = genl_talk(fd, &req, reply, sizeof(reply));
	if (n < 0) {
		close(fd);
		return n;
	}
	na = (void *)reply + NLMSG_LENGTH(GENL_HDRLEN);
	len = n - NLMSG_LENGTH(GENL_HDRLEN);
	while (len >= NLA_HDRLEN && na->nla_len >= NLA_HDRLEN && na->nla_len <= len) {
		if (na->nla_type == CTRL_ATTR_FAMILY_ID)
			family = *(__u16 *)((char *)na + NLA_HDRLEN);
		len -= NLA_ALIGN(na->nla_len);
		na = (void *)na + NLA_ALIGN(na->nla_len);
	}
	if (family < 0) {
		close(fd);
		return -ENOENT;
	}

	memset(&req, 0, sizeof(req));
	req.nh.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
	req.nh.nlmsg_type = family;
	req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	req.gh.cmd = add ? SMC_NETLINK_ADD_UEID : SMC_NETLINK_REMOVE_UEID;
	req.gh.version = SMC_GENL_FAMILY_VERSION;
	genl_attr(&req, SMC_NLA_EID_TABLE_ENTRY, eid, sizeof(eid));
	n = genl_talk(fd, &req, reply, sizeof(reply));
	close(fd);
	return n < 0 ? n : 0;
}

static long long tcp_bytes_received(int fd)
{
	struct tcp_info info = {};
	socklen_t len = sizeof(info);

	if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len))
		return -1;
	return info.tcpi_bytes_received;
}

/*
 * Did the SMC connection fall back to TCP? Then data shows up in the
 * counters of the TCP connection that every SMC connection has.
 */
static bool smc_fell_back(int rx, int tx)
{
	long long before = tcp_bytes_received(rx);
	char c = 0;

	if (send(tx, &c, 1, 0) != 1 || recv(rx, &c, 1, 0) != 1)
		return true;
	return tcp_bytes_received(rx) != before;
}

FIXTURE(sock)
{
	int rx, tx, aux;
	int pipe[2];
	/* O_NONBLOCK on the socket keeps a splice from waiting for data. */
	bool o_nonblock;
	/* SPLICE_F_NONBLOCK alone keeps a splice from waiting for data. */
	bool splice_nonblock;
	bool ueid_added;
};

FIXTURE_VARIANT(sock)
{
	enum sock_kind kind;
	/* A read from the stream ends at EOF when the sender shuts down. */
	bool stream;
	/* SPLICE_F_NONBLOCK alone keeps the socket from waiting for data. */
	bool splice_nonblock;
	/* Not the TCP fallback. */
	bool smc_native;
};

FIXTURE_VARIANT_ADD(sock, unix_stream)
{
	.kind = SOCK_KIND_UNIX_STREAM,
	.stream = true,
	.splice_nonblock = true,
};

FIXTURE_VARIANT_ADD(sock, unix_seqpacket)
{
	.kind = SOCK_KIND_UNIX_SEQPACKET,
};

FIXTURE_VARIANT_ADD(sock, unix_dgram)
{
	.kind = SOCK_KIND_UNIX_DGRAM,
};

FIXTURE_VARIANT_ADD(sock, tcp)
{
	.kind = SOCK_KIND_TCP,
	.stream = true,
};

FIXTURE_VARIANT_ADD(sock, udp)
{
	.kind = SOCK_KIND_UDP,
};

FIXTURE_VARIANT_ADD(sock, mptcp)
{
	.kind = SOCK_KIND_MPTCP,
	.stream = true,
};

/* Whatever SMC does on this system. Without setup that is the TCP fallback. */
FIXTURE_VARIANT_ADD(sock, smc)
{
	.kind = SOCK_KIND_SMC,
	.stream = true,
};

/* SMC over its loopback device. */
FIXTURE_VARIANT_ADD(sock, smc_native)
{
	.kind = SOCK_KIND_SMC,
	.stream = true,
	.smc_native = true,
};

FIXTURE_VARIANT_ADD(sock, tls)
{
	.kind = SOCK_KIND_TLS,
	.stream = true,
	.splice_nonblock = true,
};

FIXTURE_VARIANT_ADD(sock, kcm)
{
	.kind = SOCK_KIND_KCM,
	.splice_nonblock = true,
};

FIXTURE_SETUP(sock)
{
	int sv[2], ret = 0;

	self->aux = -1;
	self->o_nonblock = true;
	self->splice_nonblock = variant->splice_nonblock;
	if (variant->smc_native)
		self->ueid_added = !smc_ueid(true);

	switch (variant->kind) {
	case SOCK_KIND_UNIX_STREAM:
		ret = socketpair(AF_UNIX, SOCK_STREAM, 0, sv) ? -errno : 0;
		break;
	case SOCK_KIND_UNIX_SEQPACKET:
		ret = socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) ? -errno : 0;
		break;
	case SOCK_KIND_UNIX_DGRAM:
		ret = socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) ? -errno : 0;
		break;
	case SOCK_KIND_TCP:
		ret = inet_pair(AF_INET, SOCK_STREAM, 0, sv);
		break;
	case SOCK_KIND_UDP:
		ret = inet_pair(AF_INET, SOCK_DGRAM, 0, sv);
		break;
	case SOCK_KIND_MPTCP:
		ret = inet_pair(AF_INET, SOCK_STREAM, IPPROTO_MPTCP, sv);
		break;
	case SOCK_KIND_SMC:
		ret = inet_pair(AF_SMC, SOCK_STREAM, 0, sv);
		break;
	case SOCK_KIND_TLS:
		ret = tls_pair(sv);
		break;
	case SOCK_KIND_KCM:
		ret = kcm_pair(sv, &self->aux);
		break;
	}
	if (ret == -EAFNOSUPPORT || ret == -EPROTONOSUPPORT || ret == -ENOPROTOOPT ||
	    ret == -ENOENT || ret == -EPERM || ret == -EINVAL || ret == -ESOCKTNOSUPPORT)
		SKIP(return, "socket type not available: %s", strerror(-ret));
	ASSERT_EQ(ret, 0);
	self->rx = sv[0];
	self->tx = sv[1];
	ASSERT_EQ(pipe(self->pipe), 0);
	signal(SIGPIPE, SIG_IGN);

	if (variant->kind == SOCK_KIND_SMC) {
		bool fallback = smc_fell_back(self->rx, self->tx);

		if (variant->smc_native && fallback)
			SKIP(return, "SMC falls back to TCP");
		/* SMC itself only looks at SPLICE_F_NONBLOCK. */
		if (!fallback) {
			self->o_nonblock = false;
			self->splice_nonblock = true;
		}
	}
}

FIXTURE_TEARDOWN(sock)
{
	close(self->rx);
	close(self->tx);
	close(self->pipe[0]);
	close(self->pipe[1]);
	if (self->aux >= 0)
		close(self->aux);
	if (self->ueid_added)
		smc_ueid(false);
}

static void fill(char *buf, size_t len, unsigned char seed)
{
	size_t i;

	for (i = 0; i < len; i++)
		buf[i] = seed + i;
}

/* Data that is there is spliced and arrives intact. */
TEST_F(sock, basic)
{
	char out[1000], in[1000];

	fill(out, sizeof(out), 1);
	ASSERT_EQ(send(self->tx, out, sizeof(out), 0), sizeof(out));
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0), sizeof(out));
	ASSERT_EQ(read(self->pipe[0], in, sizeof(in)), sizeof(in));
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);
}

/* sendfile() into a pipe takes the same path. */
TEST_F(sock, sendfile)
{
	char out[1000], in[1000];

	fill(out, sizeof(out), 2);
	ASSERT_EQ(send(self->tx, out, sizeof(out), 0), sizeof(out));
	ASSERT_EQ(sendfile(self->pipe[1], self->rx, NULL, SPLICE_LEN), sizeof(out));
	ASSERT_EQ(read(self->pipe[0], in, sizeof(in)), sizeof(in));
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);

	set_nonblock(self->rx);
	/* The way out for a socket that doesn't care about O_NONBLOCK. */
	if (!self->o_nonblock)
		set_rcvtimeo(self->rx, RCVTIMEO_MS);
	ASSERT_EQ(sendfile(self->pipe[1], self->rx, NULL, SPLICE_LEN), -1);
	ASSERT_EQ(errno, EAGAIN);
}

/* A stream hands out what was asked for and keeps the rest. */
TEST_F(sock, partial)
{
	char out[3000], in[3000];

	fill(out, sizeof(out), 3);
	ASSERT_EQ(send(self->tx, out, sizeof(out), 0), sizeof(out));
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, 1000, 0), 1000);
	if (variant->stream) {
		ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0), 2000);
		ASSERT_EQ(read(self->pipe[0], in, sizeof(in)), sizeof(in));
		ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);
	} else {
		ASSERT_EQ(read(self->pipe[0], in, sizeof(in)), 1000);
		ASSERT_EQ(memcmp(out, in, 1000), 0);
	}
}

/* O_NONBLOCK on the socket: no data means -EAGAIN at once, for nearly everyone. */
TEST_F(sock, nonblock)
{
	long long t0 = now_ms();

	set_nonblock(self->rx);
	if (!self->o_nonblock)
		set_rcvtimeo(self->rx, RCVTIMEO_MS);
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0), -1);
	ASSERT_EQ(errno, EAGAIN);
	/* The braces are needed: an ASSERT is more than one statement. */
	if (self->o_nonblock) {
		ASSERT_LT(now_ms() - t0, QUICK_MS);
	} else {
		ASSERT_GE(now_ms() - t0, RCVTIMEO_MS - 10);
	}
}

/* SO_RCVTIMEO bounds the wait for data and ends it with -EAGAIN. */
TEST_F(sock, rcvtimeo)
{
	long long t0 = now_ms();

	set_rcvtimeo(self->rx, RCVTIMEO_MS);
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0), -1);
	ASSERT_EQ(errno, EAGAIN);
	/* The timeout is counted in ticks and can end up to one tick early. */
	ASSERT_GE(now_ms() - t0, RCVTIMEO_MS - 10);
}

/* Whether SPLICE_F_NONBLOCK applies to the socket depends on the protocol. */
TEST_F(sock, splice_f_nonblock)
{
	long long t0 = now_ms();

	set_rcvtimeo(self->rx, RCVTIMEO_MS);
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN,
			 SPLICE_F_NONBLOCK), -1);
	ASSERT_EQ(errno, EAGAIN);
	/* The braces are needed: an ASSERT is more than one statement. */
	if (self->splice_nonblock) {
		ASSERT_LT(now_ms() - t0, QUICK_MS);
	} else {
		ASSERT_GE(now_ms() - t0, RCVTIMEO_MS - 10);
	}
}

/* The sender is done: EOF. */
TEST_F(sock, eof)
{
	if (!variant->stream)
		SKIP(return, "not a stream");

	ASSERT_EQ(shutdown(self->tx, SHUT_WR), 0);
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0), 0);
}

static void *send_later(void *arg)
{
	int fd = (long)arg;
	char out[500];

	fill(out, sizeof(out), 4);
	usleep(QUICK_MS * 1000);
	if (send(fd, out, sizeof(out), 0) != sizeof(out))
		perror("send");
	return NULL;
}

/* A blocking splice() sleeps until data arrives and returns it. */
TEST_F(sock, wait_for_data)
{
	char out[500], in[500];
	long long t0 = now_ms();
	pthread_t thread;

	fill(out, sizeof(out), 4);
	ASSERT_EQ(pthread_create(&thread, NULL, send_later, (void *)(long)self->tx), 0);
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0), sizeof(out));
	ASSERT_GE(now_ms() - t0, QUICK_MS - 10);
	pthread_join(thread, NULL);
	ASSERT_EQ(read(self->pipe[0], in, sizeof(in)), sizeof(in));
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);
}

/*
 * The last reader of the pipe leaves while a splice() waits for data. What
 * arrives then still goes into the pipe and the splice() returns it: nothing
 * that a socket has handed out is lost. The next splice() is told that nobody
 * reads and leaves its data in the socket.
 */
TEST_F(sock, reader_leaves)
{
	char out[500], in[500], path[64], c;
	pthread_t thread;
	int status, fd;
	pid_t pid;

	snprintf(path, sizeof(path), "/proc/self/fd/%d", self->pipe[1]);
	if (access(path, F_OK))
		SKIP(return, "no /proc");

	fill(out, sizeof(out), 4);
	pid = fork();
	ASSERT_GE(pid, 0);
	if (!pid) {
		close(self->pipe[0]);
		_exit(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0) != sizeof(out));
	}
	ASSERT_EQ(wait_asleep(pid), 0);

	/* The close may have to wait for the splice(). The sender doesn't. */
	ASSERT_EQ(pthread_create(&thread, NULL, send_later, (void *)(long)self->tx), 0);
	close(self->pipe[0]);
	self->pipe[0] = -1;
	pthread_join(thread, NULL);
	ASSERT_EQ(waitpid(pid, &status, 0), pid);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_EQ(WEXITSTATUS(status), 0);

	ASSERT_EQ(send(self->tx, "x", 1, 0), 1);
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0), -1);
	ASSERT_EQ(errno, EPIPE);

	fd = open(path, O_RDONLY | O_NONBLOCK);
	ASSERT_GE(fd, 0);
	ASSERT_EQ(read(fd, in, sizeof(in)), sizeof(in));
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);
	close(fd);

	/* SMC only lets go of the rest once the pipe has been read. */
	ASSERT_EQ(recv(self->rx, &c, 1, 0), 1);
	ASSERT_EQ(c, 'x');
}

struct second_reader {
	int fd;
	bool stop;
};

static void *read_all(void *arg)
{
	struct second_reader *sr = arg;
	char buf[64];

	while (!__atomic_load_n(&sr->stop, __ATOMIC_RELAXED))
		recv(sr->fd, buf, sizeof(buf), 0);
	return NULL;
}

static void *send_often(void *arg)
{
	long long end = now_ms() + 8 * RCVTIMEO_MS;
	int fd = (long)arg;

	while (now_ms() < end) {
		send(fd, "s", 1, 0);
		usleep(10 * 1000);
	}
	return NULL;
}

/*
 * SO_RCVTIMEO bounds one call, also when a second reader of the socket is
 * faster whenever data arrives. The splice() gets data or -EAGAIN. It doesn't
 * start to wait all over each time it comes up empty.
 */
TEST_F(sock, rcvtimeo_second_reader)
{
	struct second_reader sr = { .fd = self->rx };
	pthread_t reader, sender;
	long long t0;
	ssize_t n;

	set_rcvtimeo(self->rx, RCVTIMEO_MS);
	ASSERT_EQ(pthread_create(&reader, NULL, read_all, &sr), 0);
	ASSERT_EQ(pthread_create(&sender, NULL, send_often, (void *)(long)self->tx), 0);
	t0 = now_ms();
	n = splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0);
	/* The braces are needed: an ASSERT is more than one statement. */
	if (n < 0) {
		ASSERT_EQ(errno, EAGAIN);
	}
	ASSERT_LT(now_ms() - t0, 4 * RCVTIMEO_MS);
	pthread_join(sender, NULL);
	__atomic_store_n(&sr.stop, true, __ATOMIC_RELAXED);
	pthread_join(reader, NULL);
}

/* Data below SO_RCVLOWAT still gets spliced, when the timeout ends at the latest. */
TEST_F(sock, wait_rcvlowat)
{
	int lowat = 2000;
	char in[500];
	pthread_t thread;

	if (setsockopt(self->rx, SOL_SOCKET, SO_RCVLOWAT, &lowat, sizeof(lowat)))
		SKIP(return, "no SO_RCVLOWAT");
	set_rcvtimeo(self->rx, 3 * QUICK_MS);
	ASSERT_EQ(pthread_create(&thread, NULL, send_later, (void *)(long)self->tx), 0);
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0), sizeof(in));
	pthread_join(thread, NULL);
	ASSERT_EQ(read(self->pipe[0], in, sizeof(in)), sizeof(in));
}

static void *shutdown_later(void *arg)
{
	usleep(QUICK_MS * 1000);
	shutdown((long)arg, SHUT_WR);
	return NULL;
}

/* A blocking splice() sees the sender finishing. */
TEST_F(sock, wait_for_eof)
{
	long long t0 = now_ms();
	pthread_t thread;

	if (!variant->stream)
		SKIP(return, "not a stream");

	ASSERT_EQ(pthread_create(&thread, NULL, shutdown_later, (void *)(long)self->tx), 0);
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0), 0);
	ASSERT_GE(now_ms() - t0, QUICK_MS - 10);
	pthread_join(thread, NULL);
}

/* A signal ends the wait for data with -EINTR. */
TEST_F(sock, signal)
{
	struct itimerval it = { .it_value.tv_usec = QUICK_MS * 1000 };
	struct sigaction sa = { .sa_handler = sigalrm };

	ASSERT_EQ(sigaction(SIGALRM, &sa, NULL), 0);
	ASSERT_EQ(setitimer(ITIMER_REAL, &it, NULL), 0);
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0), -1);
	ASSERT_EQ(errno, EINTR);

	/* Same with a receive timeout that hasn't expired. */
	set_rcvtimeo(self->rx, 10000);
	ASSERT_EQ(setitimer(ITIMER_REAL, &it, NULL), 0);
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0), -1);
	ASSERT_EQ(errno, EINTR);
}

/* A full pipe: -EAGAIN with SPLICE_F_NONBLOCK and the data stays in the socket. */
TEST_F(sock, pipe_full)
{
	char out[1000], in[1000], junk[4096];
	int i, size;

	size = fcntl(self->pipe[1], F_GETPIPE_SZ);
	ASSERT_GT(size, 0);
	memset(junk, 0, sizeof(junk));
	for (i = 0; i < size / (int)sizeof(junk); i++)
		ASSERT_EQ(write(self->pipe[1], junk, sizeof(junk)), sizeof(junk));

	fill(out, sizeof(out), 5);
	ASSERT_EQ(send(self->tx, out, sizeof(out), 0), sizeof(out));
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN,
			 SPLICE_F_NONBLOCK), -1);
	ASSERT_EQ(errno, EAGAIN);

	for (i = 0; i < size / (int)sizeof(junk); i++)
		ASSERT_EQ(read(self->pipe[0], junk, sizeof(junk)), sizeof(junk));
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0), sizeof(out));
	ASSERT_EQ(read(self->pipe[0], in, sizeof(in)), sizeof(in));
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);
}

/* A pipe nobody reads: -EPIPE and the data stays in the socket. */
TEST_F(sock, pipe_no_readers)
{
	char out[1000], in[1000];

	fill(out, sizeof(out), 6);
	ASSERT_EQ(send(self->tx, out, sizeof(out), 0), sizeof(out));
	close(self->pipe[0]);
	self->pipe[0] = -1;
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0), -1);
	ASSERT_EQ(errno, EPIPE);
	ASSERT_EQ(recv(self->rx, in, sizeof(in), 0), sizeof(in));
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);
}

/* No data and no readers: -EPIPE comes first. */
TEST_F(sock, pipe_no_readers_no_data)
{
	close(self->pipe[0]);
	self->pipe[0] = -1;
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0), -1);
	ASSERT_EQ(errno, EPIPE);
}

/* A socket has no position. */
TEST_F(sock, offset)
{
	loff_t off = 0;

	ASSERT_EQ(send(self->tx, "x", 1, 0), 1);
	ASSERT_EQ(splice(self->rx, &off, self->pipe[1], NULL, SPLICE_LEN, 0), -1);
	ASSERT_EQ(errno, EINVAL);
}

/* SO_PEEK_OFF is about MSG_PEEK. A splice() gets what arrives. */
TEST_F(sock, peek_off)
{
	char out[500], in[500];
	pthread_t thread;
	int off = 1000;

	if (setsockopt(self->rx, SOL_SOCKET, SO_PEEK_OFF, &off, sizeof(off)))
		SKIP(return, "no SO_PEEK_OFF");

	fill(out, sizeof(out), 4);
	ASSERT_EQ(pthread_create(&thread, NULL, send_later, (void *)(long)self->tx), 0);
	ASSERT_EQ(splice(self->rx, NULL, self->pipe[1], NULL, SPLICE_LEN, 0), sizeof(out));
	pthread_join(thread, NULL);
	ASSERT_EQ(read(self->pipe[0], in, sizeof(in)), sizeof(in));
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);
}

/*
 * TCP doesn't splice an urgent byte. With nothing else in the queue a
 * blocking socket returns 0 and a non-blocking one -EAGAIN. Neither waits.
 */
TEST(tcp_urgent)
{
	struct pollfd pfd = { .events = POLLPRI };
	int sv[2], p[2];
	long long t0;

	ASSERT_EQ(inet_pair(AF_INET, SOCK_STREAM, 0, sv), 0);
	ASSERT_EQ(pipe(p), 0);
	ASSERT_EQ(send(sv[1], "!", 1, MSG_OOB), 1);
	pfd.fd = sv[0];
	ASSERT_EQ(poll(&pfd, 1, 10 * QUICK_MS), 1);

	t0 = now_ms();
	ASSERT_EQ(splice(sv[0], NULL, p[1], NULL, SPLICE_LEN, 0), 0);
	ASSERT_LT(now_ms() - t0, QUICK_MS);

	set_nonblock(sv[0]);
	ASSERT_EQ(splice(sv[0], NULL, p[1], NULL, SPLICE_LEN, 0), -1);
	ASSERT_EQ(errno, EAGAIN);
	ASSERT_LT(now_ms() - t0, QUICK_MS);

	close(sv[0]);
	close(sv[1]);
	close(p[0]);
	close(p[1]);
}

static void *send_twice(void *arg)
{
	int fd = (long)arg;
	char out[1500];

	memset(out, 'l', sizeof(out));
	usleep(QUICK_MS * 1000);
	if (send(fd, out, 500, 0) != 500)
		perror("send");
	usleep(QUICK_MS * 1000);
	if (send(fd, out, 1500, 0) != 1500)
		perror("send");
	return NULL;
}

/*
 * A unix stream socket keeps waiting until it has spliced as much as
 * SO_RCVLOWAT asks for, here across two arrivals of data.
 */
TEST(unix_rcvlowat)
{
	int sv[2], p[2], lowat = 2000;
	long long t0 = now_ms();
	pthread_t thread;

	ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
	ASSERT_EQ(pipe(p), 0);
	ASSERT_EQ(setsockopt(sv[0], SOL_SOCKET, SO_RCVLOWAT, &lowat, sizeof(lowat)), 0);
	ASSERT_EQ(pthread_create(&thread, NULL, send_twice, (void *)(long)sv[1]), 0);
	ASSERT_EQ(splice(sv[0], NULL, p[1], NULL, SPLICE_LEN, 0), lowat);
	ASSERT_GE(now_ms() - t0, 2 * QUICK_MS - 10);
	pthread_join(thread, NULL);

	close(sv[0]);
	close(sv[1]);
	close(p[0]);
	close(p[1]);
}

/*
 * A unix stream socket puts every chunk that was sent into a buffer of its
 * own. However little is in them, a pipe takes as many as it has slots for
 * in one call, also when that is a megabyte's worth, and the rest stays in
 * the socket.
 */
TEST(unix_big_pipe)
{
	int sv[2], p[2], size = 1 << 20, sndbuf = 1 << 20, slots, i;
	char buf[4096];

	ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
	ASSERT_EQ(pipe(p), 0);
	if (fcntl(p[1], F_SETPIPE_SZ, size) != size)
		SKIP(return, "no pipe of a megabyte");
	slots = size / sysconf(_SC_PAGESIZE);
	setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

	for (i = 0; i < slots + 20; i++)
		ASSERT_EQ(send(sv[1], "f", 1, MSG_DONTWAIT), 1);
	ASSERT_EQ(splice(sv[0], NULL, p[1], NULL, size, SPLICE_F_NONBLOCK), slots);
	ASSERT_EQ(read(p[0], buf, sizeof(buf)), slots);
	for (i = 0; i < slots; i++)
		ASSERT_EQ(buf[i], 'f');
	ASSERT_EQ(recv(sv[0], buf, sizeof(buf), MSG_DONTWAIT), 20);

	close(sv[0]);
	close(sv[1]);
	close(p[0]);
	close(p[1]);
}

TEST_HARNESS_MAIN

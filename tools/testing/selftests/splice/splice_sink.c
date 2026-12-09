// SPDX-License-Identifier: GPL-2.0
/*
 * What splice() out of a pipe, tee() and vmsplice() return and when they
 * block, for files, sockets, terminals and pipes as the other side.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <pty.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>

#include "../kselftest_harness.h"
#include "../pipe/pipe_util.h"

#define QUICK_MS	100
#define SNDTIMEO_MS	200

static void fill(char *buf, size_t len, unsigned char seed)
{
	size_t i;

	for (i = 0; i < len; i++)
		buf[i] = seed + i * 7;
}

static int tcp_pair(int sv[2])
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	socklen_t len = sizeof(addr);
	int ls = socket(AF_INET, SOCK_STREAM, 0);

	if (ls < 0 || bind(ls, (struct sockaddr *)&addr, sizeof(addr)) ||
	    listen(ls, 1) || getsockname(ls, (struct sockaddr *)&addr, &len))
		return -1;
	sv[0] = socket(AF_INET, SOCK_STREAM, 0);
	if (sv[0] < 0 || connect(sv[0], (struct sockaddr *)&addr, sizeof(addr)))
		return -1;
	sv[1] = accept(ls, NULL, NULL);
	close(ls);
	return sv[1] < 0 ? -1 : 0;
}

FIXTURE(sink)
{
	char path[PATH_MAX];
	int pipe[2];
	/* Where the pipe is spliced to and where that can be read back. */
	int out, back;
};

enum sink_kind {
	SINK_FILE,
	SINK_UNIX,
	SINK_TCP,
	SINK_TTY,
};

FIXTURE_VARIANT(sink)
{
	enum sink_kind kind;
	/* It can fill up and then blocks or fails with -EAGAIN. */
	bool fills;
	/* It is a socket, so there is SO_SNDTIMEO and -EPIPE. */
	bool socket;
};

FIXTURE_VARIANT_ADD(sink, file)
{
	.kind = SINK_FILE,
};

FIXTURE_VARIANT_ADD(sink, unix_stream)
{
	.kind = SINK_UNIX,
	.fills = true,
	.socket = true,
};

FIXTURE_VARIANT_ADD(sink, tcp)
{
	.kind = SINK_TCP,
	.fills = true,
	.socket = true,
};

FIXTURE_VARIANT_ADD(sink, tty)
{
	.kind = SINK_TTY,
	.fills = true,
};

FIXTURE_SETUP(sink)
{
	int sv[2];

	signal(SIGPIPE, SIG_IGN);
	ASSERT_EQ(pipe(self->pipe), 0);
	self->path[0] = 0;
	switch (variant->kind) {
	case SINK_FILE:
		snprintf(self->path, sizeof(self->path), "/tmp/splice_sink.%d", getpid());
		self->out = open(self->path, O_RDWR | O_CREAT | O_TRUNC, 0600);
		ASSERT_GE(self->out, 0);
		self->back = open(self->path, O_RDONLY);
		ASSERT_GE(self->back, 0);
		break;
	case SINK_UNIX:
		ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
		self->out = sv[0];
		self->back = sv[1];
		break;
	case SINK_TCP:
		ASSERT_EQ(tcp_pair(sv), 0);
		self->out = sv[0];
		self->back = sv[1];
		break;
	case SINK_TTY: {
		struct termios tio;

		ASSERT_EQ(openpty(&self->back, &self->out, NULL, NULL, NULL), 0);
		ASSERT_EQ(tcgetattr(self->out, &tio), 0);
		cfmakeraw(&tio);
		ASSERT_EQ(tcsetattr(self->out, TCSANOW, &tio), 0);
		break;
	}
	}
}

FIXTURE_TEARDOWN(sink)
{
	close(self->pipe[0]);
	close(self->pipe[1]);
	close(self->out);
	close(self->back);
	if (self->path[0])
		unlink(self->path);
}

static int read_full(int fd, char *buf, size_t len)
{
	while (len) {
		ssize_t n = read(fd, buf, len);

		if (n <= 0)
			return -1;
		buf += n;
		len -= n;
	}
	return 0;
}

/* What is in the pipe arrives intact and is gone from the pipe. */
TEST_F(sink, basic)
{
	char out[10000], in[10000];
	int avail;

	fill(out, sizeof(out), 1);
	ASSERT_EQ(write(self->pipe[1], out, sizeof(out)), sizeof(out));
	ASSERT_EQ(splice(self->pipe[0], NULL, self->out, NULL, 1 << 20, SPLICE_F_NONBLOCK),
		  sizeof(out));
	ASSERT_EQ(read_full(self->back, in, sizeof(in)), 0);
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);
	ASSERT_EQ(ioctl(self->pipe[0], FIONREAD, &avail), 0);
	ASSERT_EQ(avail, 0);
}

/* Only what was asked for is taken, the rest stays in the pipe. */
TEST_F(sink, partial)
{
	char out[10000], in[10000];

	fill(out, sizeof(out), 2);
	ASSERT_EQ(write(self->pipe[1], out, sizeof(out)), sizeof(out));
	ASSERT_EQ(splice(self->pipe[0], NULL, self->out, NULL, 3000, 0), 3000);
	ASSERT_EQ(read_full(self->back, in, 3000), 0);
	ASSERT_EQ(memcmp(out, in, 3000), 0);
	ASSERT_EQ(read(self->pipe[0], in, sizeof(in)), 7000);
	ASSERT_EQ(memcmp(out + 3000, in, 7000), 0);
}

/* An empty pipe: EOF without writers, -EAGAIN with SPLICE_F_NONBLOCK or O_NONBLOCK. */
TEST_F(sink, empty)
{
	ASSERT_EQ(splice(self->pipe[0], NULL, self->out, NULL, 4096, SPLICE_F_NONBLOCK), -1);
	ASSERT_EQ(errno, EAGAIN);

	set_nonblock(self->pipe[0]);
	ASSERT_EQ(splice(self->pipe[0], NULL, self->out, NULL, 4096, 0), -1);
	ASSERT_EQ(errno, EAGAIN);

	close(self->pipe[1]);
	self->pipe[1] = -1;
	ASSERT_EQ(splice(self->pipe[0], NULL, self->out, NULL, 4096, 0), 0);
}

static void *write_later(void *arg)
{
	int fd = (long)arg;
	char out[500];

	fill(out, sizeof(out), 3);
	usleep(QUICK_MS * 1000);
	if (write(fd, out, sizeof(out)) != sizeof(out))
		perror("write");
	return NULL;
}

/* A blocking splice() waits for data in the pipe. */
TEST_F(sink, wait_for_data)
{
	char out[500], in[500];
	long long t0 = now_ms();
	pthread_t thread;

	fill(out, sizeof(out), 3);
	ASSERT_EQ(pthread_create(&thread, NULL, write_later, (void *)(long)self->pipe[1]), 0);
	ASSERT_EQ(splice(self->pipe[0], NULL, self->out, NULL, 4096, 0), sizeof(out));
	ASSERT_GE(now_ms() - t0, QUICK_MS - 10);
	pthread_join(thread, NULL);
	ASSERT_EQ(read_full(self->back, in, sizeof(in)), 0);
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);
}

/* A sink that is full: -EAGAIN if it is non-blocking and the data stays in the pipe. */
TEST_F(sink, full_nonblock)
{
	char out[1000], in[1000];

	if (!variant->fills)
		SKIP(return, "can't be filled");

	fill_fd(self->out);
	set_nonblock(self->out);
	fill(out, sizeof(out), 4);
	ASSERT_EQ(write(self->pipe[1], out, sizeof(out)), sizeof(out));
	ASSERT_EQ(splice(self->pipe[0], NULL, self->out, NULL, 4096, 0), -1);
	ASSERT_EQ(errno, EAGAIN);
	ASSERT_EQ(read(self->pipe[0], in, sizeof(in)), sizeof(in));
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);
}

/* SO_SNDTIMEO bounds the wait for a full socket. */
TEST_F(sink, sndtimeo)
{
	struct timeval tv = { .tv_usec = SNDTIMEO_MS * 1000 };
	char out[1000], in[1000];
	long long t0;

	if (!variant->socket)
		SKIP(return, "not a socket");

	fill_fd(self->out);
	ASSERT_EQ(setsockopt(self->out, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)), 0);
	fill(out, sizeof(out), 5);
	ASSERT_EQ(write(self->pipe[1], out, sizeof(out)), sizeof(out));
	t0 = now_ms();
	ASSERT_EQ(splice(self->pipe[0], NULL, self->out, NULL, 4096, 0), -1);
	ASSERT_EQ(errno, EAGAIN);
	/* The timeout is counted in ticks and can end up to one tick early. */
	ASSERT_GE(now_ms() - t0, SNDTIMEO_MS - 10);
	ASSERT_EQ(read(self->pipe[0], in, sizeof(in)), sizeof(in));
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);
}

/* A signal ends the wait for a full sink and the data stays in the pipe. */
TEST_F(sink, full_signal)
{
	struct itimerval it = { .it_value.tv_usec = QUICK_MS * 1000 };
	struct sigaction sa = { .sa_handler = sigalrm };
	char out[1000], in[1000];

	if (!variant->fills)
		SKIP(return, "can't be filled");

	fill_fd(self->out);
	fill(out, sizeof(out), 6);
	ASSERT_EQ(write(self->pipe[1], out, sizeof(out)), sizeof(out));
	ASSERT_EQ(sigaction(SIGALRM, &sa, NULL), 0);
	ASSERT_EQ(setitimer(ITIMER_REAL, &it, NULL), 0);
	ASSERT_EQ(splice(self->pipe[0], NULL, self->out, NULL, 4096, 0), -1);
	ASSERT_EQ(errno, EINTR);
	ASSERT_EQ(read(self->pipe[0], in, sizeof(in)), sizeof(in));
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);
}

/* The other end of the socket is gone: -EPIPE and the data stays in the pipe. */
TEST_F(sink, peer_gone)
{
	char out[1000], in[1000];

	if (!variant->socket)
		SKIP(return, "not a socket");

	close(self->back);
	self->back = -1;
	fill(out, sizeof(out), 7);
	ASSERT_EQ(write(self->pipe[1], out, sizeof(out)), sizeof(out));
	/* TCP only learns about it from the reset the first send triggers. */
	if (variant->kind == SINK_TCP) {
		ASSERT_EQ(write(self->pipe[1], out, sizeof(out)), sizeof(out));
		ASSERT_EQ(splice(self->pipe[0], NULL, self->out, NULL, sizeof(out), 0),
			  sizeof(out));
		usleep(QUICK_MS * 1000);
	}
	ASSERT_EQ(splice(self->pipe[0], NULL, self->out, NULL, 4096, 0), -1);
	ASSERT_EQ(errno, EPIPE);
	ASSERT_EQ(read(self->pipe[0], in, sizeof(in)), sizeof(in));
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);
}

/* A file is written at its position or at the offset given. */
TEST_F(sink, position)
{
	char out[10000];
	loff_t off = 20000;
	struct stat st;

	if (variant->kind != SINK_FILE)
		SKIP(return, "not a file");

	fill(out, sizeof(out), 8);
	ASSERT_EQ(write(self->pipe[1], out, sizeof(out)), sizeof(out));
	ASSERT_EQ(splice(self->pipe[0], NULL, self->out, NULL, 4000, 0), 4000);
	ASSERT_EQ(lseek(self->out, 0, SEEK_CUR), 4000);
	ASSERT_EQ(splice(self->pipe[0], NULL, self->out, &off, 6000, 0), 6000);
	ASSERT_EQ(off, 26000);
	ASSERT_EQ(lseek(self->out, 0, SEEK_CUR), 4000);
	ASSERT_EQ(fstat(self->out, &st), 0);
	ASSERT_EQ(st.st_size, 26000);

	/* O_APPEND is refused. */
	ASSERT_EQ(write(self->pipe[1], out, 100), 100);
	fcntl(self->out, F_SETFL, fcntl(self->out, F_GETFL) | O_APPEND);
	ASSERT_EQ(splice(self->pipe[0], NULL, self->out, NULL, 100, 0), -1);
	ASSERT_EQ(errno, EINVAL);
}

struct drain {
	int fd;
	size_t len;
	unsigned long sum;
};

static void *drain_thread(void *arg)
{
	struct drain *d = arg;
	unsigned char buf[65536];
	size_t got = 0, i;

	while (got < d->len) {
		ssize_t n = read(d->fd, buf, sizeof(buf));

		if (n <= 0)
			break;
		for (i = 0; i < (size_t)n; i++)
			d->sum += buf[i] * ((got + i) % 251 + 1);
		got += n;
	}
	return NULL;
}

/* A megabyte through the pipe in whatever pieces the sink takes. */
TEST_F(sink, stream)
{
	size_t len = 1 << 20, done = 0, written = 0, i;
	struct drain d = { .fd = self->back, .len = len };
	unsigned long sum = 0;
	unsigned char *data;
	pthread_t thread;

	data = malloc(len);
	ASSERT_NE(data, NULL);
	for (i = 0; i < len; i++) {
		data[i] = (i * 31 + 7) >> 3;
		sum += data[i] * (i % 251 + 1);
	}
	if (variant->kind != SINK_FILE) {
		ASSERT_EQ(pthread_create(&thread, NULL, drain_thread, &d), 0);
	}

	set_nonblock(self->pipe[1]);
	while (done < len) {
		ssize_t n;

		if (written < len) {
			n = write(self->pipe[1], data + written, len - written);
			if (n > 0)
				written += n;
			else
				ASSERT_EQ(errno, EAGAIN);
		}
		n = splice(self->pipe[0], NULL, self->out, NULL, len, 0);
		ASSERT_GT(n, 0);
		done += n;
	}

	if (variant->kind == SINK_FILE)
		drain_thread(&d);
	else
		pthread_join(thread, NULL);
	ASSERT_EQ(d.sum, sum);
	free(data);
}

TEST(tee_duplicates)
{
	char out[5000], in[5000];
	int a[2], b[2];

	ASSERT_EQ(pipe(a), 0);
	ASSERT_EQ(pipe(b), 0);

	/* Nothing to duplicate. */
	ASSERT_EQ(tee(a[0], b[1], 4096, SPLICE_F_NONBLOCK), -1);
	ASSERT_EQ(errno, EAGAIN);

	fill(out, sizeof(out), 9);
	ASSERT_EQ(write(a[1], out, sizeof(out)), sizeof(out));
	ASSERT_EQ(tee(a[0], b[1], 1 << 20, 0), sizeof(out));
	/* Both pipes have it now. */
	ASSERT_EQ(read(b[0], in, sizeof(in)), sizeof(in));
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);
	ASSERT_EQ(read(a[0], in, sizeof(in)), sizeof(in));
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);

	/* No writers and nothing left: EOF. */
	close(a[1]);
	ASSERT_EQ(tee(a[0], b[1], 4096, 0), 0);

	/* No readers: -EPIPE. */
	signal(SIGPIPE, SIG_IGN);
	ASSERT_EQ(pipe(a), 0);
	ASSERT_EQ(write(a[1], out, 100), 100);
	close(b[0]);
	ASSERT_EQ(tee(a[0], b[1], 4096, 0), -1);
	ASSERT_EQ(errno, EPIPE);
}

/* Fill @fd with full buffers. Returns how many went in. */
static int fill_pipe(int fd, const char *page, int page_size)
{
	int n = 0, fl = fcntl(fd, F_GETFL);

	fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	while (write(fd, page, page_size) == page_size)
		n++;
	fcntl(fd, F_SETFL, fl);
	return n;
}

TEST(pipe_to_pipe_moves)
{
	int page_size = sysconf(_SC_PAGESIZE);
	char out[5000], in[5000];
	int a[2], b[2], i, n;
	char *junk;

	junk = calloc(1, page_size);
	ASSERT_NE(junk, NULL);
	ASSERT_EQ(pipe(a), 0);
	ASSERT_EQ(pipe(b), 0);

	ASSERT_EQ(splice(a[0], NULL, b[1], NULL, 4096, SPLICE_F_NONBLOCK), -1);
	ASSERT_EQ(errno, EAGAIN);

	fill(out, sizeof(out), 10);
	ASSERT_EQ(write(a[1], out, sizeof(out)), sizeof(out));
	ASSERT_EQ(splice(a[0], NULL, b[1], NULL, 3000, 0), 3000);
	ASSERT_EQ(splice(a[0], NULL, b[1], NULL, 1 << 20, 0), 2000);
	ASSERT_EQ(read(b[0], in, sizeof(in)), sizeof(in));
	ASSERT_EQ(memcmp(out, in, sizeof(in)), 0);

	/* A full pipe at the other end. */
	n = fill_pipe(b[1], junk, page_size);
	ASSERT_GT(n, 0);
	ASSERT_EQ(write(a[1], out, 100), 100);
	ASSERT_EQ(splice(a[0], NULL, b[1], NULL, 4096, SPLICE_F_NONBLOCK), -1);
	ASSERT_EQ(errno, EAGAIN);
	for (i = 0; i < n; i++)
		ASSERT_EQ(read(b[0], junk, page_size), page_size);

	/* No writers and nothing left: EOF. */
	close(a[1]);
	ASSERT_EQ(read(a[0], in, 100), 100);
	ASSERT_EQ(splice(a[0], NULL, b[1], NULL, 4096, 0), 0);
	free(junk);
}

TEST(vmsplice_both_ways)
{
	int page_size = sysconf(_SC_PAGESIZE);
	const size_t len = 3 * page_size;
	char *out, *in, *bad, *junk;
	struct iovec iov;
	int p[2], i, n;

	signal(SIGPIPE, SIG_IGN);
	ASSERT_EQ(pipe(p), 0);
	junk = calloc(1, page_size);
	in = malloc(len);
	ASSERT_NE(junk, NULL);
	ASSERT_NE(in, NULL);
	/* Whole pages, so that a page is a pipe buffer. */
	out = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(out, MAP_FAILED);
	iov.iov_base = out;
	iov.iov_len = len;

	/* Into the pipe. */
	fill(out, len, 11);
	ASSERT_EQ(vmsplice(p[1], &iov, 1, 0), len);
	ASSERT_EQ(read(p[0], in, len), len);
	ASSERT_EQ(memcmp(out, in, len), 0);

	/* Out of the pipe. */
	ASSERT_EQ(write(p[1], out, len), len);
	memset(in, 0, len);
	iov.iov_base = in;
	ASSERT_EQ(vmsplice(p[0], &iov, 1, 0), len);
	ASSERT_EQ(memcmp(out, in, len), 0);
	ASSERT_EQ(vmsplice(p[0], &iov, 1, SPLICE_F_NONBLOCK), -1);
	ASSERT_EQ(errno, EAGAIN);

	/* Only what fits goes in and a full pipe doesn't block with SPLICE_F_NONBLOCK. */
	n = fill_pipe(p[1], junk, page_size);
	ASSERT_GT(n, 2);
	ASSERT_EQ(read(p[0], junk, page_size), page_size);
	ASSERT_EQ(read(p[0], junk, page_size), page_size);
	iov.iov_base = out;
	ASSERT_EQ(vmsplice(p[1], &iov, 1, 0), 2 * page_size);
	ASSERT_EQ(vmsplice(p[1], &iov, 1, SPLICE_F_NONBLOCK), -1);
	ASSERT_EQ(errno, EAGAIN);
	for (i = 0; i < n; i++)
		ASSERT_EQ(read(p[0], junk, page_size), page_size);

	/* Memory that isn't there: -EFAULT, or what went in before it. */
	bad = mmap(NULL, 2 * page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(bad, MAP_FAILED);
	ASSERT_EQ(munmap(bad + page_size, page_size), 0);
	iov.iov_base = bad + page_size;
	iov.iov_len = page_size;
	ASSERT_EQ(vmsplice(p[1], &iov, 1, 0), -1);
	ASSERT_EQ(errno, EFAULT);
	iov.iov_base = bad;
	iov.iov_len = 2 * page_size;
	ASSERT_EQ(vmsplice(p[1], &iov, 1, 0), page_size);
	ASSERT_EQ(read(p[0], junk, page_size), page_size);

	ASSERT_EQ(write(p[1], out, page_size), page_size);
	iov.iov_base = bad + page_size;
	iov.iov_len = page_size;
	ASSERT_EQ(vmsplice(p[0], &iov, 1, 0), -1);
	ASSERT_EQ(errno, EFAULT);

	/* Nobody reads: -EPIPE. */
	close(p[0]);
	iov.iov_base = out;
	ASSERT_EQ(vmsplice(p[1], &iov, 1, 0), -1);
	ASSERT_EQ(errno, EPIPE);
	free(junk);
	free(in);
}

TEST_HARNESS_MAIN

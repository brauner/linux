// SPDX-License-Identifier: GPL-2.0
/*
 * autofs writes its requests into the pipe of the automount daemon from the
 * task that walks into the mount. If that write fails autofs gives up on the
 * whole mount, unless the error is one it knows to be about this one request
 * only. A task that is killed while it waits for the lock of that pipe must
 * not take the mount down.
 *
 * The lock of the daemon's pipe is kept busy by a splice() from a unix socket
 * into it. That sleeps on the socket's lock, which a recv() holds that copies
 * into a mapping of a FUSE file whose server doesn't answer.
 *
 * Needs root.
 */
#include "fuse_stall.h"

#include <stdbool.h>
#include <time.h>
#include <linux/auto_fs.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>

#include "../kselftest_harness.h"
#include "pipe_util.h"

#define OP_TIMEOUT_MS	3000

/* Wait for @pid to go away. Returns its wait status or -1. */
static int wait_gone(pid_t pid)
{
	long long end = now_ms() + OP_TIMEOUT_MS;
	int status;

	while (now_ms() < end) {
		if (waitpid(pid, &status, WNOHANG) == pid)
			return status;
		usleep(1000);
	}
	return -1;
}

/* A task that looks up @name below the mount. It exits with 0 for ENOENT. */
static pid_t start_lookup(const char *dir, const char *name)
{
	char path[128];
	struct stat st;
	pid_t pid;

	snprintf(path, sizeof(path), "%s/%s", dir, name);
	pid = fork();
	if (pid)
		return pid;
	/* Not in the process group of the daemon: the lookup asks the daemon. */
	setpgid(0, 0);
	if (!stat(path, &st))
		_exit(1);
	_exit(errno == ENOENT ? 0 : 2);
}

/* Be the daemon: read one request and fail it. Tells what it was for. */
static int fail_request(int rd, int mfd, char *name, size_t size)
{
	struct pollfd pfd = { .fd = rd, .events = POLLIN };
	union autofs_v5_packet_union pkt;

	if (poll(&pfd, 1, OP_TIMEOUT_MS) != 1)
		return -1;
	if (read(rd, &pkt, sizeof(pkt.v5_packet)) != sizeof(pkt.v5_packet))
		return -1;
	if (pkt.hdr.proto_version != 5)
		return -1;
	snprintf(name, size, "%.*s", pkt.v5_packet.len, pkt.v5_packet.name);
	return ioctl(mfd, AUTOFS_IOC_FAIL, pkt.v5_packet.wait_queue_token);
}

TEST(killed_lookup)
{
	char dir[] = "/tmp/pipe-autofs-XXXXXX", opts[128], name[64], junk[8];
	pid_t lookup, receiver, splicer;
	int dp[2], sv[2], mfd, file, status;
	struct fuse_stall fs;
	char *map;

	if (geteuid())
		SKIP(return, "needs root");
	ASSERT_EQ(unshare(CLONE_NEWNS), 0);
	mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
	if (fuse_stall_mount(&fs, FUSE_STALL_READ))
		SKIP(return, "can't mount a FUSE filesystem");

	ASSERT_NE(mkdtemp(dir), NULL);
	ASSERT_EQ(pipe(dp), 0);
	snprintf(opts, sizeof(opts), "fd=%d,pgrp=%d,minproto=5,maxproto=5,indirect",
		 dp[1], getpgrp());
	if (mount("pipe_autofs", dir, "autofs", 0, opts)) {
		fuse_stall_umount(&fs);
		rmdir(dir);
		SKIP(return, "can't mount autofs");
	}
	mfd = open(dir, O_RDONLY | O_DIRECTORY);
	ASSERT_GE(mfd, 0);

	/* The mount works: a lookup asks us and gets our answer. */
	lookup = start_lookup(dir, "one");
	ASSERT_GT(lookup, 0);
	ASSERT_EQ(fail_request(dp[0], mfd, name, sizeof(name)), 0);
	ASSERT_STREQ(name, "one");
	ASSERT_EQ(wait_gone(lookup), 0);

	/* Someone sits on the lock of our pipe for as long as the server likes. */
	ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
	ASSERT_EQ(write(sv[1], "0123456789abcdef", 16), 16);
	file = open(fs.file, O_RDWR);
	ASSERT_GE(file, 0);
	map = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, file, 0);
	ASSERT_NE(map, MAP_FAILED);

	receiver = fork();
	ASSERT_GE(receiver, 0);
	if (!receiver)
		_exit(recv(sv[0], map, 4, 0) == 4 ? 0 : 1);
	ASSERT_EQ(wait_asleep(receiver), 0);

	splicer = fork();
	ASSERT_GE(splicer, 0);
	if (!splicer)
		_exit(splice(sv[0], NULL, dp[1], NULL, sizeof(junk), 0) == sizeof(junk) ? 0 : 1);
	ASSERT_EQ(wait_asleep(splicer), 0);

	/* A lookup waits for the lock to write its request and gets killed. */
	lookup = start_lookup(dir, "two");
	ASSERT_GT(lookup, 0);
	ASSERT_EQ(wait_asleep(lookup), 0);
	ASSERT_EQ(kill(lookup, SIGKILL), 0);
	usleep(100 * 1000);

	fuse_stall_release(&fs, 1);
	ASSERT_EQ(wait_gone(receiver), 0);
	ASSERT_EQ(wait_gone(splicer), 0);
	status = wait_gone(lookup);
	ASSERT_TRUE(WIFSIGNALED(status));

	/* What the splice put into our pipe. */
	ASSERT_EQ(read(dp[0], junk, sizeof(junk)), sizeof(junk));

	/* The mount still works. The killed lookup may have asked before it died. */
	lookup = start_lookup(dir, "three");
	ASSERT_GT(lookup, 0);
	ASSERT_EQ(fail_request(dp[0], mfd, name, sizeof(name)), 0);
	if (!strcmp(name, "two")) {
		ASSERT_EQ(fail_request(dp[0], mfd, name, sizeof(name)), 0);
	}
	ASSERT_STREQ(name, "three");
	ASSERT_EQ(wait_gone(lookup), 0);

	close(mfd);
	umount2(dir, MNT_DETACH);
	rmdir(dir);
	close(dp[0]);
	close(dp[1]);
	munmap(map, 4096);
	close(file);
	fuse_stall_umount(&fs);
}

TEST_HARNESS_MAIN

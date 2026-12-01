/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef EMPTY_MNTNS_H
#define EMPTY_MNTNS_H

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../statmount/statmount.h"

#ifndef UNSHARE_EMPTY_MNTNS
#define UNSHARE_EMPTY_MNTNS	0x00100000
#endif

#ifndef CLONE_EMPTY_MNTNS
#define CLONE_EMPTY_MNTNS	(1ULL << 37)
#endif

static inline ssize_t count_mounts(void)
{
	uint64_t list[4096];

	return listmount(LSMT_ROOT, 0, 0, list, sizeof(list) / sizeof(list[0]), 0);
}

/* chroot() into a fresh directory under /tmp and remove it right away. */
static inline int enter_jail(void)
{
	char jail[] = "/tmp/empty_mntns_jail.XXXXXX";
	int tmpfd, ret = -1;

	tmpfd = open("/tmp", O_PATH | O_DIRECTORY);
	if (tmpfd < 0)
		return -1;
	if (mkdtemp(jail) && !chroot(jail) && !chdir("/"))
		ret = unlinkat(tmpfd, jail + strlen("/tmp/"), AT_REMOVEDIR);
	close(tmpfd);
	return ret;
}

#endif /* EMPTY_MNTNS_H */

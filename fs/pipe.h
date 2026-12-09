/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _FS_PIPE_H
#define _FS_PIPE_H

#include <linux/pipe_fs_i.h>

struct pipe_inode_info *alloc_private_pipe_info(void);
void pipe_double_lock(struct pipe_inode_info *, struct pipe_inode_info *);
void pipe_double_unlock(struct pipe_inode_info *, struct pipe_inode_info *);
unsigned int pipe_room(const struct pipe_inode_info *pipe);
unsigned int pipe_reserve(struct pipe_inode_info *pipe, unsigned int nr);
void pipe_unreserve(struct pipe_inode_info *pipe, unsigned int nr);
void pipe_end_reserve(struct pipe_inode_info *pipe);
void pipe_set_nospace(struct pipe_inode_info *pipe);
bool __pipe_claimed(struct pipe_inode_info *pipe);

/* Is the tail of @pipe claimed? If so, leave a mark for pipe_unclaim(). */
static inline bool pipe_claimed(struct pipe_inode_info *pipe)
{
	return unlikely(READ_ONCE(pipe->claimed)) && __pipe_claimed(pipe);
}

/* Does @pipe have data that can be taken out? Unlocked, it's a hint. */
static inline bool pipe_has_data(struct pipe_inode_info *pipe)
{
	return !pipe_is_empty_lockless(pipe) && !pipe_claimed(pipe);
}

void pipe_claim(struct pipe_inode_info *pipe, unsigned int nr);
void pipe_unclaim(struct pipe_inode_info *pipe);
int __must_check pipe_double_wait_unclaimed(struct pipe_inode_info *ipipe,
					    struct pipe_inode_info *opipe);

#endif /* _FS_PIPE_H */

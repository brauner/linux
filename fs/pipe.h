/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _FS_PIPE_H
#define _FS_PIPE_H

#include <linux/pipe_fs_i.h>

struct iov_iter;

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

/*
 * A consumer that lets go of the lock of @pipe takes no more than what the
 * pipe held when it started to take. It remembers the head of that point as
 * @end and ends there. Head and tail only count up, so that still is the same
 * place later. Returns it for @pipe, which is locked, or the tail if someone
 * else took what was left while the pipe wasn't locked.
 */
static inline unsigned int pipe_end(const struct pipe_inode_info *pipe,
				    unsigned int end)
{
	/* READ_ONCE(): a watch queue adds to its pipe without the pipe lock. */
	unsigned int head = READ_ONCE(pipe->head), tail = pipe->tail;

	if (pipe_occupancy(end, tail) > pipe_occupancy(head, tail))
		return tail;
	return end;
}

void pipe_claim(struct pipe_inode_info *pipe, unsigned int nr);
void pipe_unclaim(struct pipe_inode_info *pipe);
int __must_check pipe_double_wait_unclaimed(struct pipe_inode_info *ipipe,
					    struct pipe_inode_info *opipe);
unsigned int pipe_claim_tail(struct pipe_inode_info *pipe, size_t total,
			     unsigned int head, struct pipe_buffer *bufs);
unsigned int pipe_copy_claimed(struct pipe_inode_info *pipe,
			       struct pipe_buffer *bufs, unsigned int nr,
			       struct iov_iter *to, int *error);
void pipe_wake_writers(struct pipe_inode_info *pipe);

/* What is copied under one lock hold at most: what a default pipe holds. */
#define PIPE_HOLD_BYTES	(PIPE_DEF_BUFFERS * PAGE_SIZE)
/* How many buffers one lock hold walks at most, and how many it releases. */
#define PIPE_HOLD_BUFS		256
#define PIPE_HOLD_RELEASE	32

extern const struct pipe_buf_operations anon_pipe_buf_ops;

/* pipe_buf_release_may_sleep(): buffers of write() never sleep there. */
static inline bool pipe_release_may_sleep(const struct pipe_buffer *buf)
{
	return buf->ops != &anon_pipe_buf_ops &&
	       pipe_buf_release_may_sleep(buf);
}

#endif /* _FS_PIPE_H */

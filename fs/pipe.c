// SPDX-License-Identifier: GPL-2.0
/*
 *  linux/fs/pipe.c
 *
 *  Copyright (C) 1991, 1992, 1999  Linus Torvalds
 */

#include <linux/mm.h>
#include <linux/file.h>
#include <linux/poll.h>
#include <linux/slab.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/log2.h>
#include <linux/mount.h>
#include <linux/pseudo_fs.h>
#include <linux/magic.h>
#include <linux/pipe_fs_i.h>
#include <linux/bvec.h>
#include <linux/uio.h>
#include <linux/highmem.h>
#include <linux/pagemap.h>
#include <linux/audit.h>
#include <linux/syscalls.h>
#include <linux/fcntl.h>
#include <linux/memcontrol.h>
#include <linux/watch_queue.h>
#include <linux/sysctl.h>
#include <linux/sort.h>

#include <linux/uaccess.h>
#include <asm/ioctls.h>

#include "internal.h"

/*
 * New pipe buffers will be restricted to this size while the user is exceeding
 * their pipe buffer quota. The general pipe use case needs at least two
 * buffers: one for data yet to be read, and one for new data. If this is less
 * than two, then a write to a non-empty pipe may block even if the pipe is not
 * full. This can occur with GNU make jobserver or similar uses of pipes as
 * semaphores: multiple processes may be waiting to write tokens back to the
 * pipe before reading tokens: https://lore.kernel.org/lkml/1628086770.5rn8p04n6j.none@localhost/.
 *
 * Users can reduce their pipe buffers with F_SETPIPE_SZ below this at their
 * own risk, namely: pipe writes to non-full pipes may block until the pipe is
 * emptied.
 */
#define PIPE_MIN_DEF_BUFFERS 2

/*
 * The max size that a non-root user is allowed to grow the pipe. Can
 * be set by root in /proc/sys/fs/pipe-max-size
 */
static unsigned int pipe_max_size = 1048576;

/* Maximum allocatable pages per user. Hard limit is unset by default, soft
 * matches default values.
 */
static unsigned long pipe_user_pages_hard;
static unsigned long pipe_user_pages_soft = PIPE_DEF_BUFFERS * INR_OPEN_CUR;

/*
 * We use head and tail indices that aren't masked off, except at the point of
 * dereference, but rather they're allowed to wrap naturally.  This means there
 * isn't a dead spot in the buffer, but the ring has to be a power of two and
 * <= 2^31.
 * -- David Howells 2019-09-23.
 *
 * Reads with count = 0 should always return 0.
 * -- Julian Bradfield 1999-06-07.
 *
 * FIFOs and Pipes now generate SIGIO for both readers and writers.
 * -- Jeremy Elson <jelson@circlemud.org> 2001-08-16
 *
 * pipe_read & write cleanup
 * -- Manfred Spraul <manfred@colorfullife.com> 2002-05-09
 */

#ifdef CONFIG_PROVE_LOCKING
static int pipe_lock_cmp_fn(const struct lockdep_map *a,
			    const struct lockdep_map *b)
{
	return cmp_int((unsigned long) a, (unsigned long) b);
}
#endif

void pipe_lock(struct pipe_inode_info *pipe)
{
	if (pipe->files)
		mutex_lock(&pipe->mutex);
}
EXPORT_SYMBOL(pipe_lock);

/* -ERESTARTSYS like the other waits of a pipe, not -EINTR. */
static inline int __pipe_lock_killable(struct pipe_inode_info *pipe)
{
	return mutex_lock_killable(&pipe->mutex) ? -ERESTARTSYS : 0;
}

/* Like pipe_lock() but gives up with -ERESTARTSYS if the task is being killed. */
int pipe_lock_killable(struct pipe_inode_info *pipe)
{
	if (pipe->files)
		return __pipe_lock_killable(pipe);
	return 0;
}
EXPORT_SYMBOL(pipe_lock_killable);

void pipe_unlock(struct pipe_inode_info *pipe)
{
	if (pipe->files)
		mutex_unlock(&pipe->mutex);
}
EXPORT_SYMBOL(pipe_unlock);

int pipe_double_lock_killable(struct pipe_inode_info *pipe1,
			      struct pipe_inode_info *pipe2)
{
	int ret;

	BUG_ON(pipe1 == pipe2);

	if (pipe1 > pipe2)
		swap(pipe1, pipe2);

	ret = pipe_lock_killable(pipe1);
	if (ret)
		return ret;

	ret = pipe_lock_killable(pipe2);
	if (ret)
		pipe_unlock(pipe1);
	return ret;
}

static struct page *anon_pipe_prealloc_pop(struct anon_pipe_prealloc *prealloc)
{
	if (!prealloc->count)
		return NULL;

	prealloc->count--;

	return prealloc->pages[prealloc->count];
}

/* Push a page to the prealloc pool. Returns true if added, false if full. */
static bool anon_pipe_prealloc_push(struct anon_pipe_prealloc *prealloc,
				    struct page *page)
{
	if (prealloc->count >= PIPE_PREALLOC_MAX)
		return false;
	prealloc->pages[prealloc->count++] = page;
	return true;
}

/*
 * Top up the pipe's own pool, then take pipe->mutex and return with it held.
 * The shortfall is allocated outside the lock; the push and the caller's write
 * then run under a single lock acquisition, avoiding a separate prefill
 * lock/unlock cycle. anon_pipe_get_page() drains the pool instead of allocating
 * under the lock. Fails without the lock if the task gets killed waiting for it.
 */
static int anon_pipe_prefill_and_lock(struct pipe_inode_info *pipe, size_t total_len)
{
	struct page *pages[PIPE_PREALLOC_MAX];
	unsigned int want, have, need, n = 0;
	int ret;

	want = min_t(unsigned int, DIV_ROUND_UP(total_len, PAGE_SIZE),
		     PIPE_PREALLOC_MAX);
	/* Unlocked read; the pool is refilled under the lock below. */
	have = min_t(unsigned int, READ_ONCE(pipe->prealloc.count), want);
	need = want - have;

	if (!need)
		return __pipe_lock_killable(pipe);

	while (n < need) {
		struct page *page = alloc_page(GFP_HIGHUSER | __GFP_ACCOUNT);

		if (!page)
			break;
		pages[n++] = page;
	}

	ret = __pipe_lock_killable(pipe);
	while (!ret && n && anon_pipe_prealloc_push(&pipe->prealloc, pages[n - 1]))
		n--;

	/*
	 * Just flush any extra page that got affected by the TOCTOU
	 * effect, or all of them if we didn't get the lock
	 */
	while (n)
		put_page(pages[--n]);
	return ret;
}

/*
 * Called with pipe->mutex held. Trim the pool down to PIPE_PREALLOC_KEEP under
 * the lock, drop it, then free the excess outside the critical section.
 */
static void anon_pipe_trim_and_unlock(struct pipe_inode_info *pipe)
{
	struct page *excess[PIPE_PREALLOC_MAX];
	unsigned int nexcess = 0;

	while (pipe->prealloc.count > PIPE_PREALLOC_KEEP)
		excess[nexcess++] = anon_pipe_prealloc_pop(&pipe->prealloc);
	mutex_unlock(&pipe->mutex);

	while (nexcess)
		put_page(excess[--nexcess]);
}

static struct page *anon_pipe_get_page(struct pipe_inode_info *pipe)
{
	struct page *page;

	/* Drain the prealloc pool before allocating. Called with mutex held. */
	page = anon_pipe_prealloc_pop(&pipe->prealloc);
	if (page)
		return page;

	/* FWIW: This is called with pipe->mutex held */
	return alloc_page(GFP_HIGHUSER | __GFP_ACCOUNT);
}

static void anon_pipe_put_page(struct pipe_inode_info *pipe,
			       struct page *page)
{
	if (page_count(page) == 1 &&
	    anon_pipe_prealloc_push(&pipe->prealloc, page))
		return;

	put_page(page);
}

static void anon_pipe_buf_release(struct pipe_inode_info *pipe,
				  struct pipe_buffer *buf)
{
	struct page *page = buf->page;

	anon_pipe_put_page(pipe, page);
}

/**
 * generic_pipe_buf_get - get a reference to a &struct pipe_buffer
 * @pipe:	the pipe that the buffer belongs to
 * @buf:	the buffer to get a reference to
 *
 * Description:
 *	This function grabs an extra reference to @buf. It's used in
 *	the tee() system call, when we duplicate the buffers in one
 *	pipe into another.
 */
bool generic_pipe_buf_get(struct pipe_inode_info *pipe, struct pipe_buffer *buf)
{
	return try_get_page(buf->page);
}
EXPORT_SYMBOL(generic_pipe_buf_get);

/**
 * generic_pipe_buf_release - put a reference to a &struct pipe_buffer
 * @pipe:	the pipe that the buffer belongs to
 * @buf:	the buffer to put a reference to
 *
 * Description:
 *	This function releases a reference to @buf.
 */
void generic_pipe_buf_release(struct pipe_inode_info *pipe,
			      struct pipe_buffer *buf)
{
	put_page(buf->page);
}
EXPORT_SYMBOL(generic_pipe_buf_release);

static const struct pipe_buf_operations anon_pipe_buf_ops = {
	.release	= anon_pipe_buf_release,
	.get		= generic_pipe_buf_get,
};

/* Done while waiting without holding the pipe lock - thus the READ_ONCE() */
static inline bool pipe_readable(struct pipe_inode_info *pipe)
{
	union pipe_index idx = { .head_tail = READ_ONCE(pipe->head_tail) };

	/* Claimed buffers can't be read and may be left behind: no EOF either. */
	if (!pipe_empty(idx.head, idx.tail))
		return !pipe_claimed(pipe);
	return !READ_ONCE(pipe->writers);
}

/*
 * Reservations
 *
 * Whoever fills a pipe without the pipe lock first sets aside the free slots
 * that the fill may use with pipe_reserve(). They are taken off
 * pipe->max_usage, which is all that writers, poll() and pipe_writable() look
 * at, so to everyone else they are in use. Whatever the fill comes back with
 * fits. pipe->reserved and pipe->max_usage change together and only with the
 * pipe locked. The size of the pipe is their sum, see pipe_slots(). Whoever
 * reserves gives the slots back with pipe_unreserve() and calls
 * pipe_end_reserve() under the same lock hold, whatever happened meanwhile.
 * A reservation leaves a slot for each task that sleeps for room, at most
 * half of what is free, like a newcomer at an XFS log grant head
 * (cf. xlog_grant_head_check()).
 */

/* How many free slots does @pipe, which is locked, have? */
static unsigned int pipe_free_slots(const struct pipe_inode_info *pipe)
{
	unsigned int usage = pipe_buf_usage(pipe);

	return usage < pipe->max_usage ? pipe->max_usage - usage : 0;
}

/* Take @nr free slots of @pipe, which is locked, off pipe->max_usage. */
static unsigned int __pipe_reserve(struct pipe_inode_info *pipe, unsigned int nr)
{
	pipe->reserved += nr;
	WRITE_ONCE(pipe->max_usage, pipe->max_usage - nr);
	return nr;
}

/* Reserve up to @nr slots in @pipe, which is locked, see "Reservations". */
unsigned int pipe_reserve(struct pipe_inode_info *pipe, unsigned int nr)
{
	unsigned int room = pipe_free_slots(pipe);
	unsigned int sleepers = atomic_read(&pipe->room_waiters);

	if (unlikely(sleepers))
		room -= min(sleepers, room / 2);
	return __pipe_reserve(pipe, min(nr, room));
}

/* Give back the @nr slots that pipe_reserve() returned. */
void pipe_unreserve(struct pipe_inode_info *pipe, unsigned int nr)
{
	pipe->reserved -= nr;
	WRITE_ONCE(pipe->max_usage, pipe->max_usage + nr);
	if (unlikely(pipe->reserve_waiters)) {
		WRITE_ONCE(pipe->reserve_waiters, false);
		wake_up_all(&pipe->wr_wait);
	}
}

/*
 * Who is told about room
 *
 * With a reservation room can appear without a reader taking something out
 * of a full pipe: when the reservation ends, or when a reader takes something
 * out of a pipe that is only full because the rest is reserved. Like for a
 * socket with SOCK_NOSPACE only those who wait for room and those who were
 * told that there is none hear of it then. Tasks that sleep for room are
 * counted in pipe->room_waiters. Whoever is refused room and doesn't sleep
 * (-EAGAIN, a short count for lack of room, poll()) calls pipe_set_nospace().
 * pipe_check_space() looks at both with the pipe locked and clears the marks.
 * poll() doesn't lock the pipe: it sets the marks and looks at the room
 * again, and pipe_check_space() looks at the marks after the room was made,
 * with a full barrier in between on both sides (cf. tcp_poll()).
 */

/* Someone was refused room in @pipe and doesn't sleep for it. */
void pipe_set_nospace(struct pipe_inode_info *pipe)
{
	WRITE_ONCE(pipe->room_nospace, true);
	if (READ_ONCE(pipe->fasync_writers))
		WRITE_ONCE(pipe->room_async, true);
}

/*
 * Room has appeared in @pipe, which is locked, next to a reservation: clear
 * the marks and say whether pipe->wr_wait has to be woken up and, in @async,
 * whether SIGIO is owed.
 */
static bool pipe_check_space(struct pipe_inode_info *pipe, bool *async)
{
	bool nospace;

	/* Pairs with the smp_mb() in pipe_poll_room(). */
	smp_mb();
	*async = READ_ONCE(pipe->room_async);
	if (unlikely(*async))
		WRITE_ONCE(pipe->room_async, false);
	nospace = READ_ONCE(pipe->room_nospace);
	if (nospace)
		WRITE_ONCE(pipe->room_nospace, false);
	return nospace || atomic_read(&pipe->room_waiters);
}

/*
 * The owner of a reservation has given it back and has put in what it read:
 * tell those who were kept out if @pipe, which is locked, has room now.
 */
void pipe_end_reserve(struct pipe_inode_info *pipe)
{
	bool async;

	if (pipe_is_full(pipe))
		return;
	if (pipe_check_space(pipe, &async))
		wake_up_interruptible_poll(&pipe->wr_wait, EPOLLOUT | EPOLLWRNORM);
	if (async)
		kill_fasync(&pipe->fasync_writers, SIGIO, POLL_OUT);
}

/*
 * A reader has taken a buffer out of @pipe, which is locked and was full: do
 * the writers have to hear of it? A read sends SIGIO to them anyway.
 */
static bool pipe_read_made_room(struct pipe_inode_info *pipe)
{
	bool async;

	if (likely(!pipe->reserved))
		return true;
	return pipe_check_space(pipe, &async) || async;
}

/*
 * Claims
 *
 * A consumer that drops the pipe lock to write buffers out or to copy them to
 * memory that faults first claims them with pipe_claim(): the first
 * pipe->claimed buffers from the tail. They stay in the ring, writers go on
 * as before, and only the owner removes them, once it has the pipe lock again
 * and before it calls pipe_unclaim(). Everyone else who wants data treats a
 * claimed tail like an empty pipe that has writers. Whoever is turned away
 * leaves a mark in pipe_claimed() and pipe_unclaim() wakes up pipe->rd_wait
 * and sends SIGIO only if it finds it. pipe_claimed() stores the mark and
 * looks at the claim again, pipe_unclaim() stores the end of the claim and
 * looks at the mark, with a full barrier in between on both sides. Whoever is
 * going to sleep is on pipe->rd_wait before it looks. Nobody else sees the
 * private pipe of a task, so it is never claimed.
 */

/* Is the tail of @pipe claimed? Leaves a mark if it is, see "Claims". */
bool pipe_claimed(struct pipe_inode_info *pipe)
{
	if (likely(!READ_ONCE(pipe->claimed)))
		return false;

	WRITE_ONCE(pipe->claim_waiters, true);
	/* Pairs with the smp_mb() in pipe_unclaim(). */
	smp_mb();
	return READ_ONCE(pipe->claimed);
}

/* Does @pipe have data that can be taken out? */
bool pipe_has_data(struct pipe_inode_info *pipe)
{
	return !pipe_is_empty(pipe) && !pipe_claimed(pipe);
}

/* Claim the first @nr buffers of @pipe, which is locked, see "Claims". */
void pipe_claim(struct pipe_inode_info *pipe, unsigned int nr)
{
	if (pipe->files)
		WRITE_ONCE(pipe->claimed, nr);
}

/* End the claim on @pipe, which is locked, once what was used is removed. */
void pipe_unclaim(struct pipe_inode_info *pipe)
{
	if (!pipe->files)
		return;

	WRITE_ONCE(pipe->claimed, 0);
	/* Pairs with the smp_mb() in pipe_claimed(). */
	smp_mb();
	if (likely(!READ_ONCE(pipe->claim_waiters)))
		return;
	WRITE_ONCE(pipe->claim_waiters, false);
	wake_up_all(&pipe->rd_wait);
	if (pipe_readable(pipe))
		kill_fasync(&pipe->fasync_readers, SIGIO, POLL_IN);
}

/**
 * pipe_wait_unclaimed - wait until nobody has claimed the tail of a pipe
 * @pipe: the pipe, locked
 * @nonblock: fail with -EAGAIN instead of waiting
 *
 * For a consumer that doesn't wait for data and hasn't taken anything yet.
 * Returns without the pipe lock if it fails.
 */
int pipe_wait_unclaimed(struct pipe_inode_info *pipe, bool nonblock)
{
	int ret;

	while (pipe_claimed(pipe)) {
		pipe_unlock(pipe);
		if (nonblock)
			return -EAGAIN;
		if (wait_event_interruptible(pipe->rd_wait, !pipe_claimed(pipe)))
			return -ERESTARTNOINTR;
		ret = pipe_lock_killable(pipe);
		if (ret)
			return ret;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(pipe_wait_unclaimed);

/*
 * Dropping the pipe lock in the middle
 *
 * Nobody lets go of the pipe lock while it owes someone a wakeup. Whoever
 * drops it in the middle of a read or a write, to sleep, for a page fault or
 * for I/O, pays first:
 * - the other side, for what it did since it took the lock: a consumer that
 *   made room wakes up the writers, a writer that added to a pipe that was
 *   empty when it took the lock wakes up the readers;
 * - the next waiter of its own side, if it was woken up exclusively and
 *   leaves behind what that was for: room, or data that nobody has claimed.
 * Whoever owns a claim or a reservation takes the pipe lock back
 * uninterruptibly, as it has to give that back.
 */

/* Room was made in @pipe: tell those who wait for it. */
static void pipe_wake_writers(struct pipe_inode_info *pipe)
{
	wake_up_interruptible_sync_poll(&pipe->wr_wait, EPOLLOUT | EPOLLWRNORM);
	kill_fasync(&pipe->fasync_writers, SIGIO, POLL_OUT);
}

/*
 * Let go of the pipe lock in the middle of a read, see "Dropping the pipe
 * lock in the middle". @wake_next_reader may be NULL.
 */
static void pipe_read_unlock(struct pipe_inode_info *pipe, bool *wake_writers,
			     bool *wake_next_reader)
{
	/* Not pipe_has_data(): that would mark our own claim. */
	bool pass_on = wake_next_reader && *wake_next_reader &&
		       !pipe->claimed && !pipe_is_empty(pipe);

	pipe_unlock(pipe);
	if (*wake_writers) {
		*wake_writers = false;
		pipe_wake_writers(pipe);
	}
	if (pass_on) {
		*wake_next_reader = false;
		wake_up_interruptible_sync_poll(&pipe->rd_wait, EPOLLIN | EPOLLRDNORM);
	}
}

/*
 * How much of @max is in @pipe, which is locked, right now? A consumer that
 * drops the lock for a page fault takes no more, as with the lock held
 * throughout. A watch queue adds to its pipe without the lock anyway.
 */
size_t pipe_tail_bytes(struct pipe_inode_info *pipe, size_t max)
{
	unsigned int tail;
	size_t bytes = 0;

	if (pipe_has_watch_queue(pipe))
		return max;

	for (tail = pipe->tail;
	     !pipe_empty(pipe->head, tail) && bytes < max; tail++)
		bytes += pipe_buf(pipe, tail)->len;
	return min(bytes, max);
}

/*
 * A copy to @to with page faults disabled came up short at the buffer at the
 * tail of @pipe, which is locked and confirmed. Claim it and those behind it
 * that @total reaches, up to PIPE_DEF_BUFFERS, and copy them without the pipe
 * lock from @bvec. Returns locked with the claim held and the number of
 * buffers copied in full, out of *@nr. The caller removes those and calls
 * pipe_unclaim(). If they are fewer than *@nr, the memory isn't there.
 */
unsigned int pipe_copy_tail_fault(struct pipe_inode_info *pipe,
				  struct iov_iter *to, size_t total,
				  struct bio_vec *bvec, unsigned int *nr,
				  bool *wake_writers)
{
	/* Read ->head with a barrier vs post_one_notification() */
	unsigned int head = smp_load_acquire(&pipe->head);
	unsigned int tail = pipe->tail;
	struct pipe_buffer *buf = pipe_buf(pipe, tail);
	bool single = pipe_has_watch_queue(pipe) ||
		      (buf->flags & PIPE_BUF_FLAG_PACKET);
	unsigned int n = 0, i;

	for (;;) {
		size_t len = min_t(size_t, buf->len, total);

		bvec_set_page(&bvec[n++], buf->page, len, buf->offset);
		total -= len;

		if (single || !total || n == PIPE_DEF_BUFFERS ||
		    pipe_empty(head, tail + n))
			break;
		buf = pipe_buf(pipe, tail + n);
		if (!buf->len || (buf->flags & PIPE_BUF_FLAG_PACKET) ||
		    pipe_buf_confirm(pipe, buf))
			break;
	}
	*nr = n;

	pipe_claim(pipe, n);
	pipe_read_unlock(pipe, wake_writers, NULL);
	for (i = 0; i < n; i++) {
		if (copy_page_to_iter(bvec[i].bv_page, bvec[i].bv_offset,
				      bvec[i].bv_len, to) < bvec[i].bv_len)
			break;
	}
	pipe_lock(pipe);
	return i;
}

static inline unsigned int pipe_update_tail(struct pipe_inode_info *pipe,
					    struct pipe_buffer *buf,
					    unsigned int tail)
{
	pipe_buf_release(pipe, buf);

	/*
	 * If the pipe has a watch_queue, we need additional protection
	 * by the spinlock because notifications get posted with only
	 * this spinlock, no mutex
	 */
	if (pipe_has_watch_queue(pipe)) {
		spin_lock_irq(&pipe->rd_wait.lock);
#ifdef CONFIG_WATCH_QUEUE
		if (buf->flags & PIPE_BUF_FLAG_LOSS)
			pipe->note_loss = true;
#endif
		pipe->tail = ++tail;
		spin_unlock_irq(&pipe->rd_wait.lock);
		return tail;
	}

	/*
	 * Without a watch_queue, we can simply increment the tail
	 * without the spinlock - the mutex is enough.
	 */
	pipe->tail = ++tail;
	return tail;
}

/*
 * Take @chars bytes out of the buffer at *@tail of @pipe, which is locked.
 * Returns true if it was a packet, which goes whole and ends the read.
 */
static bool anon_pipe_consume(struct pipe_inode_info *pipe, unsigned int head,
			      unsigned int *tail, size_t chars,
			      bool *wake_writer)
{
	struct pipe_buffer *buf = pipe_buf(pipe, *tail);
	bool packet = buf->flags & PIPE_BUF_FLAG_PACKET;

	buf->offset += chars;
	buf->len -= chars;
	if (packet)
		buf->len = 0;

	if (!buf->len) {
		bool was_full = pipe_full(head, *tail, pipe->max_usage);

		*tail = pipe_update_tail(pipe, buf, *tail);
		if (was_full && pipe_read_made_room(pipe))
			*wake_writer = true;
	}
	return packet;
}

/*
 * The memory of a read needs page faults: copy a batch without the pipe lock
 * and take it out. Returns the bytes read and sets @stop if the read is over.
 */
static noinline size_t anon_pipe_read_fault(struct pipe_inode_info *pipe,
					    struct iov_iter *to,
					    size_t total_len, bool *stop,
					    bool *wake_writer)
{
	struct bio_vec bvec[PIPE_DEF_BUFFERS] __uninitialized;
	unsigned int head, tail, copied, nr, i;
	size_t ret = 0;

	copied = pipe_copy_tail_fault(pipe, to, total_len, bvec, &nr,
				      wake_writer);

	/* Writers may have added to what may be a new ring. */
	head = smp_load_acquire(&pipe->head);
	tail = pipe->tail;
	for (i = 0; i < copied; i++) {
		unsigned int old_tail = tail;

		ret += bvec[i].bv_len;
		if (anon_pipe_consume(pipe, head, &tail, bvec[i].bv_len,
				      wake_writer))
			*stop = true;
		/* Only the last buffer of a batch can have data left. */
		if (tail == old_tail && WARN_ON_ONCE(i + 1 < copied))
			break;
	}
	pipe_unclaim(pipe);
	if (copied < nr)
		*stop = true;
	return ret;
}

#ifdef CONFIG_WATCH_QUEUE
/*
 * The notification of a loss needs a page fault: copy it without the pipe
 * lock. Returns 1 to go on, 0 if the read is over, or an error without the
 * pipe lock.
 */
static noinline int anon_pipe_read_loss_fault(struct pipe_inode_info *pipe,
					      struct iov_iter *to,
					      struct watch_notification *n,
					      ssize_t *ret, size_t *total_len,
					      bool *wake_writer,
					      bool *wake_next_reader)
{
	size_t copied;

	pipe_read_unlock(pipe, wake_writer, wake_next_reader);
	copied = copy_to_iter(n, sizeof(*n), to);
	if (__pipe_lock_killable(pipe))
		return -ERESTARTSYS;
	if (copied != sizeof(*n)) {
		if (*ret == 0)
			*ret = -EFAULT;
		return 0;
	}
	/* Unless someone else got to report the loss. */
	if (pipe->note_loss) {
		*ret += sizeof(*n);
		*total_len -= sizeof(*n);
		pipe->note_loss = false;
	} else {
		iov_iter_revert(to, sizeof(*n));
	}
	return 1;
}
#endif

static ssize_t
anon_pipe_read(struct kiocb *iocb, struct iov_iter *to)
{
	size_t total_len = iov_iter_count(to);
	struct file *filp = iocb->ki_filp;
	struct pipe_inode_info *pipe = filp->private_data;
	bool wake_writer = false, wake_next_reader = false, faulted = false;
	ssize_t ret;

	/* Null read succeeds. */
	if (unlikely(total_len == 0))
		return 0;

	ret = __pipe_lock_killable(pipe);
	if (ret)
		return ret;

	/*
	 * We only wake up writers if the pipe was full when we started reading
	 * and it is no longer full after reading to avoid unnecessary wakeups.
	 *
	 * But when we do wake up writers, we do so using a sync wakeup
	 * (WF_SYNC), because we want them to get going and generate more
	 * data for us.
	 */
	for (;;) {
		/* Read ->head with a barrier vs post_one_notification() */
		unsigned int head = smp_load_acquire(&pipe->head);
		unsigned int tail = pipe->tail;

#ifdef CONFIG_WATCH_QUEUE
		if (pipe->note_loss) {
			struct watch_notification n;
			size_t copied;

			if (total_len < 8) {
				if (ret == 0)
					ret = -ENOBUFS;
				break;
			}

			n.type = WATCH_TYPE_META;
			n.subtype = WATCH_META_LOSS_NOTIFICATION;
			n.info = watch_sizeof(n);
			pagefault_disable();
			copied = copy_to_iter(&n, sizeof(n), to);
			pagefault_enable();
			if (unlikely(copied != sizeof(n))) {
				int err;

				iov_iter_revert(to, copied);
				err = anon_pipe_read_loss_fault(pipe, to, &n, &ret,
								&total_len,
								&wake_writer,
								&wake_next_reader);
				if (err < 0) {
					if (ret == 0)
						ret = err;
					goto out_unlocked;
				}
				if (!err)
					break;
				/* The pipe may look different now. */
				continue;
			}
			ret += sizeof(n);
			total_len -= sizeof(n);
			pipe->note_loss = false;
		}
#endif

		if (!pipe_empty(head, tail) && !pipe_claimed(pipe)) {
			struct pipe_buffer *buf = pipe_buf(pipe, tail);
			size_t chars = buf->len;
			size_t written = 0;
			int error;

			if (chars > total_len) {
				if (buf->flags & PIPE_BUF_FLAG_WHOLE) {
					if (ret == 0)
						ret = -ENOBUFS;
					break;
				}
				chars = total_len;
			}

			error = pipe_buf_confirm(pipe, buf);
			if (error) {
				if (!ret)
					ret = error;
				break;
			}

			/*
			 * No page faults with the pipe locked. Memory that
			 * needed one once likely needs more: don't even try.
			 */
			if (likely(!faulted))
				written = copy_page_to_iter_nofault(buf->page,
								    buf->offset,
								    chars, to);
			if (unlikely(written < chars)) {
				bool stop = false;
				size_t n;

				/* This buffer and more without the pipe lock. */
				iov_iter_revert(to, written);
				if (!faulted) {
					total_len = pipe_tail_bytes(pipe,
								    total_len);
					faulted = true;
				}
				n = anon_pipe_read_fault(pipe, to, total_len,
							 &stop, &wake_writer);
				ret += n;
				total_len -= n;
				if (stop) {
					if (!ret)
						ret = -EFAULT;
					break;
				}
				/* More to do? The pipe may look different now. */
				if (!total_len)
					break;
				/* Read ->head with a barrier vs post_one_notification() */
				if (pipe_empty(smp_load_acquire(&pipe->head), pipe->tail))
					break;
				continue;
			}
			ret += chars;
			total_len -= chars;
			/* Was it a packet buffer? Then we're done. */
			if (anon_pipe_consume(pipe, head, &tail, chars,
					      &wake_writer))
				break;
			if (!total_len)
				break;	/* common path: read succeeded */
			if (!pipe_empty(head, tail))	/* More to do? */
				continue;
		}

		if (!pipe->claimed && !READ_ONCE(pipe->writers))
			break;
		if (ret)
			break;
		if ((filp->f_flags & O_NONBLOCK) ||
		    (iocb->ki_flags & IOCB_NOWAIT)) {
			ret = -EAGAIN;
			break;
		}
		mutex_unlock(&pipe->mutex);
		/*
		 * We only get here if we didn't actually read anything.
		 *
		 * But because we didn't read anything, at this point we can
		 * just return directly with -ERESTARTSYS if we're interrupted,
		 * since we've done any required wakeups and there's no need
		 * to mark anything accessed. And we've dropped the lock.
		 */
		if (wait_event_interruptible_exclusive(pipe->rd_wait, pipe_readable(pipe)) < 0)
			return -ERESTARTSYS;

		wake_next_reader = true;
		ret = __pipe_lock_killable(pipe);
		if (ret)
			goto out_unlocked;
	}
	if (!pipe_has_data(pipe))
		wake_next_reader = false;
	/* Consumed buffers may have refilled the pool; trim it and unlock. */
	anon_pipe_trim_and_unlock(pipe);

out_unlocked:
	if (wake_writer)
		wake_up_interruptible_sync_poll(&pipe->wr_wait, EPOLLOUT | EPOLLWRNORM);
	if (wake_next_reader)
		wake_up_interruptible_sync_poll(&pipe->rd_wait, EPOLLIN | EPOLLRDNORM);
	kill_fasync(&pipe->fasync_writers, SIGIO, POLL_OUT);
	return ret;
}

static ssize_t
fifo_pipe_read(struct kiocb *iocb, struct iov_iter *to)
{
	int ret = anon_pipe_read(iocb, to);
	if (ret > 0)
		file_accessed(iocb->ki_filp);
	return ret;
}

static inline int is_packetized(struct file *file)
{
	return (file->f_flags & O_DIRECT) != 0;
}

/* Done while waiting without holding the pipe lock - thus the READ_ONCE() */
static inline bool pipe_writable(const struct pipe_inode_info *pipe)
{
	union pipe_index idx = { .head_tail = READ_ONCE(pipe->head_tail) };
	unsigned int max_usage = READ_ONCE(pipe->max_usage);

	return !pipe_full(idx.head, idx.tail, max_usage) ||
		!READ_ONCE(pipe->readers);
}

static inline void anon_pipe_buf_init(struct pipe_buffer *buf, struct file *filp,
				      struct page *page, size_t len)
{
	buf->page = page;
	buf->ops = &anon_pipe_buf_ops;
	buf->offset = 0;
	if (is_packetized(filp))
		buf->flags = PIPE_BUF_FLAG_PACKET;
	else
		buf->flags = PIPE_BUF_FLAG_CAN_MERGE;
	buf->len = len;
}

/*
 * Take back what a write has added to @pipe since it took the pipe lock and
 * nobody has seen yet: the buffers from pipe->head to @head and the @merged
 * bytes in the buffer before them. Returns the bytes, @from goes back by that.
 */
static size_t anon_pipe_write_undo(struct pipe_inode_info *pipe,
				   unsigned int head, size_t merged,
				   struct iov_iter *from)
{
	size_t bytes = merged;

	if (merged)
		pipe_buf(pipe, pipe->head - 1)->len -= merged;
	for (; head != pipe->head; head--) {
		struct pipe_buffer *buf = pipe_buf(pipe, head - 1);

		bytes += buf->len;
		pipe_buf_release(pipe, buf);
	}
	iov_iter_revert(from, bytes);
	return bytes;
}

/*
 * Add the @merge bytes in @page to the last buffer of @pipe, which is locked,
 * or in a buffer of their own if that leaves room for the @nr pages that
 * follow. Returns false if there is no room for that.
 */
static bool anon_pipe_write_merge(struct pipe_inode_info *pipe,
				  struct file *filp, struct page *page,
				  size_t merge, unsigned int nr)
{
	unsigned int head = pipe->head;
	struct pipe_buffer *buf = NULL;

	if (!pipe_empty(head, pipe->tail))
		buf = pipe_buf(pipe, head - 1);
	if (buf && (buf->flags & PIPE_BUF_FLAG_CAN_MERGE) &&
	    buf->offset + buf->len + merge <= PAGE_SIZE &&
	    !pipe_buf_confirm(pipe, buf)) {
		memcpy_page(buf->page, buf->offset + buf->len, page, 0, merge);
		buf->len += merge;
		anon_pipe_put_page(pipe, page);
		return true;
	}
	if (pipe_free_slots(pipe) <= nr)
		return false;
	anon_pipe_buf_init(pipe_buf(pipe, head), filp, page, merge);
	pipe->head = head + 1;
	return true;
}

/*
 * The memory of a write needs page faults: reserve room, copy into new pages
 * without the pipe lock and add them in one go, see "Reservations". The first
 * @merge bytes go into the last buffer if it still takes them. What this
 * lock hold added is either taken back already or, with @added, what an
 * earlier call put in. Adds the bytes to @written, or an error if there are
 * none. Returns an error if the write ends with that.
 */
static noinline int anon_pipe_write_fault(struct pipe_inode_info *pipe,
					  struct file *filp,
					  struct iov_iter *from, size_t merge,
					  ssize_t *written, bool *was_empty,
					  bool *added, bool *wake_next_writer)
{
	struct page *stack[PIPE_DEF_BUFFERS], **pages = stack;
	struct page *mpage = NULL, *page;
	unsigned int nr, reserved, npages, got = 0, n = 0, i;
	size_t copied, last = PAGE_SIZE;
	bool pass_on, pay;
	int error = 0;

	/*
	 * A write that fits goes in whole, as with the pipe locked throughout:
	 * no slot is left for those who sleep for room. The merge bytes only
	 * get a slot if one is left over, for when the last buffer can't take
	 * them anymore.
	 */
	npages = DIV_ROUND_UP(iov_iter_count(from) - merge, PAGE_SIZE);
	nr = min(npages + !!merge, pipe_free_slots(pipe));
	if (nr > ARRAY_SIZE(stack)) {
		pages = kvmalloc_objs(*pages, nr, GFP_KERNEL_ACCOUNT | __GFP_NOWARN);
		if (!pages) {
			pages = stack;
			nr = ARRAY_SIZE(stack);
		}
	}
	reserved = __pipe_reserve(pipe, nr);
	npages = min(npages, reserved);
	while (got < npages && (page = anon_pipe_prealloc_pop(&pipe->prealloc)))
		pages[got++] = page;

	/*
	 * Pay what we owe, see "Dropping the pipe lock in the middle": the
	 * readers for what an earlier call added under this lock hold, and the
	 * next writer if room we were woken up for is left.
	 */
	pay = *added;
	pass_on = *wake_next_writer && !pipe_is_full(pipe);
	pipe_unlock(pipe);
	if (pay) {
		if (*was_empty)
			wake_up_interruptible_sync_poll(&pipe->rd_wait, EPOLLIN | EPOLLRDNORM);
		kill_fasync(&pipe->fasync_readers, SIGIO, POLL_IN);
	}
	if (pass_on) {
		*wake_next_writer = false;
		wake_up_interruptible_sync_poll(&pipe->wr_wait, EPOLLOUT | EPOLLWRNORM);
	}

	if (merge) {
		mpage = alloc_page(GFP_HIGHUSER | __GFP_ACCOUNT);
		if (!mpage) {
			error = -ENOMEM;
		} else {
			copied = copy_page_from_iter(mpage, 0, merge, from);
			if (copied != merge) {
				iov_iter_revert(from, copied);
				put_page(mpage);
				mpage = NULL;
				error = -EFAULT;
			}
		}
	}
	while (!error && n < npages) {
		if (n == got) {
			page = alloc_page(GFP_HIGHUSER | __GFP_ACCOUNT);
			if (!page) {
				error = -ENOMEM;
				break;
			}
			pages[got++] = page;
		}
		copied = copy_page_from_iter(pages[n], 0, PAGE_SIZE, from);
		if (copied < PAGE_SIZE && iov_iter_count(from)) {
			/* A page that can't be had in full isn't written. */
			iov_iter_revert(from, copied);
			error = -EFAULT;
			break;
		}
		last = copied;
		n++;
	}

	/* The reservation has to go back whatever happened. */
	pipe_lock(pipe);
	pipe_unreserve(pipe, reserved);
	*was_empty = pipe_is_empty(pipe);
	*added = false;
	if (mpage && !anon_pipe_write_merge(pipe, filp, mpage, merge, n)) {
		/* No room for the merge bytes after all: none of it goes in. */
		iov_iter_revert(from, merge + (n ? (n - 1) * PAGE_SIZE + last : 0));
		put_page(mpage);
		mpage = NULL;
		n = 0;
		error = 0;
	} else if (mpage) {
		*written += merge;
		*added = true;
	}
	for (i = 0; i < n; i++) {
		size_t len = i + 1 < n ? PAGE_SIZE : last;

		anon_pipe_buf_init(pipe_buf(pipe, pipe->head + i), filp,
				   pages[i], len);
		*written += len;
		*added = true;
	}
	pipe->head += n;
	if (reserved)
		pipe_end_reserve(pipe);

	while (n < got)
		anon_pipe_put_page(pipe, pages[n++]);
	if (pages != stack)
		kvfree(pages);
	if (error && !*written)
		*written = error;
	return error;
}

static ssize_t
anon_pipe_write(struct kiocb *iocb, struct iov_iter *from)
{
	struct file *filp = iocb->ki_filp;
	struct pipe_inode_info *pipe = filp->private_data;
	unsigned int head;
	ssize_t ret = 0;
	size_t total_len = iov_iter_count(from);
	size_t merged = 0;
	ssize_t chars;
	bool was_empty = false;
	bool wake_next_writer = false;
	/* A fault round has added to the pipe under this lock hold. */
	bool added = false;

	/*
	 * Reject writing to watch queue pipes before the point where we lock
	 * the pipe.
	 * Otherwise, lockdep would be unhappy if the caller already has another
	 * pipe locked.
	 * If we had to support locking a normal pipe and a notification pipe at
	 * the same time, we could set up lockdep annotations for that, but
	 * since we don't actually need that, it's simpler to just bail here.
	 */
	if (pipe_has_watch_queue(pipe))
		return -EXDEV;

	/* Null write succeeds. */
	if (unlikely(total_len == 0))
		return 0;

	ret = anon_pipe_prefill_and_lock(pipe, total_len);
	if (ret)
		return ret;

	/*
	 * The buffers we add are only seen once @head is stored in the pipe.
	 * That is done when we are through or have to wait for room.
	 */
	head = pipe->head;

	/*
	 * Whether someone still reads is looked at now and each time we come
	 * back from waiting for room. A reader that goes away while we copy
	 * doesn't cut short a write that there is room for.
	 */
	if (!READ_ONCE(pipe->readers)) {
		if ((iocb->ki_flags & IOCB_NOSIGNAL) == 0)
			send_sig(SIGPIPE, current, 0);
		ret = -EPIPE;
		goto out;
	}

	/*
	 * If it wasn't empty we try to merge new data into
	 * the last buffer.
	 *
	 * That naturally merges small writes, but it also
	 * page-aligns the rest of the writes for large writes
	 * spanning multiple pages.
	 */
	was_empty = pipe_empty(head, pipe->tail);
	chars = total_len & (PAGE_SIZE-1);
	if (chars && !was_empty) {
		struct pipe_buffer *buf = pipe_buf(pipe, head - 1);
		int offset = buf->offset + buf->len;

		if ((buf->flags & PIPE_BUF_FLAG_CAN_MERGE) &&
		    offset + chars <= PAGE_SIZE) {
			ret = pipe_buf_confirm(pipe, buf);
			if (ret)
				goto out;

			/* No page faults with the pipe locked. */
			ret = copy_folio_from_iter_atomic(page_folio(buf->page),
							  offset, chars, from);
			if (unlikely(ret < chars)) {
				int error;

				/* Nothing is in the pipe yet. */
				iov_iter_revert(from, ret);
				ret = 0;
				error = anon_pipe_write_fault(pipe, filp, from, chars,
							      &ret, &was_empty, &added,
							      &wake_next_writer);
				head = pipe->head;
				if (error)
					goto out;
			} else {
				buf->len += ret;
				merged = ret;
			}
			if (!iov_iter_count(from))
				goto out;
		}
	}

	for (;;) {
		if (!pipe_full(head, pipe->tail, pipe->max_usage)) {
			struct page *page;
			size_t copied;

			page = anon_pipe_get_page(pipe);
			if (unlikely(!page)) {
				if (!ret)
					ret = -ENOMEM;
				goto out;
			}

			/* No page faults with the pipe locked. */
			copied = copy_folio_from_iter_atomic(page_folio(page), 0,
							     PAGE_SIZE, from);
			if (unlikely(copied < PAGE_SIZE && iov_iter_count(from))) {
				int error;

				iov_iter_revert(from, copied);
				anon_pipe_put_page(pipe, page);
				/* The merged bytes go first again. */
				ret -= anon_pipe_write_undo(pipe, head, merged, from);
				error = anon_pipe_write_fault(pipe, filp, from, merged,
							      &ret, &was_empty, &added,
							      &wake_next_writer);
				head = pipe->head;
				merged = 0;
				if (error || !iov_iter_count(from))
					goto out;
				continue;
			}

			anon_pipe_buf_init(pipe_buf(pipe, head), filp, page, copied);
			head++;
			ret += copied;

			if (!iov_iter_count(from))
				goto out;

			continue;
		}

		/* What went in so far can be read while we wait. */
		pipe->head = head;
		merged = 0;

		/* Wait for buffer space to become available. */
		if ((filp->f_flags & O_NONBLOCK) ||
		    (iocb->ki_flags & IOCB_NOWAIT)) {
			pipe_set_nospace(pipe);
			if (!ret)
				ret = -EAGAIN;
			break;
		}
		if (signal_pending(current)) {
			if (!ret)
				ret = -ERESTARTSYS;
			break;
		}

		/*
		 * We're going to release the pipe lock and wait for more
		 * space. We wake up any readers if necessary, and then
		 * after waiting we need to re-check whether the pipe
		 * become empty while we dropped the lock.
		 */
		atomic_inc(&pipe->room_waiters);
		mutex_unlock(&pipe->mutex);
		if (was_empty)
			wake_up_interruptible_sync_poll(&pipe->rd_wait, EPOLLIN | EPOLLRDNORM);
		kill_fasync(&pipe->fasync_readers, SIGIO, POLL_IN);
		wait_event_interruptible_exclusive(pipe->wr_wait, pipe_writable(pipe));
		wake_next_writer = true;
		if (__pipe_lock_killable(pipe)) {
			atomic_dec(&pipe->room_waiters);
			if (!ret)
				ret = -ERESTARTSYS;
			goto out_unlocked;
		}
		atomic_dec(&pipe->room_waiters);
		head = pipe->head;
		was_empty = pipe_empty(head, pipe->tail);
		added = false;
		if (!READ_ONCE(pipe->readers)) {
			if ((iocb->ki_flags & IOCB_NOSIGNAL) == 0)
				send_sig(SIGPIPE, current, 0);
			if (!ret)
				ret = -EPIPE;
			break;
		}
	}
out:
	pipe->head = head;
	if (pipe_is_full(pipe))
		wake_next_writer = false;
	anon_pipe_trim_and_unlock(pipe);

out_unlocked:
	/*
	 * If we do do a wakeup event, we do a 'sync' wakeup, because we
	 * want the reader to start processing things asap, rather than
	 * leave the data pending.
	 *
	 * This is particularly important for small writes, because of
	 * how (for example) the GNU make jobserver uses small writes to
	 * wake up pending jobs
	 *
	 * ->pseudo_edgetrigger enables per-write wakeups, see pipe_poll()
	 */
	if (was_empty || READ_ONCE(pipe->pseudo_edgetrigger))
		wake_up_interruptible_sync_poll(&pipe->rd_wait, EPOLLIN | EPOLLRDNORM);
	kill_fasync(&pipe->fasync_readers, SIGIO, POLL_IN);
	if (wake_next_writer)
		wake_up_interruptible_sync_poll(&pipe->wr_wait, EPOLLOUT | EPOLLWRNORM);
	return ret;
}

static ssize_t
fifo_pipe_write(struct kiocb *iocb, struct iov_iter *from)
{
	int ret = anon_pipe_write(iocb, from);
	if (ret > 0) {
		struct file *filp = iocb->ki_filp;
		if (sb_start_write_trylock(file_inode(filp)->i_sb)) {
			int err = file_update_time(filp);
			if (err)
				ret = err;
			sb_end_write(file_inode(filp)->i_sb);
		}
	}
	return ret;
}

static long pipe_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct pipe_inode_info *pipe = filp->private_data;
	unsigned int count, head, tail;

	switch (cmd) {
	case FIONREAD:
		if (__pipe_lock_killable(pipe))
			return -ERESTARTSYS;
		count = 0;
		head = pipe->head;
		tail = pipe->tail;

		while (!pipe_empty(head, tail)) {
			count += pipe_buf(pipe, tail)->len;
			tail++;
		}
		mutex_unlock(&pipe->mutex);

		return put_user(count, (int __user *)arg);

#ifdef CONFIG_WATCH_QUEUE
	case IOC_WATCH_QUEUE_SET_SIZE: {
		int ret;
		if (__pipe_lock_killable(pipe))
			return -ERESTARTSYS;
		ret = watch_queue_set_size(pipe, arg);
		mutex_unlock(&pipe->mutex);
		return ret;
	}

	case IOC_WATCH_QUEUE_SET_FILTER:
		return watch_queue_set_filter(
			pipe, (struct watch_notification_filter __user *)arg);
#endif

	default:
		return -ENOIOCTLCMD;
	}
}

/*
 * Does @pipe have room, for poll()? If not, leave the marks and look again,
 * see "Who is told about room". We are on pipe->wr_wait by now.
 */
static bool pipe_poll_room(struct pipe_inode_info *pipe, union pipe_index idx,
			   poll_table *wait)
{
	if (!pipe_full(idx.head, idx.tail, READ_ONCE(pipe->max_usage)))
		return true;
	if (!(poll_requested_events(wait) & (EPOLLOUT | EPOLLWRNORM)))
		return false;

	pipe_set_nospace(pipe);
	/* Race breaker. Pairs with the smp_mb() in pipe_check_space(). */
	smp_mb();
	idx.head_tail = READ_ONCE(pipe->head_tail);
	return !pipe_full(idx.head, idx.tail, READ_ONCE(pipe->max_usage));
}

static __poll_t
pipe_poll(struct file *filp, poll_table *wait)
{
	__poll_t mask;
	struct pipe_inode_info *pipe = filp->private_data;
	union pipe_index idx;

	/*
	 * Legacy epoll(EPOLLET) users depend on historical per-write wakeups,
	 * see 3a34b13a88ca ("pipe: make pipe writes always wake up readers")
	 * and the ->pseudo_edgetrigger check in anon_pipe_write().
	 * Currently io_uring sets EPOLLET for multishot polls, so it gets the
	 * same behaviour.
	 */
	if ((filp->f_mode & FMODE_READ) &&
	    wait && (wait->_key & EPOLLET) &&
	    unlikely(!READ_ONCE(pipe->pseudo_edgetrigger)))
		WRITE_ONCE(pipe->pseudo_edgetrigger, true);

	/*
	 * Reading pipe state only -- no need for acquiring the semaphore.
	 *
	 * But because this is racy, the code has to add the
	 * entry to the poll table _first_ ..
	 */
	if (filp->f_mode & FMODE_READ)
		poll_wait(filp, &pipe->rd_wait, wait);
	if (filp->f_mode & FMODE_WRITE)
		poll_wait(filp, &pipe->wr_wait, wait);

	/*
	 * .. and only then can you do the racy tests. That way,
	 * if something changes and you got it wrong, the poll
	 * table entry will wake you up and fix it.
	 */
	idx.head_tail = READ_ONCE(pipe->head_tail);

	mask = 0;
	/*
	 * A claimed tail is neither data nor EOF yet, see "Claims". We are on
	 * rd_wait by now.
	 */
	if ((filp->f_mode & FMODE_READ) && !pipe_claimed(pipe)) {
		if (!pipe_empty(idx.head, idx.tail))
			mask |= EPOLLIN | EPOLLRDNORM;
		if (!READ_ONCE(pipe->writers) && filp->f_pipe != pipe->w_counter)
			mask |= EPOLLHUP;
	}

	if (filp->f_mode & FMODE_WRITE) {
		if (pipe_poll_room(pipe, idx, wait))
			mask |= EPOLLOUT | EPOLLWRNORM;
		/*
		 * Most Unices do not set EPOLLERR for FIFOs but on Linux they
		 * behave exactly like pipes for poll().
		 */
		if (!READ_ONCE(pipe->readers))
			mask |= EPOLLERR;
	}

	return mask;
}

static void put_pipe_info(struct inode *inode, struct pipe_inode_info *pipe)
{
	int kill = 0;

	spin_lock(&inode->i_lock);
	if (!--pipe->files) {
		inode->i_pipe = NULL;
		kill = 1;
	}
	spin_unlock(&inode->i_lock);

	if (kill)
		free_pipe_info(pipe);
}

/* The reader and writer counts change under ->i_lock. */
static bool pipe_add_users(struct inode *inode, struct pipe_inode_info *pipe,
			   fmode_t mode)
{
	bool first = false;

	spin_lock(&inode->i_lock);
	if (mode & FMODE_READ)
		first |= !pipe->readers++;
	if (mode & FMODE_WRITE)
		first |= !pipe->writers++;
	spin_unlock(&inode->i_lock);
	return first;
}

static bool pipe_del_users(struct inode *inode, struct pipe_inode_info *pipe,
			   fmode_t mode)
{
	bool last = false;

	spin_lock(&inode->i_lock);
	if (mode & FMODE_READ)
		last |= !--pipe->readers;
	if (mode & FMODE_WRITE)
		last |= !--pipe->writers;
	spin_unlock(&inode->i_lock);
	return last;
}

static int
pipe_release(struct inode *inode, struct file *file)
{
	struct pipe_inode_info *pipe = file->private_data;
	bool wake;

	/* No pipe lock: whoever sleeps on the counts rechecks them once queued. */
	spin_lock(&inode->i_lock);
	if (file->f_mode & FMODE_READ)
		pipe->readers--;
	if (file->f_mode & FMODE_WRITE)
		pipe->writers--;
	/* Was that the last reader or writer, but not the other side? */
	wake = !pipe->readers != !pipe->writers;
	spin_unlock(&inode->i_lock);

	if (wake) {
		wake_up_interruptible_all(&pipe->rd_wait);
		wake_up_interruptible_all(&pipe->wr_wait);
		kill_fasync(&pipe->fasync_readers, SIGIO, POLL_IN);
		kill_fasync(&pipe->fasync_writers, SIGIO, POLL_OUT);
	}

	put_pipe_info(inode, pipe);
	return 0;
}

static int
pipe_fasync(int fd, struct file *filp, int on)
{
	struct pipe_inode_info *pipe = filp->private_data;
	int retval = 0;

	/* Removal must not fail, __fput() relies on it. */
	if (!on)
		mutex_lock(&pipe->mutex);
	else if (__pipe_lock_killable(pipe))
		return -ERESTARTSYS;
	if (filp->f_mode & FMODE_READ)
		retval = fasync_helper(fd, filp, on, &pipe->fasync_readers);
	if ((filp->f_mode & FMODE_WRITE) && retval >= 0) {
		int read_ret = retval;

		retval = fasync_helper(fd, filp, on, &pipe->fasync_writers);
		/* Undo only a reader entry added by this call. */
		if (retval < 0 && read_ret > 0)
			fasync_helper(-1, filp, 0, &pipe->fasync_readers);
	}
	mutex_unlock(&pipe->mutex);
	return retval;
}

unsigned long account_pipe_buffers(struct user_struct *user,
				   unsigned long old, unsigned long new)
{
	return atomic_long_add_return(new - old, &user->pipe_bufs);
}

bool too_many_pipe_buffers_soft(unsigned long user_bufs)
{
	unsigned long soft_limit = READ_ONCE(pipe_user_pages_soft);

	return soft_limit && user_bufs > soft_limit;
}

bool too_many_pipe_buffers_hard(unsigned long user_bufs)
{
	unsigned long hard_limit = READ_ONCE(pipe_user_pages_hard);

	return hard_limit && user_bufs > hard_limit;
}

bool pipe_is_unprivileged_user(void)
{
	return !capable(CAP_SYS_RESOURCE) && !capable(CAP_SYS_ADMIN);
}

static struct pipe_inode_info *__alloc_pipe_info(bool account)
{
	struct pipe_inode_info *pipe;
	unsigned long pipe_bufs = PIPE_DEF_BUFFERS;
	struct user_struct *user = account ? get_current_user() : NULL;
	unsigned long user_bufs;
	unsigned int max_size = READ_ONCE(pipe_max_size);

	pipe = kzalloc_obj(struct pipe_inode_info, GFP_KERNEL_ACCOUNT);
	if (pipe == NULL)
		goto out_free_uid;

	if (pipe_bufs * PAGE_SIZE > max_size && !capable(CAP_SYS_RESOURCE))
		pipe_bufs = max_size >> PAGE_SHIFT;

	if (account) {
		user_bufs = account_pipe_buffers(user, 0, pipe_bufs);

		if (too_many_pipe_buffers_soft(user_bufs) &&
		    pipe_is_unprivileged_user()) {
			user_bufs = account_pipe_buffers(user, pipe_bufs,
							 PIPE_MIN_DEF_BUFFERS);
			pipe_bufs = PIPE_MIN_DEF_BUFFERS;
		}

		if (too_many_pipe_buffers_hard(user_bufs) &&
		    pipe_is_unprivileged_user())
			goto out_revert_acct;
	}

	pipe->bufs = kzalloc_objs(struct pipe_buffer, pipe_bufs,
				  GFP_KERNEL_ACCOUNT);

	if (pipe->bufs) {
		init_waitqueue_head(&pipe->rd_wait);
		init_waitqueue_head(&pipe->wr_wait);
		pipe->r_counter = pipe->w_counter = 1;
		pipe->max_usage = pipe_bufs;
		pipe->ring_size = pipe_bufs;
		pipe->nr_accounted = account ? pipe_bufs : 0;
		pipe->user = user;
		mutex_init(&pipe->mutex);
		lock_set_cmp_fn(&pipe->mutex, pipe_lock_cmp_fn, NULL);
		return pipe;
	}

out_revert_acct:
	if (account)
		(void) account_pipe_buffers(user, pipe_bufs, 0);
	kfree(pipe);
out_free_uid:
	free_uid(user);
	return NULL;
}

struct pipe_inode_info *alloc_pipe_info(void)
{
	return __alloc_pipe_info(true);
}

/*
 * For the pipe that a task splices through on its own. It is empty between
 * calls, so it isn't charged to the user and the user's limits don't apply.
 */
struct pipe_inode_info *alloc_private_pipe_info(void)
{
	return __alloc_pipe_info(false);
}

void free_pipe_info(struct pipe_inode_info *pipe)
{
	unsigned int i;

#ifdef CONFIG_WATCH_QUEUE
	if (pipe->watch_queue)
		watch_queue_clear(pipe->watch_queue);
#endif

	/* The private pipe of a task was never charged to anyone. */
	if (pipe->user)
		(void) account_pipe_buffers(pipe->user, pipe->nr_accounted, 0);
	free_uid(pipe->user);
	for (i = 0; i < pipe->ring_size; i++) {
		struct pipe_buffer *buf = pipe->bufs + i;
		if (buf->ops)
			pipe_buf_release(pipe, buf);
	}
#ifdef CONFIG_WATCH_QUEUE
	if (pipe->watch_queue)
		put_watch_queue(pipe->watch_queue);
#endif
	for (i = 0; i < pipe->prealloc.count; i++)
		__free_page(pipe->prealloc.pages[i]);
	kfree(pipe->bufs);
	kfree(pipe);
}

static struct vfsmount *pipe_mnt __ro_after_init;

/*
 * pipefs_dname() is called from d_path().
 */
static char *pipefs_dname(struct dentry *dentry, char *buffer, int buflen)
{
	return dynamic_dname(buffer, buflen, "pipe:[%llu]",
				d_inode(dentry)->i_ino);
}

static const struct dentry_operations pipefs_dentry_operations = {
	.d_dname	= pipefs_dname,
};

static const struct file_operations pipeanon_fops;

static struct inode * get_pipe_inode(void)
{
	struct inode *inode = new_inode_pseudo(pipe_mnt->mnt_sb);
	struct pipe_inode_info *pipe;

	if (!inode)
		goto fail_inode;

	inode->i_ino = get_next_ino();

	pipe = alloc_pipe_info();
	if (!pipe)
		goto fail_iput;

	inode->i_pipe = pipe;
	pipe->files = 2;
	pipe->readers = pipe->writers = 1;
	inode->i_fop = &pipeanon_fops;

	/*
	 * Mark the inode dirty from the very beginning,
	 * that way it will never be moved to the dirty
	 * list because "mark_inode_dirty()" will think
	 * that it already _is_ on the dirty list.
	 */
	inode_state_assign_raw(inode, I_DIRTY);
	inode->i_mode = S_IFIFO | S_IRUSR | S_IWUSR;
	inode->i_uid = current_fsuid();
	inode->i_gid = current_fsgid();
	simple_inode_init_ts(inode);

	return inode;

fail_iput:
	iput(inode);

fail_inode:
	return NULL;
}

int create_pipe_files(struct file **res, int flags)
{
	struct inode *inode = get_pipe_inode();
	struct file *f;
	int error;

	if (!inode)
		return -ENFILE;

	if (flags & O_NOTIFICATION_PIPE) {
		error = watch_queue_init(inode->i_pipe);
		if (error) {
			free_pipe_info(inode->i_pipe);
			iput(inode);
			return error;
		}
	}

	f = alloc_file_pseudo(inode, pipe_mnt, "",
				O_WRONLY | (flags & (O_NONBLOCK | O_DIRECT)),
				&pipeanon_fops);
	if (IS_ERR(f)) {
		free_pipe_info(inode->i_pipe);
		iput(inode);
		return PTR_ERR(f);
	}

	f->private_data = inode->i_pipe;
	f->f_pipe = 0;

	res[0] = alloc_file_clone(f, O_RDONLY | (flags & O_NONBLOCK),
				  &pipeanon_fops);
	if (IS_ERR(res[0])) {
		put_pipe_info(inode, inode->i_pipe);
		fput(f);
		return PTR_ERR(res[0]);
	}
	res[0]->private_data = inode->i_pipe;
	res[0]->f_pipe = 0;
	res[1] = f;
	stream_open(inode, res[0]);
	stream_open(inode, res[1]);

	/* pipe groks IOCB_NOWAIT */
	res[0]->f_mode |= FMODE_NOWAIT;
	res[1]->f_mode |= FMODE_NOWAIT;

	/*
	 * Disable permission and pre-content events, but enable legacy
	 * inotify events for legacy users.
	 */
	file_set_fsnotify_mode(res[0], FMODE_NONOTIFY_PERM);
	file_set_fsnotify_mode(res[1], FMODE_NONOTIFY_PERM);
	return 0;
}

static int __do_pipe_flags(int *fd, struct file **files, int flags)
{
	int error;
	int fdw, fdr;

	if (flags & ~(O_CLOEXEC | O_NONBLOCK | O_DIRECT | O_NOTIFICATION_PIPE))
		return -EINVAL;

	error = create_pipe_files(files, flags);
	if (error)
		return error;

	error = get_unused_fd_flags(flags);
	if (error < 0)
		goto err_read_pipe;
	fdr = error;

	error = get_unused_fd_flags(flags);
	if (error < 0)
		goto err_fdr;
	fdw = error;

	audit_fd_pair(fdr, fdw);
	fd[0] = fdr;
	fd[1] = fdw;
	return 0;

 err_fdr:
	put_unused_fd(fdr);
 err_read_pipe:
	fput(files[0]);
	fput(files[1]);
	return error;
}

int do_pipe_flags(int *fd, int flags)
{
	struct file *files[2];
	int error = __do_pipe_flags(fd, files, flags);
	if (!error) {
		fd_install(fd[0], files[0]);
		fd_install(fd[1], files[1]);
	}
	return error;
}

/*
 * sys_pipe() is the normal C calling standard for creating
 * a pipe. It's not the way Unix traditionally does this, though.
 */
static int do_pipe2(int __user *fildes, int flags)
{
	struct file *files[2];
	int fd[2];
	int error;

	error = __do_pipe_flags(fd, files, flags);
	if (!error) {
		if (unlikely(copy_to_user(fildes, fd, sizeof(fd)))) {
			fput(files[0]);
			fput(files[1]);
			put_unused_fd(fd[0]);
			put_unused_fd(fd[1]);
			error = -EFAULT;
		} else {
			fd_install(fd[0], files[0]);
			fd_install(fd[1], files[1]);
		}
	}
	return error;
}

SYSCALL_DEFINE2(pipe2, int __user *, fildes, int, flags)
{
	return do_pipe2(fildes, flags);
}

SYSCALL_DEFINE1(pipe, int __user *, fildes)
{
	return do_pipe2(fildes, 0);
}

/*
 * This is the stupid "wait for pipe to be readable or writable"
 * model.
 *
 * See pipe_read/write() for the proper kind of exclusive wait,
 * but that requires that we wake up any other readers/writers
 * if we then do not end up reading everything (ie the whole
 * "wake_next_reader/writer" logic in pipe_read/write()).
 */
void pipe_wait_readable(struct pipe_inode_info *pipe)
{
	pipe_unlock(pipe);
	wait_event_interruptible(pipe->rd_wait, pipe_readable(pipe));
	pipe_lock(pipe);
}

void pipe_wait_writable(struct pipe_inode_info *pipe)
{
	atomic_inc(&pipe->room_waiters);
	pipe_unlock(pipe);
	wait_event_interruptible(pipe->wr_wait, pipe_writable(pipe));
	pipe_lock(pipe);
	atomic_dec(&pipe->room_waiters);
}

/*
 * This depends on both the wait (here) and the wakeup (wake_up_partner)
 * holding the pipe lock, so "*cnt" is stable and we know a wakeup cannot
 * race with the count check and waitqueue prep.
 *
 * Normally in order to avoid races, you'd do the prepare_to_wait() first,
 * then check the condition you're waiting for, and only then sleep. But
 * because of the pipe lock, we can check the condition before being on
 * the wait queue.
 *
 * We use the 'rd_wait' waitqueue for pipe partner waiting.
 *
 * Returns with the pipe lock held if the partner showed up and without it
 * if not.
 */
static int wait_for_partner(struct pipe_inode_info *pipe, unsigned int *cnt)
{
	DEFINE_WAIT(rdwait);
	int cur = *cnt;

	while (cur == *cnt) {
		prepare_to_wait(&pipe->rd_wait, &rdwait, TASK_INTERRUPTIBLE);
		pipe_unlock(pipe);
		schedule();
		finish_wait(&pipe->rd_wait, &rdwait);
		if (pipe_lock_killable(pipe))
			return -ERESTARTSYS;
		if (signal_pending(current))
			break;
	}
	if (cur != *cnt)
		return 0;
	pipe_unlock(pipe);
	return -ERESTARTSYS;
}

static void wake_up_partner(struct pipe_inode_info *pipe)
{
	wake_up_interruptible_all(&pipe->rd_wait);
}

static int fifo_open(struct inode *inode, struct file *filp)
{
	bool is_pipe = inode->i_fop == &pipeanon_fops;
	struct pipe_inode_info *pipe;
	int ret;

	filp->f_pipe = 0;

	spin_lock(&inode->i_lock);
	if (inode->i_pipe) {
		pipe = inode->i_pipe;
		pipe->files++;
		spin_unlock(&inode->i_lock);
	} else {
		spin_unlock(&inode->i_lock);
		pipe = alloc_pipe_info();
		if (!pipe)
			return -ENOMEM;
		pipe->files = 1;
		spin_lock(&inode->i_lock);
		if (unlikely(inode->i_pipe)) {
			inode->i_pipe->files++;
			spin_unlock(&inode->i_lock);
			free_pipe_info(pipe);
			pipe = inode->i_pipe;
		} else {
			inode->i_pipe = pipe;
			spin_unlock(&inode->i_lock);
		}
	}
	filp->private_data = pipe;
	/* OK, we have a pipe and it's pinned down */

	ret = __pipe_lock_killable(pipe);
	if (ret)
		goto err_unlocked;

	/* We can only do regular read/write on fifos */
	stream_open(inode, filp);

	switch (filp->f_mode & (FMODE_READ | FMODE_WRITE)) {
	case FMODE_READ:
	/*
	 *  O_RDONLY
	 *  POSIX.1 says that O_NONBLOCK means return with the FIFO
	 *  opened, even when there is no process writing the FIFO.
	 */
		pipe->r_counter++;
		if (pipe_add_users(inode, pipe, FMODE_READ))
			wake_up_partner(pipe);

		if (!is_pipe && !READ_ONCE(pipe->writers)) {
			if ((filp->f_flags & O_NONBLOCK)) {
				/* suppress EPOLLHUP until we have
				 * seen a writer */
				filp->f_pipe = pipe->w_counter;
			} else {
				if (wait_for_partner(pipe, &pipe->w_counter))
					goto err_rd;
			}
		}
		break;

	case FMODE_WRITE:
	/*
	 *  O_WRONLY
	 *  POSIX.1 says that O_NONBLOCK means return -1 with
	 *  errno=ENXIO when there is no process reading the FIFO.
	 */
		ret = -ENXIO;
		if (!is_pipe && (filp->f_flags & O_NONBLOCK) &&
		    !READ_ONCE(pipe->readers))
			goto err;

		pipe->w_counter++;
		if (pipe_add_users(inode, pipe, FMODE_WRITE))
			wake_up_partner(pipe);

		if (!is_pipe && !READ_ONCE(pipe->readers)) {
			if (wait_for_partner(pipe, &pipe->r_counter))
				goto err_wr;
		}
		break;

	case FMODE_READ | FMODE_WRITE:
	/*
	 *  O_RDWR
	 *  POSIX.1 leaves this case "undefined" when O_NONBLOCK is set.
	 *  This implementation will NEVER block on a O_RDWR open, since
	 *  the process can at least talk to itself.
	 */

		pipe->r_counter++;
		pipe->w_counter++;
		if (pipe_add_users(inode, pipe, FMODE_READ | FMODE_WRITE))
			wake_up_partner(pipe);
		break;

	default:
		ret = -EINVAL;
		goto err;
	}

	/* Ok! */
	mutex_unlock(&pipe->mutex);
	return 0;

err_rd:
	if (pipe_del_users(inode, pipe, FMODE_READ))
		wake_up_interruptible(&pipe->wr_wait);
	ret = -ERESTARTSYS;
	goto err_unlocked;

err_wr:
	if (pipe_del_users(inode, pipe, FMODE_WRITE))
		wake_up_interruptible_all(&pipe->rd_wait);
	ret = -ERESTARTSYS;
	goto err_unlocked;

err:
	mutex_unlock(&pipe->mutex);

err_unlocked:
	put_pipe_info(inode, pipe);
	return ret;
}

const struct file_operations pipefifo_fops = {
	.open		= fifo_open,
	.read_iter	= fifo_pipe_read,
	.write_iter	= fifo_pipe_write,
	.poll		= pipe_poll,
	.unlocked_ioctl	= pipe_ioctl,
	.release	= pipe_release,
	.fasync		= pipe_fasync,
	.splice_write	= iter_file_splice_write,
};

static const struct file_operations pipeanon_fops = {
	.open		= fifo_open,
	.read_iter	= anon_pipe_read,
	.write_iter	= anon_pipe_write,
	.poll		= pipe_poll,
	.unlocked_ioctl	= pipe_ioctl,
	.release	= pipe_release,
	.fasync		= pipe_fasync,
	.splice_write	= iter_file_splice_write,
};

/*
 * Wait until a reservation in @pipe, which is locked, is given back. Nothing
 * was done yet, so the system call is restarted for a signal. Returns without
 * the pipe lock then.
 */
static int pipe_wait_unreserved(struct pipe_inode_info *pipe)
{
	WRITE_ONCE(pipe->reserve_waiters, true);
	mutex_unlock(&pipe->mutex);
	if (wait_event_interruptible(pipe->wr_wait, !READ_ONCE(pipe->reserve_waiters)))
		return -ERESTARTNOINTR;
	return __pipe_lock_killable(pipe);
}

/* The size of the pipe in slots: what is reserved is off ->max_usage. */
static unsigned int pipe_slots(const struct pipe_inode_info *pipe)
{
	return pipe->max_usage + pipe->reserved;
}

/*
 * Currently we rely on the pipe array holding a power-of-2 number
 * of pages. Returns 0 on error.
 */
unsigned int round_pipe_size(unsigned int size)
{
	if (size > (1U << 31))
		return 0;

	/* Minimum pipe size, as required by POSIX */
	if (size < PAGE_SIZE)
		return PAGE_SIZE;

	return roundup_pow_of_two(size);
}

/*
 * Resize the pipe ring to a number of slots.
 *
 * Note the pipe can be reduced in capacity, but only if the current
 * occupancy and what is reserved, see pipe_reserve(), don't exceed
 * nr_slots; if they do, EBUSY will be returned instead.
 */
int pipe_resize_ring(struct pipe_inode_info *pipe, unsigned int nr_slots)
{
	struct pipe_buffer *bufs;
	unsigned int head, tail, mask, n;

	/* nr_slots larger than limits of pipe->{head,tail} */
	if (unlikely(nr_slots > (pipe_index_t)-1u))
		return -EINVAL;

	bufs = kzalloc_objs(*bufs, nr_slots, GFP_KERNEL_ACCOUNT | __GFP_NOWARN);
	if (unlikely(!bufs))
		return -ENOMEM;

	spin_lock_irq(&pipe->rd_wait.lock);
	mask = pipe->ring_size - 1;
	head = pipe->head;
	tail = pipe->tail;

	n = pipe_occupancy(head, tail);
	if (nr_slots < n + pipe->reserved) {
		spin_unlock_irq(&pipe->rd_wait.lock);
		kfree(bufs);
		return -EBUSY;
	}

	/*
	 * The pipe array wraps around, so just start the new one at zero
	 * and adjust the indices.
	 */
	if (n > 0) {
		unsigned int h = head & mask;
		unsigned int t = tail & mask;
		if (h > t) {
			memcpy(bufs, pipe->bufs + t,
			       n * sizeof(struct pipe_buffer));
		} else {
			unsigned int tsize = pipe->ring_size - t;
			if (h > 0)
				memcpy(bufs + tsize, pipe->bufs,
				       h * sizeof(struct pipe_buffer));
			memcpy(bufs, pipe->bufs + t,
			       tsize * sizeof(struct pipe_buffer));
		}
	}

	head = n;
	tail = 0;

	kfree(pipe->bufs);
	pipe->bufs = bufs;
	pipe->ring_size = nr_slots;
	if (pipe->max_usage > nr_slots)
		pipe->max_usage = nr_slots;
	pipe->tail = tail;
	pipe->head = head;

	if (!pipe_has_watch_queue(pipe)) {
		pipe->max_usage = nr_slots - pipe->reserved;
		pipe->nr_accounted = nr_slots;
	}

	spin_unlock_irq(&pipe->rd_wait.lock);

	/* This might have made more room for writers */
	wake_up_interruptible_poll(&pipe->wr_wait, EPOLLOUT | EPOLLWRNORM);
	return 0;
}

/*
 * Allocate a new array of pipe buffers and copy the info over. Returns the
 * pipe size if successful, or return -ERROR on error.
 */
static long pipe_set_size(struct pipe_inode_info *pipe, unsigned int arg)
{
	unsigned long user_bufs;
	unsigned int nr_slots, size;
	long ret = 0;

	if (pipe_has_watch_queue(pipe))
		return -EBUSY;

	size = round_pipe_size(arg);
	nr_slots = size >> PAGE_SHIFT;

	if (!nr_slots)
		return -EINVAL;

	/*
	 * If trying to increase the pipe capacity, check that an
	 * unprivileged user is not trying to exceed various limits
	 * (soft limit check here, hard limit check just below).
	 * Decreasing the pipe capacity is always permitted, even
	 * if the user is currently over a limit.
	 */
	if (nr_slots > pipe_slots(pipe) &&
			size > pipe_max_size && !capable(CAP_SYS_RESOURCE))
		return -EPERM;

	user_bufs = account_pipe_buffers(pipe->user, pipe->nr_accounted, nr_slots);

	if (nr_slots > pipe_slots(pipe) &&
			(too_many_pipe_buffers_hard(user_bufs) ||
			 too_many_pipe_buffers_soft(user_bufs)) &&
			pipe_is_unprivileged_user()) {
		ret = -EPERM;
		goto out_revert_acct;
	}

	ret = pipe_resize_ring(pipe, nr_slots);
	if (ret < 0)
		goto out_revert_acct;

	return pipe_slots(pipe) * PAGE_SIZE;

out_revert_acct:
	(void) account_pipe_buffers(pipe->user, nr_slots, pipe->nr_accounted);
	return ret;
}

/*
 * Note that i_pipe and i_cdev share the same location, so checking ->i_pipe is
 * not enough to verify that this is a pipe.
 */
struct pipe_inode_info *get_pipe_info(struct file *file, bool for_splice)
{
	struct pipe_inode_info *pipe = file->private_data;

	if (!pipe)
		return NULL;
	if (file->f_op != &pipefifo_fops && file->f_op != &pipeanon_fops)
		return NULL;
	if (for_splice && pipe_has_watch_queue(pipe))
		return NULL;
	return pipe;
}

/*
 * If claimed buffers or reserved slots are all that keeps the ring from
 * shrinking to @arg bytes, wait for them to go. With @nonblock the resize
 * fails with -EBUSY instead, and the caller is told when reserved slots are
 * given back. Returns an error without the pipe lock if a signal ends the
 * wait.
 */
static int pipe_shrink_wait(struct pipe_inode_info *pipe, unsigned int arg,
			    bool nonblock)
{
	unsigned int nr_slots = round_pipe_size(arg) >> PAGE_SHIFT;
	unsigned int usage;
	int ret;

	if (!nr_slots || pipe_has_watch_queue(pipe))
		return 0;
	if (nonblock) {
		if (pipe->reserved &&
		    nr_slots < pipe_buf_usage(pipe) + pipe->reserved)
			pipe_set_nospace(pipe);
		return 0;
	}

	for (;;) {
		usage = pipe_buf_usage(pipe);
		/* It fits as it is or it wouldn't fit without them either. */
		if (nr_slots >= usage + pipe->reserved ||
		    nr_slots < usage - pipe->claimed)
			return 0;
		if (pipe->claimed)
			ret = pipe_wait_unclaimed(pipe, false);
		else
			ret = pipe_wait_unreserved(pipe);
		if (ret)
			return ret;
	}
}

long pipe_fcntl(struct file *file, unsigned int cmd, unsigned int arg)
{
	struct pipe_inode_info *pipe;
	long ret;

	pipe = get_pipe_info(file, false);
	if (!pipe)
		return -EBADF;

	ret = __pipe_lock_killable(pipe);
	if (ret)
		return ret;

	switch (cmd) {
	case F_SETPIPE_SZ:
		ret = pipe_shrink_wait(pipe, arg, file->f_flags & O_NONBLOCK);
		if (ret)
			return ret;
		ret = pipe_set_size(pipe, arg);
		break;
	case F_GETPIPE_SZ:
		ret = pipe_slots(pipe) * PAGE_SIZE;
		break;
	default:
		ret = -EINVAL;
		break;
	}

	mutex_unlock(&pipe->mutex);
	return ret;
}

static const struct super_operations pipefs_ops = {
	.destroy_inode = free_inode_nonrcu,
	.statfs = simple_statfs,
};

/*
 * pipefs should _never_ be mounted by userland - too much of security hassle,
 * no real gain from having the whole file system mounted. So we don't need
 * any operations on the root directory. However, we need a non-trivial
 * d_name - pipe: will go nicely and kill the special-casing in procfs.
 */

static int pipefs_init_fs_context(struct fs_context *fc)
{
	struct pseudo_fs_context *ctx = init_pseudo(fc, PIPEFS_MAGIC);
	if (!ctx)
		return -ENOMEM;
	ctx->ops = &pipefs_ops;
	ctx->dops = &pipefs_dentry_operations;
	return 0;
}

static struct file_system_type pipe_fs_type = {
	.name		= "pipefs",
	.init_fs_context = pipefs_init_fs_context,
	.kill_sb	= kill_anon_super,
};

#ifdef CONFIG_SYSCTL

static ulong round_pipe_size_ul(ulong size)
{
	return round_pipe_size(size);
}

static int u2k_pipe_maxsz(const ulong *u_ptr, uint *k_ptr)
{
	return proc_uint_u2k_conv_uop(u_ptr, k_ptr, round_pipe_size_ul);
}

static int do_proc_uint_conv_pipe_maxsz(bool *negp, ulong *u_ptr, uint *k_ptr,
					int dir, const struct ctl_table *table)
{
	return proc_uint_conv(u_ptr, k_ptr, dir, table, true,
			      u2k_pipe_maxsz,
			      proc_uint_k2u_conv);
}

static int proc_dopipe_max_size(const struct ctl_table *table, int write,
				void *buffer, size_t *lenp, loff_t *ppos)
{
	return proc_douintvec_conv(table, write, buffer, lenp, ppos,
				   do_proc_uint_conv_pipe_maxsz);
}

static const struct ctl_table fs_pipe_sysctls[] = {
	{
		.procname	= "pipe-max-size",
		.data		= &pipe_max_size,
		.maxlen		= sizeof(pipe_max_size),
		.mode		= 0644,
		.proc_handler	= proc_dopipe_max_size,
		.extra1		= SYSCTL_ONE,
	},
	{
		.procname	= "pipe-user-pages-hard",
		.data		= &pipe_user_pages_hard,
		.maxlen		= sizeof(pipe_user_pages_hard),
		.mode		= 0644,
		.proc_handler	= proc_doulongvec_minmax,
	},
	{
		.procname	= "pipe-user-pages-soft",
		.data		= &pipe_user_pages_soft,
		.maxlen		= sizeof(pipe_user_pages_soft),
		.mode		= 0644,
		.proc_handler	= proc_doulongvec_minmax,
	},
};
#endif

static int __init init_pipe_fs(void)
{
	int err = register_filesystem(&pipe_fs_type);

	if (!err) {
		pipe_mnt = kern_mount(&pipe_fs_type);
		if (IS_ERR(pipe_mnt)) {
			err = PTR_ERR(pipe_mnt);
			unregister_filesystem(&pipe_fs_type);
		}
	}
#ifdef CONFIG_SYSCTL
	register_sysctl_init("fs", fs_pipe_sysctls);
#endif
	return err;
}

fs_initcall(init_pipe_fs);

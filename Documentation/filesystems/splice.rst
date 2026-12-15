================
splice and pipes
================

splice API
==========

splice is a method for moving blocks of data around inside the kernel,
without continually transferring them between the kernel and user space.

.. kernel-doc:: fs/splice.c

pipes API
=========

Pipe interfaces are all for in-kernel (builtin image) use. They are not
exported for use by modules.

.. kernel-doc:: include/linux/pipe_fs_i.h
   :internal:

.. kernel-doc:: fs/pipe.c

Pipe locking
============

pipe->lock protects the ring of a pipe, its head and tail, pipe->max_usage and
the reader and writer counts. It is a spinlock, so nothing sleeps with the pipe
lock held. Page faults, the I/O of splice() and vmsplice(), waiting in
pipe_buf_confirm() and memory allocations that may reclaim happen without it.
The ->release() of a buffer is called with the pipe lock held and must not
sleep, pipe_buf_release() checks that. A watch queue adds to its pipe with the
pipe lock held as well. The pipe lock doesn't disable interrupts, so
notifications can't be posted from interrupt context. tee() and splice()
between two pipes take the locks of both, the one of the pipe at the lower
address first.

splice() and sendfile() read from files and sockets into the private pipe of
the task. Nobody else sees that pipe, so it is never locked or claimed, and it
isn't charged to the user.

The marks that tasks leave on a pipe below are bits in pipe->flags, like
SOCK_NOSPACE in the flags of a socket. poll() and pipe_claimed() set them
without the pipe lock, so pipe->flags is only changed with atomic bitops.
pipe->wake_pending is only used with the pipe locked.

Reservations
------------

Whoever fills a pipe without the pipe lock first reserves the free slots that
it may fill with pipe_reserve(). They are taken off pipe->max_usage, which is
all that writers, poll() and pipe_writable() look at. So to everyone else they
are in use, and whatever the fill comes back with fits. pipe->reserved and
pipe->max_usage change together and only with the pipe locked, and the size of
the pipe is their sum. The owner gives the slots back with pipe_unreserve() and
calls pipe_end_reserve() under the same lock hold, whatever happened meanwhile.

A splice() from a file or a socket into a pipe reserves what the read can fill,
reads into the private pipe and moves the buffers over. If the pipe is empty and
both rings have the same size it exchanges the rings instead, with the pipe
locked like F_SETPIPE_SZ. vmsplice() links the pages with the pipe locked if all
of them are there. If one isn't it reserves a slot for each page first. A
write() takes the pages that it fills with the pipe locked from the pool of the
pipe, which it tops up before it locks the pipe. What the pool lacks it
allocates with the pipe locked, without direct reclaim. It copies into the pages
with page faults disabled and adds them once all of it is copied. If its memory
needs a page fault or such an allocation fails, it reserves the slots that the
rest needs instead and copies into pages of its own. Each of them shows up in
the pipe in one go.

A reservation leaves a slot for each task that sleeps for space, at most half of
what is free, like a newcomer at an XFS log grant head (see
xlog_grant_head_check()). A write() leaves none, so that a write that fits still
goes in whole.

F_SETPIPE_SZ doesn't shrink a pipe below what is in it and reserved. If claims
and reservations are all that is in the way it waits for them, or fails with
-EBUSY with O_NONBLOCK. It allocates the new ring with the pipe lock dropped and
then looks at the pipe again.

Who is told about space
-----------------------

With a reservation space can appear without a reader taking something out of a
full pipe: when the reservation ends, or when a reader takes something out of a
pipe that is only full because the rest is reserved. Like for a socket with
SOCK_NOSPACE only those who wait for space and those who were told that there is
none hear of it then.

Tasks that sleep for space are counted in pipe->space_waiters. Whoever finds no
space and doesn't sleep (-EAGAIN, a short count for lack of space, poll()) calls
pipe_set_nospace(). pipe_clear_nospace() looks at both with the pipe locked and
clears the marks. poll() doesn't lock the pipe. It sets the marks and looks at
the space again, and pipe_clear_nospace() looks at the marks after the space was
made, with a full barrier in between on both sides, as in tcp_poll().

Claims
------

A consumer that drops the pipe lock to write buffers out, to copy them to
memory that faults or to wait in pipe_buf_confirm(), first claims them with
pipe_claim(): the first pipe->claimed buffers from the tail. They stay in the
ring, and writers can still add to the pipe. Only the owner removes them, once
it has the pipe lock again, and then it calls pipe_unclaim().

Writers can fill the pipe again while a consumer has let go of the pipe lock.
So a read(), a vmsplice() to user memory and a splice() out of a pipe take no
more than the buffers that were in the pipe when they started to take, as with
the pipe locked for all of it. The call remembers the head of that point and
ends there, see pipe_end(). Head and tail only count up, also when the ring is
resized, so that still is the same place later. A writer can still add to the
last of those buffers if it has room, and the call takes that as well.

With the pipe lock held consumers only confirm buffers with
pipe_buf_try_confirm(), which doesn't wait. A buffer that it doesn't confirm is
claimed and confirmed with the pipe lock dropped. read() and vmsplice() to user
memory then confirm each buffer of the batch as they copy it. splice() claims
such a buffer on its own or as the first of a batch.

A splice() into /dev/fuse takes a reply as a whole or not at all.
pipe_claim_bytes() claims the buffers that hold it and gives the claim back if
the pipe holds less. The reply is written without the pipe lock and
pipe_consume_claimed() takes it out of the pipe afterwards, also if writing it
failed.

Everyone else who wants data treats a claimed tail like an empty pipe that has
writers. Blocking readers wait, non-blocking ones get -EAGAIN and poll()
reports neither EPOLLIN nor EPOLLHUP. tee() and splice() between two pipes wait
for a claim once they hold the locks of both pipes.

Whoever is turned away leaves a mark in pipe_claimed(), and pipe_unclaim()
wakes up pipe->rd_wait and sends SIGIO only if it finds it. pipe_claimed()
stores the mark and looks at the claim again, pipe_unclaim() stores the end of
the claim and looks at the mark, with a full barrier in between on both sides.
Whoever goes to sleep is on pipe->rd_wait before it looks.

A task that is woken up with the pipe locked blocks on the pipe lock right
away. So pipe_unclaim(), pipe_unreserve() and pipe_end_reserve() record their
wakeups in pipe->wake_pending and they are performed once the pipe is unlocked.
The readers aren't woken up if the tail is claimed again by then: their wait
isn't over, and the mark is set again for the next pipe_unclaim().

Handoff
-------

A consumer whose write fails and that tries again at once would claim the tail
anew each time before a waiter that it woke gets to look. So whoever sleeps
because of a claim waits in FIFO order: it puts a wait entry on pipe->rd_wait
that stays there until it has the tail or gives up. When a claim ends and the
tail isn't claimed again by the time the pipe is unlocked, the first waiter is
woken up for what is left: its wait entry is marked with WQ_FLAG_WOKEN and only
that task is woken up, with wake_up_process(). The tail is free and the waiter
has to come and take it. A task that is running may take it first: a tail that
always goes from one sleeping task to the next turns everyone away who comes
while it is on its way and puts them to sleep as well, see commit 5ef64cc8987a
("mm: allow a controlled amount of unfairness in the page lock").

A waiter that finds the tail claimed again stays where it is. When that claim
ends its wait entry still has the mark: it has lost the tail once, and now the
tail is handed off to it. The entry is marked with WQ_FLAG_DONE as well and
taken off the queue, like the page lock does it in wake_page_function(), and
pipe->claimed is PIPE_CLAIM_HANDOFF, a claim for everyone else, until that task
has picked it up under the pipe lock. A waiter that got the tail either way
tells the next one when it unlocks the pipe, like the end of a claim does. If
nobody waits or nothing is left everyone who was turned away is woken up.

So those who sleep behind a claim are woken up in the order in which they came,
and a waiter that was woken up loses the tail to one more claim at most, like a
waiter of the pipe lock did. That only holds while there is data left: when a
claim leaves the pipe empty nothing is kept for anyone and the waiters race for
what is written next, like readers of an empty pipe always have. Someone who
stops waiting for a signal takes its entry off the wait queue and, if it was
woken up for the tail or got it handed off in the meantime, tells the next
waiter.

Only those who sleep are queued. A reader that doesn't block gets -EAGAIN while
the tail is claimed. So a read with O_NONBLOCK or RWF_NOWAIT can lose every
round to a consumer that fails and tries again at once, where it slept on the
pipe lock and got it in order. Non-blocking callers have no queueing guarantee
in the kernel's locks and message queues (mqueue, msg, tty, rwsem/spinlock
trylock) either. io_uring adds its own bounded fallback: unless the file is
O_NONBLOCK or the read is RWF_NOWAIT it retries a read from poll at most
APOLL_MAX_RETRY times and then hands it to a worker, where it blocks and is
queued.

Page faults
-----------

read() and write() copy with the pipe locked and page faults disabled. If a
page of user memory isn't mapped that copy comes up short. The call then goes
on without the pipe lock, a read() with a claim and a write() with a
reservation, and the page fault is taken there.

So the first time a page is touched it faults once for nothing on top. Memory
that is used again pays that once per page.

A caller that brings new memory with every call would pay it every time. So
each side of a pipe counts the consecutive calls whose copy with the pipe
locked came up short, see struct pipe_miss. After two of them the next call
copies without the pipe lock right away. Nothing says when the memory is there
again, so the call after that tries with the pipe locked. Each time that comes
up short again twice as many calls don't try, up to 64. A copy that goes
through ends all of it. Kernel memory needs no page fault, so a copy to or from
it doesn't count and isn't skipped.

A call can pay it more than once. A copy that gets through what is mapped and
then comes to a page that isn't comes up short twice, as the copy is tried once
more for the rest. A write() that waited for space copies with the pipe locked
again. And a big write() that faults late copies the pages again that it had
added under that lock hold, so that a write that fits still goes in whole.

What one lock hold does
-----------------------

The pipe lock is held with preemption disabled. So what is done under one lock
hold is bounded, however big the pipe is:

- It copies PIPE_HOLD_BYTES at most. That is 64 KiB on every page size, what a
  pipe of the default size holds with 4 KiB pages. A read() or a vmsplice() to
  user memory that has copied that much claims what is behind it and copies it
  without the pipe lock, as after a page fault. A write() that has room for more
  reserves it and copies without the pipe lock, as after a page fault.
- A reservation takes PIPE_HOLD_BUFS slots at most, which is what the biggest
  pipe of an unprivileged user has. So a write() that fits goes in whole if it
  has no more pages than that. A bigger one is added to a bigger pipe in pieces
  of that size.
- tee() and splice() between two pipes return after PIPE_HOLD_BUFS pages and a
  splice() to a file writes that many buffers at once.
- A splice() out of a pipe releases PIPE_HOLD_RELEASE buffers per lock hold.
  One that feeds the buffers one by one looks at the pipe again after that like
  after a wait. One that wrote a batch to a file or a reply into /dev/fuse
  keeps the rest of it claimed meanwhile.
- A splice() into /dev/fuse claims a reply PIPE_HOLD_BUFS buffers at a time.

FIONREAD and F_SETPIPE_SZ walk or copy the whole ring under one lock hold.

Dropping the pipe lock in the middle
------------------------------------

Nobody lets go of the pipe lock while it owes someone a wakeup. Whoever drops
it in the middle of a read or a write, to sleep, for a page fault, for I/O or
to allocate, pays first:

- the other side, for what it did since it took the lock. A consumer that made
  space wakes up the writers, a writer that added to a pipe that was empty when
  it took the lock wakes up the readers.
- the next waiter of its own side, if it was woken up exclusively and leaves
  behind what that was for: space, or data that nobody has claimed.

Signals
-------

A read() that waits on an empty pipe fails with -ERESTARTSYS on a signal. If
the pipe has data the read looks again under the pipe lock and, if the tail is
claimed, returns -ERESTARTNOINTR, so the call is restarted after the handler.
tee() and splice() between two pipes, F_SETPIPE_SZ and splice() into /dev/fuse
are restarted the same way when a signal ends their wait for a claim or a
reservation. aio and io_uring can't restart a call and complete it with -EINTR.

splice() and vmsplice() out of a pipe look for a signal before they look at
the data and return -ERESTARTSYS.

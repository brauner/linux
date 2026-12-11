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
pipe_buf_confirm(), memory allocations that may reclaim and a ->release() that
may sleep happen without it. A watch queue adds to its pipe with the pipe lock
held as well. The pipe lock doesn't disable interrupts, so notifications can't
be posted from interrupt context. tee() and splice() between two pipes take the
locks of both, the one of the pipe at the lower address first.

splice() and sendfile() read from files and sockets into the private pipe of
the task. Nobody else sees that pipe, so it is never locked or claimed, and it
isn't charged to the user.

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
reads into the private pipe and moves the buffers over. vmsplice() links the
pages that are there with the pipe locked. If a page isn't there or the call
has room for more than 16 pages it reserves a slot for each page first. A
write() whose memory needs a page fault takes back what it added under the
current lock hold, reserves the room that the rest needs and copies into new
pages. With the pipe lock held a write() only allocates without direct reclaim,
and one whose allocation fails does the same. Each of them shows up in the pipe
in one go.

A reservation leaves a slot for each task that sleeps for room, at most half of
what is free, like a newcomer at an XFS log grant head (see
xlog_grant_head_check()). A write() leaves none, so that a write that fits
still goes in whole.

F_SETPIPE_SZ doesn't shrink a pipe below what is in it and reserved. If claims
and reservations are all that is in the way it waits for them, or fails with
-EBUSY with O_NONBLOCK. It allocates the new ring with the pipe lock dropped and
then looks at the pipe again.

Who is told about room
----------------------

With a reservation room can appear without a reader taking something out of a
full pipe: when the reservation ends, or when a reader takes something out of a
pipe that is only full because the rest is reserved. Like for a socket with
SOCK_NOSPACE only those who wait for room and those who were told that there is
none hear of it then.

Tasks that sleep for room are counted in pipe->room_waiters. Whoever is refused
room and doesn't sleep (-EAGAIN, a short count for lack of room, poll()) calls
pipe_set_nospace(). pipe_check_space() looks at both with the pipe locked and
clears the marks. poll() doesn't lock the pipe. It sets the marks and looks at
the room again, and pipe_check_space() looks at the marks after the room was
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

A buffer whose ->release() may sleep is taken out of the pipe and released with
the pipe lock dropped. read() and vmsplice() to user memory then take no more
than what was in the pipe, as after a page fault. The buffers behind it aren't
claimed then unless the consumer claimed them as a batch, so it checks whether
the tail has been claimed before it takes the next one.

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
away. So pipe_unclaim() and pipe_unreserve() record their wakeups in
pipe->wake_pending and they are performed once the pipe is unlocked. The
readers aren't woken up if the tail is claimed again by then: their wait isn't
over, and the mark is set again for the next pipe_unclaim().

Turns
-----

A consumer whose write fails and that tries again at once would claim the tail
anew each time before a waiter that it woke gets to look. So whoever sleeps
because of a claim sleeps in line: it puts a wait entry on pipe->rd_wait that
stays there until it has the tail or gives up. When a claim ends and the tail
isn't claimed again by the time the pipe is unlocked, what is left is kept for
the first in line: its wait entry is marked with WQ_FLAG_DONE and taken off the
queue, like the page lock does it in wake_page_function(), and pipe->claimed is
PIPE_CLAIM_HANDOFF, a claim for everyone else. Only that task is woken up for
that, with wake_up_process(). It ends its turn under the pipe lock, and when it
unlocks the pipe what it left goes to the next in line. If nobody is in line or
nothing is left everyone who was turned away is woken up.

So those who sleep behind a claim get the tail in the order in which they came,
as they got the pipe lock. Someone who leaves the line for a signal takes its
entry off the wait queue and, if the tail was kept for it in the meantime, ends
its turn so that the next in line gets it.

Only those who sleep get in line. A reader that doesn't block gets -EAGAIN
while the tail is claimed. So a read with O_NONBLOCK or RWF_NOWAIT can lose
every round to a consumer that fails and tries again at once, where on the pipe
lock it slept and got its turn. Non-blocking callers have no queueing guarantee
in the kernel's locks and message queues (mqueue, msg, tty, rwsem/spinlock
trylock) either. io_uring adds its own bounded fallback: unless the file is
O_NONBLOCK or the read is RWF_NOWAIT it retries a read from poll at most
APOLL_MAX_RETRY times and then hands it to a worker, where it blocks and gets
in line.

What one lock hold does
-----------------------

The pipe lock is held with preemption disabled. So what is done under one lock
hold is bounded, however big the pipe is:

- It copies PIPE_HOLD_BYTES at most, which is what a pipe of the default size
  holds. A read() or a vmsplice() to user memory that has copied that much
  claims what is behind it and copies it without the pipe lock, as after a
  page fault. A write() that has room for more reserves it and copies without
  the pipe lock, as after a page fault.
- A reservation takes PIPE_HOLD_BUFS slots at most, which is what the biggest
  pipe of an unprivileged user has. So a write() that fits goes in whole if it
  has no more pages than that. A bigger one is added to a bigger pipe in pieces
  of that size.
- tee() and splice() between two pipes return after PIPE_HOLD_BUFS pages and a
  splice() to a file writes that many buffers at once.
- A splice() out of a pipe lets go of the pipe lock after PIPE_HOLD_RELEASE
  buffers and looks at the pipe again like after a wait.

FIONREAD and F_SETPIPE_SZ walk or copy the whole ring under one lock hold.

Dropping the pipe lock in the middle
------------------------------------

Nobody lets go of the pipe lock while it owes someone a wakeup. Whoever drops
it in the middle of a read or a write, to sleep, for a page fault, for I/O, to
allocate or to release a buffer, pays first:

- the other side, for what it did since it took the lock. A consumer that made
  room wakes up the writers, a writer that added to a pipe that was empty when
  it took the lock wakes up the readers.
- the next waiter of its own side, if it was woken up exclusively and leaves
  behind what that was for: room, or data that nobody has claimed.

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

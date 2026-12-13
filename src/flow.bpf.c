#include "loop.h"

/* fixed layout shared with splice.rs */
struct lane {
	__u64 bytes, completions;
	__s32 input, output, reader, writer;
	__u32 window, buffered, pending;
	__s32 error;
	__u32 polling, read_waits, write_waits, eof, done;
};

struct batch {
	struct lane branches[2];
	__u32 cancel;
};

#define SLOTS 1024
struct scheduler {
	struct batch slots[SLOTS];
	__u32 start[SLOTS], done[SLOTS];
	__u32 queued, completed, goal;
	__s32 fatal;
	struct control control;
} pool;

enum { CANCEL = 2 };

/* keep this map store separate from writes to iou_loop_params. merging
 * the two return paths gives one BPF store incompatible pointer types. */
static __noinline int fatal(int error)
{
	pool.fatal = error;
	return IOU_LOOP_STOP;
}

static __always_inline int ready(struct lane *p)
{
	return !p->pending && !p->done;
}

static __always_inline int failed(struct batch *job)
{
	return job->branches[0].error || job->branches[1].error;
}

/* charge the relay once even when both outputs are waiting. */
static __always_inline int blocked(struct batch *job)
{
	struct lane *a = &job->branches[0], *b = &job->branches[1];
	return !failed(job) && ((a->buffered && a->polling) ||
				(b->buffered && b->polling));
}

static __always_inline void complete_op(struct lane *p, int n)
{
	p->completions++;
	/* retain the pipe cursor while a socket is backpressured */
	if (n == -EAGAIN && !p->eof && !p->polling) {
		p->polling = 1;
		if (p->buffered)
			p->write_waits++;
		else
			p->read_waits++;
	} else if (n < 0) {
		p->error = n;
	} else if (p->polling) {
		p->polling = 0;
	} else if (p->eof) {
		p->done = 1;
	} else if (p->buffered) {
		/* zero output cannot drain the private pipe */
		if (!n)
			p->error = -EIO;
		p->bytes += n;
		p->buffered -= n;
	} else if (!n) {
		p->eof = 1;
	} else {
		if (n == p->window && p->window < 65536)
			p->window *= 2;
		else if (n < p->window / 2 && p->window > 4096)
			p->window /= 2;
		p->buffered = n;
	}
}

static __always_inline void prepare(struct lane *p, struct io_uring_sqe *sqe)
{
	*sqe = (struct io_uring_sqe){ .fd = p->output };
	if (p->eof) {
		sqe->opcode = IORING_OP_SHUTDOWN;
		sqe->len = 1; /* SHUT_WR */
	} else if (p->polling) {
		sqe->opcode = IORING_OP_POLL_ADD;
		sqe->fd = p->buffered ? p->output : p->input;
		sqe->poll_events = p->buffered ? POLLOUT : POLLIN;
	} else {
		sqe->opcode = IORING_OP_SPLICE;
		sqe->splice_fd_in = p->buffered ? p->reader : p->input;
		sqe->fd = p->buffered ? p->output : p->writer;
		sqe->splice_off_in = -1;
		sqe->off = -1;
		sqe->len = p->buffered ? p->buffered : p->window;
	}
}

SEC("struct_ops.s/step")
int BPF_PROG(step, struct iou_ctx *ring, struct iou_loop_params *wait)
{
	void *base = bpf_io_uring_get_region(ring, IOU_REGION_CQ,
		cq.cqes + (cq.mask + 1) * sizeof(struct io_uring_cqe));
	struct io_uring_sqe *sqe = (void *)bpf_io_uring_get_region(
		ring, IOU_REGION_SQ, sizeof(*sqe));

	/* region sizes belong to this ring's setup, never guess offsets */
	if (!base || !sqe)
		return fatal(-EFAULT);

	__u32 *head = base + cq.head, *tail = base + cq.tail;
	struct io_uring_cqe *entries = base + cq.cqes;
	struct io_uring_cqe *event = !pool.queued && *head != *tail ? &entries[*head & cq.mask] : 0;
	int action = control_step(&pool.control, ring, sqe, event, head, wait);

	if (action == IOU_LOOP_STOP)
		return stopped(&pool.control, head, tail);
	if (action != -1)
		return action < 0 ? fatal(action) : action;

	__u32 queued = pool.queued, slot, lane = 0;
	int n = 0, completion = !queued;

	/* seed each admission before servicing CQEs. a new session needs
	 * at most two turns before both branches can progress on their own. */
	if (queued) {
		/* bound the index from the writable map */
		if (queued > SLOTS)
			return fatal(-EOVERFLOW);
		slot = pool.start[--queued];
		pool.queued = queued;
	} else if (*head != *tail) {
		struct io_uring_cqe *cqe = &entries[*head & cq.mask];
		__u64 tag = cqe->user_data;

		/* reject unrelated tags before routing a completion */
		if (tag >= SLOTS * 4 || (tag & 3) > CANCEL)
			return fatal(-EPROTO);
		slot = tag >> 2;
		lane = tag & 3;
		n = cqe->res;
		++*head;
	} else {
		/* task work may wake the loop before publishing any CQEs */
		wait->cq_wait_idx = *head + 1;
		return IOU_LOOP_CONTINUE;
	}

	/* the admission stack lives in a userspace-writable BPF map */
	if (slot >= SLOTS)
		return fatal(-EPROTO);
	struct batch *job = &pool.slots[slot];
	struct lane *a = &job->branches[0], *b = &job->branches[1];
	__u64 key = (__u64)slot << 2;

	if (completion) {
		/* a readiness poll reuses the splice tag and can return positive bits. */
		struct lane *pending = lane ? b : a;
		int before = blocked(job);
		consumed(&pool.control, lane != CANCEL && !failed(job) && n > 0 && !pending->polling &&
			 !pending->eof);
		if (lane == CANCEL) {
			job->cancel = 2;
		} else {
			struct lane *p = lane ? b : a;

			p->pending = 0;
			if (!failed(job))
				complete_op(p, n);
		}
		if (pool.control.budget)
			pool.control.probe.stalled += blocked(job) - before;
	}

	int submit = 0;
	if (failed(job)) {
		/* a sibling poll may never wake. drain both cancellation and
		 * target completions before returning the ring to Rust. */
		if (!job->cancel && (a->pending || b->pending)) {
			*sqe = (struct io_uring_sqe) {
				.opcode = IORING_OP_ASYNC_CANCEL,
				.fd = -1,
				.addr = key | (b->pending ? 1 : 0),
				.user_data = key | CANCEL,
			};
			job->cancel = 1;
			submit = 1;
		}
	} else if (ready(a) || ready(b)) {
		__u32 id = !ready(a);
		struct lane *p = id ? b : a;

		prepare(p, sqe);
		p->pending = submit = 1;
		sqe->user_data = key | id;
	}

	if (submit) {
		int ret = bpf_io_uring_submit_sqes(ring, 1);

		/* waiting for an unaccepted SQE would stall both branches */
		if (ret != 1)
			return fatal(ret < 0 ? ret : -EIO);
	}

	if (!failed(job) && (ready(a) || ready(b))) {
		/* a fresh sibling needs another turn */
		pool.start[queued] = slot;
		pool.queued = ++queued;
	} else if (!a->pending && !b->pending && job->cancel != 1) {
		__u32 done = pool.completed;

		/* completion slots cannot be overwritten until Rust reaps them */
		if (done >= SLOTS)
			return fatal(-EOVERFLOW);
		pool.done[done] = slot;
		pool.completed = ++done;
		if (done == pool.goal)
			return stopped(&pool.control, head, tail);
	}
	wait->cq_wait_idx = *head + !queued;
	return IOU_LOOP_CONTINUE;
}

SEC(".struct_ops.link")
struct io_uring_bpf_ops ops = {
	.loop_step = (void *)step,
};

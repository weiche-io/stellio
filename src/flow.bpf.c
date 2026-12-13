#include <linux/errno.h>
#include <linux/io_uring.h>
#include <linux/poll.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* the sleepable io_uring struct_ops ABI in linux 7.3 */
struct iou_ctx {};
struct iou_loop_params { __u32 cq_wait_idx; };
struct io_uring_bpf_ops {
	int (*loop_step)(struct iou_ctx *, struct iou_loop_params *);
	__u32 ring_fd;
};
enum { IOU_REGION_CQ = 1, IOU_REGION_SQ = 2 };
enum { IOU_LOOP_CONTINUE, IOU_LOOP_STOP };

extern __u8 *bpf_io_uring_get_region(struct iou_ctx *, __u32, unsigned long) __ksym;
extern int bpf_io_uring_submit_sqes(struct iou_ctx *, __u32) __ksym;

/* filled from io_uring_setup before verification */
const volatile struct layout {
	__u32 head, tail, cqes, mask;
} cq;

/* the instruction and program layouts mirror plan.rs */
#define CAPACITY 16
struct instruction {
	__u64 limit, result;
	__u32 code;
	__s32 input, fd;
	__u32 eof;
};

struct program {
	struct instruction steps[CAPACITY];
	__u64 completions;
	__u32 len, pc;
	__s32 reader, writer;
	__u32 window, buffered, grows, shrinks, pending;
	__s32 error;
	__u32 polling, read_waits, write_waits, reserved;
};

struct batch {
	struct program branches[2];
	__u32 cancel, reserved;
};

#define SLOTS 1024
struct scheduler {
	struct batch slots[SLOTS];
	__u32 start[SLOTS], done[SLOTS];
	__u32 queued, completed, goal;
	__s32 fatal;
} pool;

enum { CANCEL = 2 };

/* keep this map store separate from writes to iou_loop_params. merging
 * the two return paths gives one BPF store incompatible pointer types. */
static __noinline int fatal(int error)
{
	pool.fatal = error;
	return IOU_LOOP_STOP;
}

static __always_inline int ready(struct program *p)
{
	return !p->pending && p->pc < p->len;
}

static __always_inline int failed(struct batch *job)
{
	return job->branches[0].error || job->branches[1].error;
}

static __always_inline __u32 demand(struct program *p, struct instruction *op)
{
	__u64 left = op->limit - op->result;

	return left < p->window ? left : p->window;
}

static __always_inline void tune(struct program *p, struct instruction *op, __u32 n)
{
	/* a truncated final request says nothing about supply */
	if (n == p->window && p->window < 65536) {
		p->window *= 2;
		p->grows++;
	} else if (n < demand(p, op) / 2 && p->window > 4096) {
		p->window /= 2;
		p->shrinks++;
	}
}

static __always_inline void complete_op(struct program *p, int n)
{
	__u32 pc = p->pc;

	/* bound every dynamic instruction lookup in the writable map */
	if (pc >= CAPACITY) {
		p->error = -E2BIG;
		return;
	}
	struct instruction *op = &p->steps[pc];

	p->completions++;
	/* retain the pipe cursor while a socket is backpressured */
	if (n == -EAGAIN && op->code == IORING_OP_SPLICE && !p->polling) {
		p->polling = 1;
		if (p->buffered)
			p->write_waits++;
		else
			p->read_waits++;
	} else if (n < 0) {
		p->error = n;
	} else if (p->polling) {
		p->polling = 0;
	} else if (op->code != IORING_OP_SPLICE) {
		op->result = n;
		p->pc++;
	} else if (p->buffered) {
		/* zero output cannot drain the private pipe */
		if (!n)
			p->error = -EIO;
		op->result += n;
		p->buffered -= n;
	} else if (!n) {
		op->eof = 1;
		p->pc++;
	} else {
		tune(p, op, n);
		p->buffered = n;
	}
}

static __always_inline int prepare(struct program *p, struct io_uring_sqe *sqe)
{
	__u32 pc = p->pc;

	/* the map may change between callbacks. recheck before indexing */
	if (pc >= CAPACITY)
		return -E2BIG;
	struct instruction *op = &p->steps[pc];

	*sqe = (struct io_uring_sqe){ .fd = op->fd };
	switch (op->code) {
	case IORING_OP_SPLICE:
		if (op->result == op->limit) {
			p->pc++;
			return 0;
		}
		if (p->polling) {
			sqe->opcode = IORING_OP_POLL_ADD;
			sqe->fd = p->buffered ? op->fd : op->input;
			sqe->poll_events = p->buffered ? POLLOUT : POLLIN;
			break;
		}
		sqe->opcode = IORING_OP_SPLICE;
		sqe->splice_fd_in = p->buffered ? p->reader : op->input;
		sqe->fd = p->buffered ? op->fd : p->writer;
		sqe->splice_off_in = -1;
		sqe->off = -1;
		sqe->len = p->buffered ? p->buffered : demand(p, op);
		break;
	case IORING_OP_POLL_ADD:
		sqe->opcode = IORING_OP_POLL_ADD;
		sqe->poll_events = op->input;
		break;
	case IORING_OP_FSYNC:
		sqe->opcode = IORING_OP_FSYNC;
		break;
	case IORING_OP_SHUTDOWN:
		sqe->opcode = IORING_OP_SHUTDOWN;
		sqe->len = 1; /* SHUT_WR */
		break;
	default:
		return -EINVAL;
	}
	return 1;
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
	struct program *a = &job->branches[0], *b = &job->branches[1];
	__u64 key = (__u64)slot << 2;

	if (completion) {
		if (lane == CANCEL) {
			job->cancel = 2;
		} else {
			struct program *p = lane ? b : a;

			p->pending = 0;
			if (!failed(job))
				complete_op(p, n);
		}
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
		struct program *p = id ? b : a;

		submit = prepare(p, sqe);
		if (submit < 0)
			return fatal(submit);
		p->pending = submit;
		sqe->user_data = key | id;
	}

	if (submit) {
		int ret = bpf_io_uring_submit_sqes(ring, 1);

		/* waiting for an unaccepted SQE would stall both branches */
		if (ret != 1)
			return fatal(ret < 0 ? ret : -EIO);
	}

	if (!failed(job) && (ready(a) || ready(b))) {
		/* a zero-length copy or a fresh sibling needs another turn */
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
			return IOU_LOOP_STOP;
	}
	wait->cq_wait_idx = *head + !queued;
	return IOU_LOOP_CONTINUE;
}

SEC(".struct_ops.link")
struct io_uring_bpf_ops ops = {
	.loop_step = (void *)step,
};

#include "loop.h"

/* a full direct read earns a private burst window if one is free.
 * the lane owns it until Rust reaps the transfer, including cancellations. */
#define SLOTS 1024
#define WINDOWS 256
#define DIRECT 4096
#define COUNT 8
#define SIZE 16384
#define STRIDE 4096
#define MASK (COUNT - 1)
enum { RX, TX, FIN, CANCEL = 8 };

struct window {
	__u64 data;
	__u32 group, cursor;
};

struct lane {
	struct window window;
	__u64 bytes, received, recycled, shots, starved, short_sends;
	__u32 lengths[COUNT], offset;
	__s32 from, to;
	__u32 receiving, writing, eof, done;
};

struct transfer {
	struct lane lanes[2];
	__u64 completions;
	__s32 error;
	__u32 live, cancelling;
};

struct scheduler {
	struct transfer slots[SLOTS];
	__u32 start[SLOTS], done[SLOTS];
	__u32 queued, completed, goal;
	__s32 fatal;
	struct control control;
	struct window free[WINDOWS];
	__u32 count;
} pool;

/* keep error stores distinct from the loop parameter write */
static __noinline int fatal(int error)
{
	pool.fatal = error;
	return IOU_LOOP_STOP;
}

/* after ENOBUFS, wait for the last send to release its buffer. */
static __always_inline int blocked(struct lane *p)
{
	__u64 n = p->received - p->recycled;
	return n >= COUNT || (!p->receiving && !p->eof && n > 0);
}

static __always_inline void receive(struct io_uring_sqe *sqe, struct lane *p, __u32 group)
{
	__u32 key = (group >> 1) * 16 + (group & 1) * 4;

	*sqe = (struct io_uring_sqe) {
		.opcode = IORING_OP_RECV,
		.fd = p->from,
		.user_data = key + RX,
	};
	if (p->window.group) {
		sqe->flags = IOSQE_BUFFER_SELECT;
		sqe->ioprio = IORING_RECV_MULTISHOT;
		sqe->buf_group = p->window.group - 1;
	} else {
		sqe->addr = p->window.data;
		sqe->len = DIRECT;
	}
	p->receiving = 1;
	p->shots++;
}

static __always_inline int complete(struct lane *p, __u32 op, int n,
				    __u32 flags, volatile __u16 *tail)
{
	if (op == RX) {
		/* a terminal CQE can still contain data. only MORE promises
		 * another completion from this particular request. */
		if (n == -ENOBUFS && p->window.group) {
			p->starved++;
			return 0;
		}
		if (n < 0)
			return n;
		if (!n) {
			p->eof = 1;
			return 0;
		}
		__u64 queued = p->received - p->recycled;

		/* the logical FIFO starts at zero, the leased ring at its old head */
		if (p->window.group) {
			__u32 bid = (p->window.cursor + queued) & MASK;

			if (!(flags & IORING_CQE_F_BUFFER) || (flags >> 16) != bid ||
			    queued >= COUNT || n > SIZE)
				return -EPROTO;
		} else if (queued || n > DIRECT || (flags & (IORING_CQE_F_BUFFER | IORING_CQE_F_MORE))) {
			return -EPROTO;
		}
		p->lengths[p->received & MASK] = n;
		p->received++;
	} else if (n < 0) {
		return n;
	} else if (op == TX) {
		__u32 len = p->lengths[p->recycled & MASK];

		/* a stalled or oversized send cannot advance the FIFO */
		if (!n || p->offset > len || n > len - p->offset)
			return -EIO;
		p->offset += n;
		p->bytes += n;
		if (p->offset < len) {
			p->short_sends++;
		} else {
			p->offset = 0;
			p->recycled++;
			if (p->window.group) {
				/* only the final send releases this descriptor */
				*tail = (__u16)(COUNT + ++p->window.cursor);
			} else if (len == DIRECT) {
				__u32 free = pool.count;

				/* the writable stack must stay inside the scheduler map */
				if (free && free <= WINDOWS) {
					p->window = pool.free[free - 1];
					pool.count = free - 1;
				}
			}
		}
	} else {
		p->done = 1;
	}
	return 0;
}

static __always_inline int advance(struct io_uring_sqe *sqe, struct lane *p,
				   __u32 group)
{
	__u32 key = (group >> 1) * 16 + (group & 1) * 4;

	if (!p->writing && p->received != p->recycled) {
		__u32 bid = p->window.cursor & MASK;

		*sqe = (struct io_uring_sqe) {
			.opcode = IORING_OP_SEND,
			.fd = p->to,
			.addr = p->window.data + bid * SIZE + p->offset,
			.len = p->lengths[p->recycled & MASK] - p->offset,
			.user_data = key + TX,
		};
		p->writing = 1;
		return 1;
	}
	/* a fresh receive or FIN must wait until the send queue drains */
	if (p->receiving || p->done || p->writing)
		return 0;
	if (!p->eof) {
		receive(sqe, p, group);
	} else {
		*sqe = (struct io_uring_sqe) {
			.opcode = IORING_OP_SHUTDOWN,
			.fd = p->to,
			.len = 1, /* SHUT_WR */
			.user_data = key + FIN,
		};
		p->writing = 1;
	}
	return 1;
}

/* cancel by tag, including both directions. a CQE already on the CQ
 * races cancellation and must still be consumed before recycling the slot. */
static __always_inline void cancel(struct io_uring_sqe *sq, __u32 key)
{
#pragma unroll
	for (int i = 0; i < 4; i++)
		sq[i] = (struct io_uring_sqe) {
			.opcode = IORING_OP_ASYNC_CANCEL,
			.fd = -1,
			.addr = key + (i / 2) * 4 + (i % 2),
			.user_data = key + CANCEL + i,
		};
}

SEC("struct_ops.s/step")
int BPF_PROG(step, struct iou_ctx *ring, struct iou_loop_params *wait)
{
	void *base = bpf_io_uring_get_region(ring, IOU_REGION_CQ,
		cq.cqes + (cq.mask + 1) * sizeof(struct io_uring_cqe));
	struct io_uring_sqe *sq = (void *)bpf_io_uring_get_region(
		ring, IOU_REGION_SQ, 4 * sizeof(*sq));
	void *groups = bpf_io_uring_get_region(ring, IOU_REGION_MEM, cq.groups * STRIDE);

	/* all three mappings must cover the advertised layout */
	if (!base || !sq || !groups)
		return fatal(-EFAULT);

	__u32 *head = base + cq.head, *tail = base + cq.tail;
	struct io_uring_cqe *entries = base + cq.cqes;
	struct io_uring_cqe *event = !pool.queued && *head != *tail ? &entries[*head & cq.mask] : 0;
	int action = control_step(&pool.control, ring, sq, event, head, wait);

	if (action == IOU_LOOP_STOP)
		return stopped(&pool.control, head, tail);
	if (action != -1)
		return action < 0 ? fatal(action) : action;

	__u32 queued = pool.queued;
	int submit = 0;

	if (queued) {
		/* admissions come from a writable map. bound both lookups. */
		if (queued > SLOTS)
			return fatal(-EOVERFLOW);
		__u32 slot = pool.start[--queued];
		if (slot >= SLOTS || slot >= cq.slots)
			return fatal(-EPROTO);
		pool.queued = queued;
		struct transfer *t = &pool.slots[slot];

		t->live = 1;
		receive(sq, &t->lanes[0], slot * 2);
		receive(sq + 1, &t->lanes[1], slot * 2 + 1);
		submit = 2;
	} else if (*head != *tail) {
		struct io_uring_cqe event = entries[*head & cq.mask];
		__u64 tag = event.user_data;
		__u32 slot = tag >> 4, op = tag & 15;

		/* exclude out-of-pool tags before indexing the slot or PBUF */
		if (tag >= SLOTS * 16 || slot >= cq.slots || op >= CANCEL + 4)
			return fatal(-EPROTO);
		struct transfer *t = &pool.slots[slot];
		struct lane *a = &t->lanes[0], *b = &t->lanes[1];

		if (!t->live)
			return fatal(-EPROTO);
		++*head;
		t->completions++;
		int payload = 0;
		if (op >= CANCEL) {
			/* a racing completion can have finished or already be running */
			if (!t->cancelling || (event.res < 0 && event.res != -ENOENT &&
					       event.res != -EALREADY))
				return fatal(-EPROTO);
			t->cancelling--;
		} else {
			__u32 id = (op >> 2) & 1, group = slot * 2 + id;
			struct lane *p = &t->lanes[id];
			/* direct sends never publish a tail. keep the pointer in
			 * bounds for both kinds of lanes and uneven workers. */
			__u32 index = p->window.group ? p->window.group - 1 : 0;
			__u64 offset = (__u64)index * STRIDE;

			barrier_var(offset);
			if (offset > (cq.groups - 1) * STRIDE)
				return fatal(-EPROTO);
			struct io_uring_buf_ring *br = groups + offset;

			op &= 3;
			/* unrelated completions must never release a buffer */
			if (op > FIN)
				return fatal(-EPROTO);
			int before = blocked(a) || blocked(b);
			if (op == RX)
				p->receiving = !!(event.flags & IORING_CQE_F_MORE);
			else
				p->writing = 0;
			if (!t->error) {
				int err = complete(p, op, event.res, event.flags, &br->tail);

				if (err) {
					t->error = err;
					t->cancelling = 4;
					cancel(sq, slot * 16);
					submit = 4;
				} else {
					payload = op <= TX && event.res > 0;
					submit = advance(sq, p, group);
				}
				if (pool.control.budget) {
					int after = !t->error && (blocked(a) || blocked(b));
					pool.control.probe.stalled += after - before;
				}
			}
		}
		consumed(&pool.control, payload);
		if (!t->cancelling && !a->receiving && !a->writing &&
		    !b->receiving && !b->writing) {
			__u32 done = pool.completed;

			/* Rust reaps completed slots before the next admission */
			if (done >= SLOTS)
				return fatal(-EOVERFLOW);
			t->live = 0;
			pool.done[done] = slot;
			pool.completed = ++done;
			if (done == pool.goal)
				return stopped(&pool.control, head, tail);
		}
	}

	if (submit) {
		int ret = bpf_io_uring_submit_sqes(ring, submit);

		/* an unaccepted SQE would leave a phantom in-flight request */
		if (ret != submit)
			return fatal(ret < 0 ? ret : -EIO);
	}
	wait->cq_wait_idx = *head + !queued;
	return IOU_LOOP_CONTINUE;
}

SEC(".struct_ops.link")
struct io_uring_bpf_ops ops = { .loop_step = (void *)step };

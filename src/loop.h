#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/io_uring.h>
#include <linux/poll.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

/* the sleepable io_uring struct_ops ABI in linux 7.3 */
struct iou_ctx {};
struct iou_loop_params { __u32 cq_wait_idx; };
struct io_uring_bpf_ops {
	int (*loop_step)(struct iou_ctx *, struct iou_loop_params *);
	__u32 ring_fd;
};
enum { IOU_REGION_MEM = 0, IOU_REGION_CQ = 1, IOU_REGION_SQ = 2 };
enum { IOU_LOOP_CONTINUE, IOU_LOOP_STOP };

extern __u8 *bpf_io_uring_get_region(struct iou_ctx *, __u32, unsigned long) __ksym;
extern int bpf_io_uring_submit_sqes(struct iou_ctx *, __u32) __ksym;

/* filled from io_uring_setup before verification */
const volatile struct layout {
	__u32 head, tail, cqes, mask, slots, groups;
} cq;

/* two one-shot polls let Rust interrupt either relay loop. tags are
 * outside both slot layouts. a zero budget preserves batch operation. */
#define CONTROL_TAG 65536
#define POLL_CANCEL (CONTROL_TAG + 2)
#define UDP_TAG (1ULL << 63)
#define POLL_BATCH 16
/* upper tag byte mirrors command.rs. Linux socket flags for the BPF target */
#define TCP_PEEK 127
#define TCP_MSG_PEEK 2
#define TCP_MSG_NOSIGNAL 0x4000

static __always_inline int payload_tag(__u64 tag)
{
	__u8 op = tag >> 56;

	return (tag & UDP_TAG) || op == IORING_OP_RECV ||
		op == IORING_OP_SEND || op == IORING_OP_SENDMSG;
}

struct interest {
	__u64 tag;
	__s32 fd;
	__u32 mask;
	__u64 msg;
};

struct event {
	__u64 tag;
	__s32 result;
	__u32 flags;
};

/* FIFO lengths observed on the last two returns to the executor. */
struct probe {
	__u32 prev, older, taken, data, carried, twice, left, stalled;
};

enum { TURN_WAIT, TURN_POLL, TURN_DRAIN };

struct control {
	__s32 fd[2];
	__u32 armed, budget;
	struct interest polls[POLL_BATCH];
	__u32 count;
	__u32 limit;
	__u64 reserved;
	struct probe probe;
	struct event events[POLL_BATCH];
	__u32 received, mode;
};

/* consume control events too. only payload counts toward data backlog. */
static __always_inline void consumed(struct control *c, int payload)
{
	if (!c->budget)
		return;
	struct probe *p = &c->probe;
	__u32 i = p->taken++;

	if (payload) {
		p->data++;
		p->carried += i < p->prev;
		p->twice += i < p->older;
	}
}

/* the issuer bounds commands and admissions separately. every CQE,
 * including interrupts and cancellations, occupies one FIFO position. */
static __always_inline int exhausted(struct control *c)
{
	return c->budget && c->probe.taken >= c->budget;
}

/* keep the map store separate from the loop parameter store. clang
 * merging the two exits creates incompatible verifier pointer types. */
static __noinline int stopped(struct control *c, __u32 *head, __u32 *tail)
{
	c->probe.left = *tail - *head;
	return IOU_LOOP_STOP;
}

/* deferred task work runs between callbacks, even when the CQ starts
 * empty. give it one immediate pass before returning to a busy issuer.
 * never stop while an admission still needs its first submission. */
static __always_inline int next_step(struct control *c, __u32 *head, __u32 *tail,
				    struct iou_loop_params *wait, __u32 queued)
{
	/* yield after submitting the last CQE's continuation, before parking */
	if (exhausted(c))
		return stopped(c, head, tail);
	if (c->mode == TURN_POLL)
		c->mode = TURN_DRAIN;
	else if (c->mode == TURN_DRAIN && !queued && *head == *tail)
		return stopped(c, head, tail);

	wait->cq_wait_idx = *head + (!queued && c->mode == TURN_WAIT);
	return IOU_LOOP_CONTINUE;
}

/* return -1 to continue the ordinary relay step, or a loop action.
 * the caller handles negative submission and poll errors below -1. */
static __always_inline int control_step(struct control *c, struct iou_ctx *ring,
				       struct io_uring_sqe *sq, struct io_uring_cqe *event,
				       __u32 *head, struct iou_loop_params *wait)
{
	if (!c->budget)
		return -1;

	/* never submit a poll twice across an interrupted enter */
	if (c->armed != 3) {
		__u32 i = c->armed & 1;
		*sq = (struct io_uring_sqe) {
			.opcode = IORING_OP_POLL_ADD,
			.fd = c->fd[i],
			.poll_events = POLLIN,
			.user_data = CONTROL_TAG + i,
		};
		int n = bpf_io_uring_submit_sqes(ring, 1);

		if (n != 1)
			return -EIO;
		c->armed |= 1U << i;
		wait->cq_wait_idx = *head;
		return IOU_LOOP_CONTINUE;
	}
	/* socket waits share the issuer. a dropped wait cancels by its
	 * unique tag and keeps the descriptor alive through the poll CQE. */
	__u32 count = c->count;
	if (count) {
		/* count comes from a writable map. bound the array access. */
		if (count > POLL_BATCH)
			return -EOVERFLOW;
		struct interest *p = &c->polls[--count];

		if (p->fd < 0) {
			*sq = (struct io_uring_sqe) {
				.opcode = IORING_OP_ASYNC_CANCEL,
				.fd = -1,
				.addr = p->tag,
				.user_data = POLL_CANCEL,
			};
		} else if (p->tag & UDP_TAG) {
			*sq = (struct io_uring_sqe) {
				.opcode = IORING_OP_RECVMSG,
				.fd = p->fd,
				.flags = IOSQE_BUFFER_SELECT,
				.ioprio = IORING_RECV_MULTISHOT,
				.buf_group = p->mask,
				.addr = p->msg,
				.len = 1,
				.user_data = p->tag,
			};
		} else {
			*sq = (struct io_uring_sqe) {
				.fd = p->fd,
				.user_data = p->tag,
			};
			/* only these commands may carry a userspace pointer */
			switch (p->tag >> 56) {
			case IORING_OP_ACCEPT:
				sq->opcode = IORING_OP_ACCEPT;
				sq->accept_flags = O_CLOEXEC;
				break;
			case IORING_OP_CONNECT:
				sq->opcode = IORING_OP_CONNECT;
				sq->addr = p->msg;
				sq->off = p->mask;
				break;
			case IORING_OP_SHUTDOWN:
				sq->opcode = IORING_OP_SHUTDOWN;
				sq->len = p->mask;
				break;
			case TCP_PEEK:
				sq->ioprio = IORING_RECVSEND_POLL_FIRST;
				sq->msg_flags = TCP_MSG_PEEK;
				__attribute__((fallthrough));
			case IORING_OP_RECV:
				sq->opcode = IORING_OP_RECV;
				sq->addr = p->msg;
				sq->len = p->mask;
				break;
			case IORING_OP_SEND:
			case IORING_OP_SENDMSG:
				sq->opcode = p->tag >> 56;
				sq->addr = p->msg;
				sq->len = p->mask;
				sq->msg_flags = TCP_MSG_NOSIGNAL;
				break;
			default:
				sq->opcode = IORING_OP_POLL_ADD;
				sq->poll_events = p->mask;
			}
		}
		/* an unsubmitted poll would leave the owning task asleep */
		if (bpf_io_uring_submit_sqes(ring, 1) != 1)
			return -EIO;
		c->count = count;
		wait->cq_wait_idx = *head;
		return IOU_LOOP_CONTINUE;
	}
	/* collect UDP, readiness and poll cancellation CQEs in order. never
	 * wait for another event to fill a partial batch. */
	if (event && event->user_data >= POLL_CANCEL) {
		__u32 n = c->received;

		/* the writable count must not index outside the control map */
		if (n >= POLL_BATCH)
			return -EOVERFLOW;
		c->events[n] = (struct event) {
			.tag = event->user_data,
			.result = event->res,
			.flags = event->flags,
		};
		c->received = n + 1;
		++*head;
		consumed(c, payload_tag(event->user_data) && event->res > 0);
		wait->cq_wait_idx = *head;
		if (n + 1 == POLL_BATCH || n + 1 == c->limit || exhausted(c))
			return IOU_LOOP_STOP;
		return IOU_LOOP_CONTINUE;
	}
	if (c->received)
		return IOU_LOOP_STOP;
	if (event && (event->user_data == CONTROL_TAG ||
		      event->user_data == CONTROL_TAG + 1)) {
		if (event->res < 0)
			return -EIO;
		c->armed &= ~(1U << (event->user_data & 1));
		++*head;
		consumed(c, 0);
		return IOU_LOOP_STOP;
	}
	return -1;
}

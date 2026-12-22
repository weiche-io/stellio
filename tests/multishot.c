#include "../src/multishot.bpf.c"
#include <assert.h>

/* call the actual step against a four-entry SQ and synthetic completions */
const volatile struct layout cq = { 0, 4, 8, 3, 2, 4 };
static struct {
	__u32 head, tail;
	struct io_uring_cqe entries[4];
} ring;
static struct io_uring_sqe sq[4];
static struct io_uring_buf groups[4][STRIDE / sizeof(struct io_uring_buf)];
static unsigned submitted;

#define relay pool.slots[0]
#define up relay.lanes[0]
#define tail0 groups[0][0].resv
#define MORE IORING_CQE_F_MORE
#define BID(n) (IORING_CQE_F_BUFFER | ((n) << 16))

__u8 *bpf_io_uring_get_region(struct iou_ctx *ctx, __u32 id, unsigned long size)
{
	/* model the mapping boundaries enforced by the kernel */
	if (id == IOU_REGION_CQ && size <= sizeof(ring))
		return (void *)&ring;
	if (id == IOU_REGION_SQ && size <= sizeof(sq))
		return (void *)sq;
	if (id == IOU_REGION_MEM && size <= sizeof(groups))
		return (void *)groups;
	return NULL;
}

int bpf_io_uring_submit_sqes(struct iou_ctx *ctx, __u32 n)
{
	/* SQ_REWIND resets each submission to the start of the SQ */
	assert(!submitted && n && n <= 4);
	return submitted = n;
}

static int tick(void)
{
	struct iou_loop_params wait = {};
	submitted = 0;
	int rc = ____step(NULL, NULL, &wait);

	/* the next callback must be driven by a new CQE, never a busy retry */
	assert(rc == IOU_LOOP_STOP || wait.cq_wait_idx == ring.head + 1);
	return rc;
}

static void start(void)
{
	pool = (struct scheduler){ .queued = 1, .goal = 1 };
	up.from = 10;
	up.to = 20;
	up.window.data = 0x100000;
	up.window.group = 1;
	relay.lanes[1].window.group = 2;
	tail0 = COUNT;
	ring.head = ring.tail = 0xfffffffe;
	/* seed independent multishots for both directions */
	assert(!tick() && submitted == 2);
	for (unsigned i = 0; i < 2; i++) {
		assert(sq[i].opcode == IORING_OP_RECV && sq[i].buf_group == i);
		assert(sq[i].flags == IOSQE_BUFFER_SELECT && !sq[i].len);
		assert(sq[i].ioprio == IORING_RECV_MULTISHOT);
	}
}

static int post(unsigned tag, int res, unsigned flags)
{
	ring.entries[ring.tail++ & 3] = (struct io_uring_cqe) {
		.user_data = tag, .res = res, .flags = flags,
	};
	return tick();
}

int main(void)
{
	/* a busy direction must not need a burst window to make progress */
	pool = (struct scheduler){ .queued = 1, .goal = 1 };
	up.window.data = 0x100000;
	relay.lanes[1].window.data = 0x101000;
	assert(!tick() && submitted == 2);
	assert(!sq[0].flags && !sq[0].ioprio && sq[0].len == DIRECT);
	assert(sq[0].addr == 0x100000 && sq[1].addr == 0x101000);
	assert(!post(RX, DIRECT, 0) && sq[0].addr == 0x100000);
	assert(!post(TX, DIRECT, 0) && sq[0].len == DIRECT && !sq[0].flags);

	/* a previous owner left its cursor at bid 7. the new lane has
	 * already sent two direct buffers when it borrows the group. */
	pool.count = 1;
	pool.free[0] = (struct window){ .group = 1, .cursor = 65535, .data = 0x200000 };
	tail0 = COUNT - 1;
	assert(!post(RX, DIRECT, 0));
	assert(!post(TX, 1, 0) && pool.count && sq[0].addr == 0x100001);
	assert(!post(TX, DIRECT - 1, 0) && !pool.count);
	assert(sq[0].flags == IOSQE_BUFFER_SELECT && sq[0].buf_group == 0);
	assert(!post(RX, 17, MORE | BID(7)) && sq[0].addr == 0x200000 + 7 * SIZE);
	assert(!post(RX, 11, MORE | BID(0)) && !submitted);
	assert(!post(TX, 17, 0) && sq[0].addr == 0x200000 && sq[0].len == 11);
	assert(tail0 == COUNT && up.recycled == 3);
	/* the opposite lane cannot steal or publish the borrowed window */
	assert(!post(4 + RX, DIRECT, 0) && sq[0].addr == 0x101000);
	assert(!post(4 + TX, DIRECT, 0) && !sq[0].flags && tail0 == COUNT);

	start();
	/* a short send must retain the slot and resume at the unsent byte */
	assert(!post(RX, 10, MORE | BID(0)));
	assert(sq[0].opcode == IORING_OP_SEND && sq[0].addr == up.window.data);
	assert(!post(RX, 7, MORE | BID(1)) && !submitted);
	assert(!post(TX, 3, 0) && tail0 == COUNT);
	assert(sq[0].addr == up.window.data + 3 && sq[0].len == 7);
	/* FIN may arrive before the queue drains. propagate it only afterwards. */
	assert(!post(RX, 0, 0) && !submitted);
	assert(!post(TX, 7, 0) && tail0 == COUNT + 1);
	assert(sq[0].addr == up.window.data + SIZE && sq[0].len == 7);
	assert(!post(TX, 7, 0) && tail0 == COUNT + 2 && up.bytes == 17);
	assert(sq[0].opcode == IORING_OP_SHUTDOWN && sq[0].fd == 20);
	assert(!post(FIN, 0, 0) && !submitted);
	/* an empty reverse half requires no buffer debit */
	assert(!post(4 + RX, 0, 0) && sq[0].opcode == IORING_OP_SHUTDOWN);
	assert(post(4 + FIN, 0, 0) && !relay.live && !relay.error);

	start();
	/* cross both the descriptor mask and the 16-bit tail wrap */
	up.window.cursor = 65536 - 2 * COUNT;
	tail0 = 65536 - COUNT;
	for (int i = 0; i < COUNT; i++)
		assert(!post(RX, i + 1, MORE | BID(i)));
	assert(!post(RX, -ENOBUFS, 0) && !submitted && up.starved == 1);
	for (int i = 0; i < COUNT; i++) {
		/* no rearm or reuse while a send still owns the oldest slot */
		assert(sq[0].opcode == IORING_OP_SEND && sq[0].len == i + 1);
		assert(!post(TX, i + 1, 0));
	}
	assert(!tail0 && sq[0].opcode == IORING_OP_RECV && up.shots == 2);
	/* a final data CQE without MORE still needs a send and a fresh recv */
	assert(!post(RX, 4, BID(0)) && sq[0].opcode == IORING_OP_SEND);
	assert(!post(TX, 4, 0) && up.shots == 3 && tail0 == 1);

	start();
	/* a failed send must not release its buffer or hide the first error */
	assert(!post(RX, 10, MORE | BID(0)));
	assert(!post(TX, -EPIPE, 0) && sq[0].opcode == IORING_OP_ASYNC_CANCEL);
	/* each target belongs to this slot. cancellation may race a final CQE. */
	assert(submitted == 4);
	for (int i = 0; i < 4; i++) {
		assert(!sq[i].cancel_flags && sq[i].addr == i / 2 * 4 + i % 2);
		assert(sq[i].user_data == CANCEL + i);
	}
	assert(!post(CANCEL, 0, 0) && relay.live);
	assert(!post(CANCEL + 1, -ENOENT, 0));
	assert(!post(CANCEL + 2, -EALREADY, 0));
	assert(!post(CANCEL + 3, -ENOENT, 0));
	assert(!post(4 + RX, -ECANCELED, 0));
	assert(post(RX, -ECANCELED, 0) && !relay.live);
	assert(relay.error == -EPIPE && tail0 == COUNT);

	start();
	/* a wrong bid would forward bytes from a different buffer */
	assert(!post(RX, 1, BID(1)) && relay.error == -EPROTO);
	assert(!post(4 + RX, -ECANCELED, 0));
	for (int i = 0; i < 3; i++)
		assert(!post(CANCEL + i, -ENOENT, 0));
	assert(post(CANCEL + 3, 0, 0) && !relay.live);

	start();
	/* a reset on slot one cannot cancel or publish buffers for slot zero */
	pool.slots[1].lanes[0].window.group = 3;
	pool.slots[1].lanes[1].window.group = 4;
	pool.start[0] = 1;
	pool.queued = 1;
	pool.goal = 2;
	assert(!tick() && submitted == 2);
	assert(sq[0].buf_group == 2 && sq[1].user_data == 20);
	assert(!post(16 + RX, -ECONNRESET, 0) && submitted == 4);
	for (int i = 0; i < 4; i++)
		assert(sq[i].addr >= 16 && sq[i].addr < 22 && !sq[i].cancel_flags);
	assert(!post(RX, 7, MORE | BID(0)) && sq[0].user_data == TX);
	assert(!post(20 + RX, -ECANCELED, 0));
	for (int i = 0; i < 4; i++)
		assert(!post(16 + CANCEL + i, -ENOENT, 0));
	assert(pool.completed == 1 && pool.done[0] == 1 && relay.live);
	assert(!post(TX, 7, 0) && tail0 == COUNT + 1);
	assert(!post(RX, 0, 0) && !post(FIN, 0, 0));
	assert(!post(4 + RX, 0, 0) && post(4 + FIN, 0, 0));
	assert(pool.completed == 2 && pool.done[1] == 0 && !relay.error);

	/* the saved prefix wraps the CQ cursor. a poll completion consumes
	 * the first position and only the following RX carries payload. */
	start();
	pool.control = (struct control){ .armed = 3, .budget = 1 };
	/* one cancellation consumes the whole quota, leaving both CQEs
	 * behind it for the next turn even though the event batch has room. */
	ring.entries[ring.tail++ & 3] = (struct io_uring_cqe){
		.user_data = POLL_CANCEL, .res = -ENOENT,
	};
	ring.entries[ring.tail++ & 3] = (struct io_uring_cqe){
		.user_data = POLL_CANCEL + 1, .res = POLLIN,
	};
	assert(post(RX, 6, MORE | BID(0)) && pool.control.probe.left == 2);
	assert(pool.control.probe.taken == 1 && pool.control.received == 1);
	pool.control.received = 0;
	pool.control.probe.prev = pool.control.probe.left;
	pool.control.probe.taken = 0;
	pool.control.budget = 8;
	/* a buffered poll must request an immediate callback, return ahead
	 * of the following RX, and never count POLLIN as payload. */
	struct iou_loop_params poll_wait = {};
	assert(____step(NULL, NULL, &poll_wait) == IOU_LOOP_CONTINUE);
	assert(poll_wait.cq_wait_idx == ring.head && pool.control.received == 1);
	assert(pool.control.events[0].tag == POLL_CANCEL + 1);
	assert(pool.control.events[0].result == POLLIN);
	assert(tick() && pool.control.probe.left == 1 && !pool.control.probe.data);
	pool.control.received = 0;
	pool.control.probe.prev = pool.control.probe.left;
	pool.control.probe.taken = 0;
	/* reaching the quota still submits the send, even on an empty CQ. */
	pool.control.budget = 1;
	assert(tick() && pool.control.probe.data == 1 && pool.control.probe.carried == 1);
	assert(submitted == 1 && sq[0].opcode == IORING_OP_SEND);
	pool.control.probe.taken = pool.control.probe.prev = 0;
	pool.control.budget = 8;
	assert(!post(TX, 6, 0) && pool.control.probe.data == 2 && pool.control.probe.carried == 1);
	/* a terminal receive without payload must not inflate the data count */
	assert(!post(RX, 0, 0) && pool.control.probe.data == 2);

	/* one relay owns two groups. simultaneous stalls cost only one slot. */
	start();
	pool.control = (struct control){ .armed = 3, .budget = 100 };
	for (int i = 0; i < COUNT; i++) {
		assert(!post(RX, 1, MORE | BID(i)));
		assert(!post(4 + RX, 1, MORE | BID(i)));
	}
	assert(pool.control.probe.stalled == 1);
	assert(!post(RX, -ENOBUFS, 0) && !post(4 + RX, -ENOBUFS, 0));
	assert(!post(TX, 1, 0) && !post(4 + TX, 1, 0));
	/* drained rearm keeps both sides blocked until the queues empty. */
	assert(pool.control.probe.stalled == 1);
	assert(!post(TX, -EPIPE, 0) && !pool.control.probe.stalled);
	assert(!post(4 + TX, -ECANCELED, 0) && !pool.control.probe.stalled);
	for (int i = 0; i < 3; i++)
		assert(!post(CANCEL + i, -ENOENT, 0));
	assert(post(CANCEL + 3, 0, 0) && !pool.control.probe.stalled);
	assert(pool.control.probe.data == 2 * COUNT + 2);

	/* a busy issuer polls once for deferred work on an empty CQ. deliver
	 * a receive between callbacks and require the send before returning. */
	start();
	pool.control = (struct control){
		.armed = 3, .budget = 16, .mode = TURN_POLL,
	};
	struct iou_loop_params wait = {};
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_CONTINUE);
	assert(wait.cq_wait_idx == ring.head);
	assert(post(RX, 10, MORE | BID(0)) == IOU_LOOP_STOP);
	assert(submitted == 1 && sq[0].opcode == IORING_OP_SEND && sq[0].len == 10);
	assert(!pool.fatal && !pool.control.probe.left && pool.control.probe.data == 1);

	/* switch back to waiting after the runnable queue drains. */
	pool.control.mode = TURN_WAIT;
	assert(!tick() && !submitted);
}

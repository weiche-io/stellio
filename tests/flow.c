#include "../src/flow.bpf.c"
#include <assert.h>
#define work pool.slots[0]
#define job work.branches[0]

const volatile struct layout cq = { 0, 4, 8, 3, SLOTS, 0 };
static struct {
	__u32 head, tail;
	struct io_uring_cqe entries[4];
} ring;
static struct io_uring_sqe entries[2];
#define sq entries[0]
static unsigned accepted = 2, submitted;

__u8 *bpf_io_uring_get_region(struct iou_ctx *ctx, __u32 id, unsigned long size)
{
	/* model the region bounds enforced by the two kernel mappings */
	if (id == IOU_REGION_CQ && size <= sizeof(ring))
		return (void *)&ring;
	if (id == IOU_REGION_SQ && size <= sizeof(entries))
		return (void *)entries;
	return NULL;
}

int bpf_io_uring_submit_sqes(struct iou_ctx *ctx, __u32 n)
{
	/* the duplex submission must fit the mapping and use both SQEs */
	assert(n && n <= 2);
	for (unsigned i = 0; i < n; i++)
		assert(entries[i].opcode != IORING_OP_SPLICE || entries[i].len);
	submitted = n;
	return n < accepted ? n : accepted;
}

static int tick(void)
{
	struct iou_loop_params wait = {};
	int rc = ____step(NULL, NULL, &wait);

	/* wait only when an outstanding request can produce a CQE */
	while (rc == IOU_LOOP_CONTINUE && wait.cq_wait_idx == ring.head) {
		/* requesting an immediate turn requires runnable work */
		assert(pool.queued && pool.queued <= SLOTS);
		struct batch *next = &pool.slots[pool.start[pool.queued - 1]];
		assert(ready(&next->branches[0]) || ready(&next->branches[1]));
		rc = ____step(NULL, NULL, &wait);
	}
	assert(rc == IOU_LOOP_STOP || wait.cq_wait_idx == ring.head + 1);
	return rc;
}

static int start(void)
{
	pool.queued = pool.goal = 1;
	pool.completed = pool.start[0] = 0;
	return tick();
}

static int tagged(unsigned tag, int n)
{
	struct io_uring_cqe *entry = &ring.entries[ring.tail++ & cq.mask];

	entry->user_data = tag;
	entry->res = n;
	return tick();
}

static int complete(int n)
{
	return tagged(0, n);
}

static struct lane stream(void)
{
	return (struct lane) {
		.input = 5, .output = 6, .reader = 8, .writer = 9, .window = 4096,
	};
}

int main(void)
{
	work = (struct batch){ .branches = { stream(), { .done = 1 } } };
	/* drain short writes before refilling, then adapt to supply */
	assert(!start() && sq.fd == 9 && sq.len == 4096);
	assert(!complete(7) && sq.fd == 6 && sq.len == 7);
	assert(!complete(2) && sq.fd == 6 && sq.len == 5);
	assert(!complete(5) && sq.fd == 9 && sq.len == 4096);
	assert(!complete(4096) && sq.fd == 6 && job.window == 8192);
	assert(!complete(4096) && sq.fd == 9 && sq.len == 8192);
	assert(!complete(123) && sq.fd == 6 && sq.len == 123 && job.window == 4096);
	assert(!complete(123) && sq.fd == 9);
	/* EOF schedules a write shutdown only after the output pipe drains */
	assert(!complete(0) && job.eof && !job.done && job.bytes == 4226);
	assert(sq.opcode == IORING_OP_SHUTDOWN && sq.len == 1 && sq.fd == 6);
	assert(complete(0) && job.done);

	/* neither zero output nor a failed submission can make progress */
	job = stream();
	assert(!start() && !complete(1) && complete(0) && job.error == -EIO);
	job = stream();
	accepted = 0;
	assert(start() && pool.fatal == -EIO);
	pool.fatal = 0;
	/* accepting just one half must also retire the ring */
	accepted = 1;
	work = (struct batch){ .branches = { stream(), stream() } };
	assert(start() && pool.fatal == -EIO);
	pool.fatal = 0;
	accepted = 2;

	/* both branches must start even when the first socket is idle */
	work = (struct batch){ .branches = { stream(), stream() } };
	struct lane *peer = &work.branches[1];
	peer->output = 12;
	peer->reader = 10;
	peer->writer = 11;
	assert(!start() && job.pending && peer->pending);
	/* the second CQE may arrive first. retry only its remaining bytes */
	assert(!tagged(1, 7) && sq.user_data == 1 && sq.splice_fd_in == 10);
	assert(!tagged(1, 2) && sq.fd == 12 && sq.len == 5);
	assert(!tagged(1, -EAGAIN) && sq.poll_events == POLLOUT && sq.fd == 12);
	assert(!complete(-EAGAIN) && sq.poll_events == POLLIN && sq.fd == 5);
	assert(!tagged(1, POLLOUT) && sq.splice_fd_in == 10 && sq.len == 5);
	assert(!tagged(1, 5) && peer->bytes == 7 && job.bytes == 0);
	assert(!complete(POLLIN) && sq.splice_fd_in == 5 && sq.len == 4096);

	/* cancel and target CQEs can arrive in either order. preserve the
	 * original error and wait for both before recycling the batch. */
	for (int first = 0; first < 2; first++) {
		work = (struct batch){ .branches = { stream(), stream() } };
		assert(!start() && !tagged(1, -ECONNRESET));
		assert(sq.opcode == IORING_OP_ASYNC_CANCEL && sq.addr == 0);
		if (first) {
			assert(!tagged(CANCEL, 0) && complete(-ECANCELED));
		} else {
			assert(!complete(-ECANCELED) && tagged(CANCEL, 0));
		}
		assert(!job.error && peer->error == -ECONNRESET);
	}

	/* a failure at the highest key must not cancel slot zero. request a
	 * two-slot drain so finishing one cannot return to the issuer early. */
	const unsigned last = SLOTS - 1, key = last << 2;
	work = (struct batch){ .branches = { stream(), { .done = 1 } } };
	job.eof = 1;
	pool.slots[last] = (struct batch){ .branches = { stream(), stream() } };
	pool.completed = 0;
	pool.start[0] = 0;
	pool.start[1] = last;
	pool.goal = pool.queued = 2;
	assert(!tick() && job.pending && sq.opcode == IORING_OP_SHUTDOWN);
	assert(!tagged(key | 1, -ECONNRESET));
	assert(sq.opcode == IORING_OP_ASYNC_CANCEL && sq.addr == key);
	assert(sq.user_data == (key | CANCEL));
	assert(!tagged(key, -ECANCELED) && !tagged(key | CANCEL, 0));
	assert(pool.completed == 1 && pool.done[0] == last && job.pending);
	assert(complete(0) && pool.completed == 2 && !job.error);
	assert(pool.done[1] == 0 && job.done);

	/* arming both interrupts and observing an empty CQ must leave the
	 * entire completion quota available, even on a busy worker. */
	pool = (struct scheduler) {
		.goal = 1, .control = { .fd = { 42, 43 }, .budget = 1, .mode = TURN_POLL },
	};
	struct iou_loop_params wait = {};
	for (int i = 0; i < 2; i++) {
		assert(____step(NULL, NULL, &wait) == IOU_LOOP_CONTINUE);
		assert(wait.cq_wait_idx == ring.head && sq.opcode == IORING_OP_POLL_ADD);
		assert(sq.fd == 42 + i && sq.user_data == CONTROL_TAG + i);
	}
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_CONTINUE);
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_STOP);
	assert(!pool.completed && pool.control.armed == 3);
	assert(!pool.control.probe.taken && pool.control.budget == 1);
	pool.control.mode = TURN_WAIT;

	/* a timer wake keeps the other poll armed and only rearms the timer. */
	pool.control.budget = 8;
	assert(tagged(CONTROL_TAG + 1, POLLIN) == IOU_LOOP_STOP);
	assert(!pool.completed && !pool.fatal && pool.control.armed == 1);
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_CONTINUE);
	assert(sq.fd == 43 && sq.user_data == CONTROL_TAG + 1);
	assert(tagged(CONTROL_TAG, POLLIN) == IOU_LOOP_STOP);
	assert(!pool.completed && !pool.fatal && pool.control.armed == 2);

	/* hand a short UDP batch back immediately, without consuming the
	 * following timer or losing the terminal CQE after a positive shot. */
	pool.control = (struct control){
		.armed = 3, .budget = 16, .count = 1,
		.polls = {{ .tag = UDP_TAG | 7, .fd = 42, .mask = 65535, .msg = 0x10000 }},
	};
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_CONTINUE);
	assert(sq.opcode == IORING_OP_RECVMSG && sq.fd == 42 && sq.len == 1);
	assert(sq.addr == 0x10000 && sq.user_data == (UDP_TAG | 7));
	assert(sq.flags == IOSQE_BUFFER_SELECT && sq.buf_group == 65535);
	assert(sq.ioprio == IORING_RECV_MULTISHOT && wait.cq_wait_idx == ring.head);
	__u32 flags = IORING_CQE_F_BUFFER | IORING_CQE_F_MORE | (3 << 16);
	ring.entries[ring.tail++ & 3] = (struct io_uring_cqe){
		.user_data = UDP_TAG | 7, .res = 401, .flags = flags,
	};
	ring.entries[ring.tail++ & 3] = (struct io_uring_cqe){
		.user_data = UDP_TAG | 7, .res = -ENOBUFS,
	};
	ring.entries[ring.tail++ & 3] = (struct io_uring_cqe){
		.user_data = CONTROL_TAG + 1, .res = POLLIN,
	};
	for (int i = 0; i < 2; i++) {
		assert(____step(NULL, NULL, &wait) == IOU_LOOP_CONTINUE);
		assert(wait.cq_wait_idx == ring.head);
	}
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_STOP);
	assert(pool.control.received == 2 && pool.control.probe.left == 1);
	assert(pool.control.events[0].flags == flags && pool.control.events[0].result == 401);
	assert(pool.control.events[1].result == -ENOBUFS && !pool.control.events[1].flags);
	pool.control.received = 0;
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_STOP);
	assert(pool.control.armed == 1 && !pool.control.probe.left);

	/* readiness bits and cancel acknowledgements share the datagram FIFO.
	 * only the datagram contributes payload, even when the batch hits its
	 * delivery limit with another ready socket behind it. */
	pool.control = (struct control){ .armed = 3, .budget = 16, .limit = 3 };
	ring.entries[ring.tail++ & 3] = (struct io_uring_cqe){
		.user_data = POLL_CANCEL + 1, .res = POLLOUT,
	};
	ring.entries[ring.tail++ & 3] = (struct io_uring_cqe){
		.user_data = UDP_TAG | 9, .res = 42, .flags = flags,
	};
	ring.entries[ring.tail++ & 3] = (struct io_uring_cqe){
		.user_data = POLL_CANCEL, .res = -ENOENT,
	};
	ring.entries[ring.tail++ & 3] = (struct io_uring_cqe){
		.user_data = POLL_CANCEL + 2, .res = -ECANCELED,
	};
	for (int i = 0; i < 2; i++) {
		assert(____step(NULL, NULL, &wait) == IOU_LOOP_CONTINUE);
		assert(wait.cq_wait_idx == ring.head);
	}
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_STOP);
	assert(pool.control.received == 3 && pool.control.probe.left == 1);
	assert(pool.control.events[0].tag == POLL_CANCEL + 1);
	assert(pool.control.events[1].tag == (UDP_TAG | 9) && pool.control.events[1].flags == flags);
	assert(pool.control.events[2].tag == POLL_CANCEL && pool.control.events[2].result == -ENOENT);
	assert(pool.control.probe.taken == 3 && pool.control.probe.data == 1);

	/* a lone terminal poll must return without waiting for another CQE. */
	pool.control.received = 0;
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_CONTINUE);
	assert(wait.cq_wait_idx == ring.head);
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_STOP);
	assert(pool.control.received == 1 && !pool.control.probe.left);
	assert(pool.control.events[0].tag == POLL_CANCEL + 2);
	assert(pool.control.events[0].result == -ECANCELED && pool.control.probe.data == 1);

	/* a budget exit with only an interrupt queued cannot create data work */
	pool = (struct scheduler) {
		.goal = 1, .control = { .armed = 3, .budget = 1 },
	};
	job = stream();
	work.branches[1].done = 1;
	job.pending = 1;
	ring.head = ring.tail = 0xffffffff;
	ring.entries[ring.tail++ & 3] = (struct io_uring_cqe){
		.user_data = POLL_CANCEL, .res = -ENOENT,
	};
	assert(tagged(CONTROL_TAG, POLLIN) == IOU_LOOP_STOP);
	assert(pool.control.probe.taken == 1 && pool.control.received == 1);
	pool.control.received = 0;
	assert(pool.control.probe.left == 1 && !pool.control.probe.data);
	pool.control.budget = 16;
	pool.control.probe.prev = pool.control.probe.left;
	pool.control.probe.taken = 0;
	assert(tick() && pool.control.probe.taken == 1 && !pool.control.probe.left);
	/* positive poll bits on the splice tag are not bytes transferred */
	pool.control.armed = 3;
	job.polling = 1;
	pool.control.probe.prev = 1;
	pool.control.probe.taken = 0;
	/* the final poll must submit its continuation before yielding. leave
	 * the following read queued and consume a fresh write behind it. */
	pool.control.budget = 1;
	ring.entries[ring.tail++ & 3] = (struct io_uring_cqe){ .res = POLLIN };
	assert(complete(7) && pool.control.probe.left == 1);
	assert(!job.polling && job.pending && sq.opcode == IORING_OP_SPLICE);
	assert(!pool.control.probe.data && pool.control.probe.taken == 1);
	pool.control.probe.prev = pool.control.probe.left;
	pool.control.probe.taken = 0;
	pool.control.budget = 8;
	assert(!tick() && pool.control.probe.data == 1 && pool.control.probe.carried == 1);
	assert(!complete(7) && pool.control.probe.data == 2 && pool.control.probe.carried == 1);

	/* the same splice tag alternates between data and write readiness. */
	pool = (struct scheduler){ .control = { .armed = 3, .budget = 64 } };
	job = stream();
	work.branches[1].done = 1;
	assert(!start() && !complete(7));
	assert(!complete(-EAGAIN) && pool.control.probe.stalled == 1);
	assert(!complete(POLLOUT) && !pool.control.probe.stalled);
	assert(!complete(-EAGAIN) && pool.control.probe.stalled == 1);
	assert(complete(-ECANCELED) && !pool.control.probe.stalled);
	assert(pool.control.probe.data == 1 && job.error == -ECANCELED);

	/* a nonblocking admission must submit both lanes without requesting
	 * a CQE between them, then return even if neither socket is ready. */
	pool = (struct scheduler){
		.queued = 1, .goal = 1,
		.control = { .armed = 3, .budget = 1, .mode = TURN_POLL },
	};
	work = (struct batch){ .branches = { stream(), stream() } };
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_CONTINUE);
	assert(wait.cq_wait_idx == ring.head && !pool.queued && submitted == 2);
	assert(sq.user_data == 0 && entries[1].user_data == 1);
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_STOP);
	assert(job.pending && peer->pending && !pool.queued && !pool.fatal);
	assert(!pool.control.probe.taken);

	/* an empty CQ still needs one pass through deferred task work.
	 * a second empty observation must not spin through the entire budget. */
	pool.control.mode = TURN_POLL;
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_CONTINUE);
	assert(wait.cq_wait_idx == ring.head);
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_STOP);
	assert(pool.control.budget && !pool.control.probe.left);
	pool.control.mode = TURN_WAIT;
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_CONTINUE);
	assert(wait.cq_wait_idx == ring.head + 1);
}

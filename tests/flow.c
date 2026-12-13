#include "../src/flow.bpf.c"
#include <assert.h>
#define work pool.slots[0]
#define job work.branches[0]

const volatile struct layout cq = { 0, 4, 8, 3, SLOTS };
static struct {
	__u32 head, tail;
	struct io_uring_cqe entries[4];
} ring;
static struct io_uring_sqe sq;
static int accepted = 1;

__u8 *bpf_io_uring_get_region(struct iou_ctx *ctx, __u32 id, unsigned long size)
{
	/* model the region bounds enforced by the two kernel mappings */
	if (id == IOU_REGION_CQ && size <= sizeof(ring))
		return (void *)&ring;
	if (id == IOU_REGION_SQ && size <= sizeof(sq))
		return (void *)&sq;
	return NULL;
}

int bpf_io_uring_submit_sqes(struct iou_ctx *ctx, __u32 n)
{
	/* only slot zero is available for each submission */
	assert(n == 1 && (sq.opcode != IORING_OP_SPLICE || sq.len));
	return accepted;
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

static struct program split(void)
{
	return (struct program) {
		.len = 2, .reader = 8, .writer = 9, .window = 4096,
		.steps = {
			{ .code = IORING_OP_SPLICE, .input = 5, .fd = 6, .limit = 7 },
			{ .code = IORING_OP_SPLICE, .input = 5, .fd = 7, .limit = 30000 },
		},
	};
}

int main(void)
{
	/* force counter wrap during a short write across two CQ slots */
	ring.head = ring.tail = 0xfffffffe;
	job = split();
	assert(!start() && sq.len == 7 && sq.fd == 9);
	/* a spurious wake must not consume an uninitialized CQE */
	assert(!tick() && !job.completions);
	/* the suffix cannot start until the entire prefix drains */
	assert(!complete(7) && sq.fd == 6 && sq.len == 7);
	assert(!complete(2) && sq.fd == 6 && sq.len == 5);
	assert(!complete(5) && sq.fd == 9 && sq.len == 4096);

	/* grow on full reads and back off on a small fraction of demand */
	assert(!complete(4096) && sq.fd == 7 && job.window == 8192);
	assert(!complete(4096) && sq.fd == 9 && sq.len == 8192);
	assert(!complete(123) && sq.fd == 7 && sq.len == 123 && job.window == 4096);
	assert(!complete(123) && sq.fd == 9);
	/* EOF counts only the bytes that reached their destination */
	assert(complete(0) && !job.error && job.pc == 2);
	assert(job.steps[0].result == 7 && !job.steps[0].eof);
	assert(job.steps[1].result == 4219 && job.steps[1].eof);

	/* neither zero output nor a failed submission can make progress */
	job = split();
	assert(!start() && !complete(1) && complete(0) && job.error == -EIO);
	job = split();
	accepted = 0;
	assert(start() && pool.fatal == -EIO);
	pool.fatal = 0;
	work = (struct batch){};
	/* a zero budget must not submit anything */
	job = split();
	job.steps[0].limit = job.steps[1].limit = 0;
	assert(start() && !job.error && !job.completions);

	/* readiness, EOF and a zero-result fsync each advance one instruction */
	accepted = 1;
	job = split();
	job.len = 3;
	job.steps[0] = (struct instruction){ .code = IORING_OP_POLL_ADD, .fd = 5, .input = POLLIN };
	job.steps[2].code = IORING_OP_FSYNC;
	assert(!start() && sq.opcode == IORING_OP_POLL_ADD && sq.poll_events == POLLIN);
	assert(!complete(POLLIN) && sq.opcode == IORING_OP_SPLICE);
	assert(!complete(0) && sq.opcode == IORING_OP_FSYNC);
	assert(complete(0) && job.steps[1].eof && job.pc == 3);

	/* preserve the failing index and never issue the suffix */
	job = split();
	assert(!start() && complete(-EBADF) && job.error == -EBADF && !job.pc);

	/* a full plan must advance through every slot, including the last */
	job = (struct program){ .len = CAPACITY, .window = 4096 };
	for (int i = 0; i < CAPACITY; i++)
		job.steps[i] = (struct instruction) {
			.code = IORING_OP_SPLICE, .input = 5, .fd = 6, .limit = 1,
		};
	assert(!start());
	for (int i = 0; i < CAPACITY; i++) {
		/* reaching a limit finishes a step without probing for EOF */
		assert(!complete(1) && sq.fd == 6);
		assert(complete(1) == (i == CAPACITY - 1));
		assert(job.steps[i].result == 1 && !job.steps[i].eof);
	}

	/* both branches must start even when the first socket is idle */
	work = (struct batch){ .branches = { split(), split() } };
	struct program *peer = &work.branches[1];
	peer->steps[0].fd = 12;
	peer->reader = 10;
	peer->writer = 11;
	assert(!start() && job.pending && peer->pending);
	/* the second CQE may arrive first. retry only its remaining bytes */
	assert(!tagged(1, 7) && sq.user_data == 1 && sq.splice_fd_in == 10);
	assert(!tagged(1, 2) && sq.fd == 12 && sq.len == 5);
	assert(!tagged(1, -EAGAIN) && sq.poll_events == POLLOUT && sq.fd == 12);
	assert(!complete(-EAGAIN) && sq.poll_events == POLLIN && sq.fd == 5);
	assert(!tagged(1, POLLOUT) && sq.splice_fd_in == 10 && sq.len == 5);
	assert(!tagged(1, 5) && peer->pc == 1 && job.pc == 0);
	assert(!complete(POLLIN) && sq.splice_fd_in == 5 && sq.len == 7);

	/* EOF schedules a write shutdown only after the output pipe drains */
	work = (struct batch){ .branches = { split() } };
	job.steps[1] = (struct instruction){ .code = IORING_OP_SHUTDOWN, .fd = 6 };
	assert(!start() && !complete(2) && !complete(2) && !complete(0));
	assert(sq.opcode == IORING_OP_SHUTDOWN && sq.len == 1 && sq.fd == 6);
	assert(complete(0) && job.steps[0].result == 2 && job.steps[0].eof);

	/* cancel and target CQEs can arrive in either order. preserve the
	 * original error and wait for both before recycling the batch. */
	for (int first = 0; first < 2; first++) {
		work = (struct batch){ .branches = { split(), split() } };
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
	work = (struct batch){ .branches = { split() } };
	job.len = 1;
	job.steps[0] = (struct instruction) {
		.code = IORING_OP_POLL_ADD, .fd = 5, .input = POLLOUT,
	};
	pool.slots[last] = (struct batch){ .branches = { split(), split() } };
	pool.completed = 0;
	pool.start[0] = 0;
	pool.start[1] = last;
	pool.goal = pool.queued = 2;
	assert(!tick() && job.pending && sq.poll_events == POLLOUT);
	assert(!tagged(key | 1, -ECONNRESET));
	assert(sq.opcode == IORING_OP_ASYNC_CANCEL && sq.addr == key);
	assert(sq.user_data == (key | CANCEL));
	assert(!tagged(key, -ECANCELED) && !tagged(key | CANCEL, 0));
	assert(pool.completed == 1 && pool.done[0] == last && job.pending);
	assert(complete(POLLOUT) && pool.completed == 2 && !job.error);
	assert(pool.done[1] == 0 && job.steps[0].result == POLLOUT);

	/* a worker can enter with no relays. arm the two control polls
	 * once and yield at the step limit without consuming a relay. */
	pool = (struct scheduler) {
		.goal = 1, .control = { .fd = { 42, 43 }, .budget = 3 },
	};
	struct iou_loop_params wait = {};
	for (int i = 0; i < 2; i++) {
		assert(____step(NULL, NULL, &wait) == IOU_LOOP_CONTINUE);
		assert(wait.cq_wait_idx == ring.head && sq.opcode == IORING_OP_POLL_ADD);
		assert(sq.fd == 42 + i && sq.user_data == CONTROL_TAG + i);
	}
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_STOP);
	assert(!pool.completed && pool.control.armed == 3);

	/* a timer wake keeps the other poll armed and only rearms the timer. */
	pool.control.budget = 8;
	assert(tagged(CONTROL_TAG + 1, POLLIN) == IOU_LOOP_STOP);
	assert(!pool.completed && !pool.fatal && pool.control.armed == 1);
	assert(____step(NULL, NULL, &wait) == IOU_LOOP_CONTINUE);
	assert(sq.fd == 43 && sq.user_data == CONTROL_TAG + 1);
	assert(tagged(CONTROL_TAG, POLLIN) == IOU_LOOP_STOP);
	assert(!pool.completed && !pool.fatal && pool.control.armed == 2);
}

use std::future::poll_fn;
use std::io::{self, Read, Write};
use std::task::Poll;

use stellio::{Backend, CAPACITY, Op, Outcome, Result};

#[test]
fn full_plan_can_be_reused() -> Result<()> {
    let (src, mut input) = io::pipe()?;
    let (mut output, dst) = io::pipe()?;
    let data: Vec<_> = (0..CAPACITY as u8).collect();
    input.write_all(&data)?;
    drop(input);

    Backend::User.run(async |io| {
        let plan = [Op::copy_n(&src, &dst, 1); CAPACITY];
        let full = io.submit(plan).await?;
        // reaching a limit exactly must not consume the next byte or probe EOF.
        assert_eq!(full.results, [Outcome::Copied { bytes: 1, eof: false }; CAPACITY]);
        let empty = io.submit(plan).await?;
        // replay uses fresh results and the current cursor of each descriptor.
        assert_eq!(empty.results, [Outcome::Copied { bytes: 0, eof: true }; CAPACITY]);
        Ok(())
    })?;
    drop(dst);
    let mut bytes = Vec::new();
    output.read_to_end(&mut bytes)?;
    // aggregate byte counts alone cannot detect reordered drains.
    assert_eq!(bytes, data);
    Ok(())
}

#[test]
fn dropped_submission_never_reaches_the_driver() -> Result<()> {
    let (src, mut input) = io::pipe()?;
    let (mut output, dst) = io::pipe()?;
    input.write_all(b"ab")?;
    drop(input);

    Backend::User.run(async |io| {
        let mut queued = Box::pin(io.submit([Op::copy_n(&src, &dst, 1)]));
        // drop after enqueue and yield to give the driver a turn.
        poll_fn(|cx| {
            assert!(queued.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(queued);
        let mut first = true;
        poll_fn(|cx| {
            if std::mem::take(&mut first) {
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
        // neither cancellation nor a zero-length copy may advance the source.
        io.submit([Op::copy_n(&src, &dst, 0)]).await?;
        let mut bytes = Vec::new();
        (&src).read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"ab");
        Ok(())
    })?;
    drop(dst);
    // a cancelled command must also leave its destination untouched.
    assert_eq!(output.read(&mut [0])?, 0);
    Ok(())
}

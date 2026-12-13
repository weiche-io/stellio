//! compare the same plan on two io_uring drivers.
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::os::fd::FromRawFd;

use stellio::{Backend, Op, Outcome, Report, Result};

fn memory() -> io::Result<File> {
    // memfd_create returns a new file with its own cursor.
    let fd = unsafe { libc::memfd_create(c"stellio".as_ptr(), libc::MFD_CLOEXEC) };
    // only transfer ownership of a successfully opened descriptor.
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn contents(mut file: &File) -> io::Result<Vec<u8>> {
    file.rewind()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn exercise(backend: Backend, input: &[u8]) -> Result<Report<4>> {
    let mut src = memory()?;
    let header = memory()?;
    let body = memory()?;
    src.write_all(input)?;
    src.rewind()?;

    let plan = [
        Op::readable(&src),
        Op::copy_n(&src, &header, 16),
        Op::copy(&src, &body),
        Op::fsync(&body),
    ];
    let report = backend.run(async |io| {
        let report = io.submit(plan).await?;
        println!("{backend:?} {report:?}");

        // EOF ends only its own instruction, including on a reused ring.
        let empty = io.submit([Op::copy_n(&src, &body, 1), Op::fsync(&body)]).await?;
        assert_eq!(
            empty.results,
            [Outcome::Copied { bytes: 0, eof: true }, Outcome::Synced]
        );

        // the middle operation fails after filling the pipe. no suffix bytes
        // may be written and the next plan must start with an empty pipe.
        (&src).rewind()?;
        let (invalid, _) = io::pipe()?;
        let next = memory()?;
        let err = io
            .submit([
                Op::copy_n(&src, &next, 1),
                Op::copy_n(&src, &invalid, 2),
                Op::copy_n(&src, &next, 3),
            ])
            .await
            .unwrap_err();
        assert_eq!(err.operation, Some(1));
        assert_eq!(err.source.raw_os_error(), Some(libc::EBADF));
        assert_eq!((&src).stream_position()?, 3);
        io.submit([Op::copy_n(&src, &next, 1)]).await?;
        assert_eq!(contents(&next)?, [input[0], input[3]]);
        Ok(report)
    })?;

    // verify boundaries and distinguish a byte limit from an observed EOF.
    assert!(contents(&header)? == input[..16]);
    assert!(contents(&body)? == input[16..]);
    assert!(
        matches!(report.results[0], Outcome::Ready(mask) if mask & libc::POLLIN as u32 != 0)
    );
    assert_eq!(report.results[1], Outcome::Copied { bytes: 16, eof: false });
    assert_eq!(
        report.results[2],
        Outcome::Copied { bytes: input.len() as u64 - 16, eof: true }
    );
    assert_eq!(report.results[3], Outcome::Synced);
    Ok(report)
}

fn payload() -> Vec<u8> {
    (0..1_048_593u32).map(|i| (i % 251) as u8).collect()
}

fn main() -> Result<()> {
    let input = payload();
    let user = exercise(Backend::User, &input)?;
    let bpf = exercise(Backend::Bpf, &input)?;
    // identical logical outcomes are required even if the two drivers
    // observe different short I/O or syscall interruptions.
    assert_eq!(user.results, bpf.results);
    println!("verified split, EOF, indexed failure, skipped suffix and ring reuse");
    Ok(())
}

#[test]
fn user_plan() -> Result<()> {
    let report = exercise(Backend::User, &payload())?;
    // each completion requires a submission round trip in this driver.
    assert!(report.enters >= report.completions && report.grows > 0);
    Ok(())
}

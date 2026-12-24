//! Long-running Git batch child with piped stdin/stdout and null stderr.

use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout};

/// A long-running Git child with piped input and output.
///
/// The child implements [`Read`], [`BufRead`], and [`Write`]. Its standard
/// error is null: batch protocols report protocol errors on standard output,
/// and an unpiped error stream cannot deadlock the child while the Bridge is
/// waiting for an answer. Dropping the child closes its input and terminates
/// it if it does not exit by itself.
#[derive(Debug)]
pub struct Batch {
    child: Child,
    stdin: Option<BufWriter<ChildStdin>>,
    stdout: BufReader<ChildStdout>,
}

impl Batch {
    pub(super) fn new(child: Child, stdin: ChildStdin, stdout: ChildStdout) -> Self {
        Self {
            child,
            stdin: Some(BufWriter::new(stdin)),
            stdout: BufReader::new(stdout),
        }
    }
}

impl Read for Batch {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stdout.read(buf)
    }
}

impl BufRead for Batch {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.stdout.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.stdout.consume(amt);
    }
}

impl Write for Batch {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.stdin {
            Some(stdin) => stdin.write(buf),
            None => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "batch stdin is closed",
            )),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.stdin {
            Some(stdin) => stdin.flush(),
            None => Ok(()),
        }
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.flush();
            drop(stdin);
        }
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        for delay_ms in [0u64, 1, 2, 5, 10, 20, 50] {
            if delay_ms == 0 {
                std::thread::yield_now();
            } else {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            }
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

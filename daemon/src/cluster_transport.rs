//! Fixed-endpoint, deadline-bound transport; qconn never receives arbitrary shell text.
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};
use voboost_qconn::{protected, Error, TypedQconn};

type Result<T> = std::result::Result<T, String>;
type TransferResult<T> = std::result::Result<T, Error>;
const ENDPOINT: &str = "172.16.100.22:8000";

struct BoundedStream {
    stream: TcpStream,
    deadline: Instant,
}
impl BoundedStream {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .map(|d| d.min(Duration::from_secs(5)))
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "Cluster transfer deadline"))
    }
}
impl Read for BoundedStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(out)
    }
}
impl Write for BoundedStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

pub(crate) struct Transport {
    deadline: Instant,
    cancelled: Option<Box<dyn Fn() -> bool>>,
}
pub(crate) const CANCELLED: &str = "Cluster install interrupted; authority retained";
pub(crate) const TRANSFER_DEADLINE: &str = "Cluster transfer deadline exceeded; authority retained";

impl Transport {
    pub(crate) fn new(budget: Duration) -> Self {
        Self {
            deadline: Instant::now() + budget,
            cancelled: None,
        }
    }
    pub(crate) fn cancel_when(&mut self, cancelled: impl Fn() -> bool + 'static) {
        self.cancelled = Some(Box::new(cancelled));
    }
    pub(crate) fn remaining(&self) -> Result<Duration> {
        self.remaining_typed().map_err(String::from)
    }

    pub(crate) fn remaining_typed(&self) -> TransferResult<Duration> {
        if self.cancelled.as_ref().is_some_and(|cancelled| cancelled()) {
            return Err(Error::io(io::ErrorKind::Interrupted, CANCELLED));
        }
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| Error::io(io::ErrorKind::TimedOut, TRANSFER_DEADLINE))
    }

    fn connect(&self) -> TransferResult<TypedQconn<BoundedStream, BoundedStream>> {
        let address: SocketAddr = ENDPOINT
            .parse()
            .map_err(|_| Error::rejected("fixed Cluster endpoint invalid"))?;
        let stream = TcpStream::connect_timeout(
            &address,
            self.remaining_typed()?.min(Duration::from_secs(2)),
        )
        .map_err(|error| Error::from(error).context("Cluster qconn connect"))?;
        let writer = stream
            .try_clone()
            .map_err(|error| Error::from(error).context("Cluster qconn clone socket"))?;
        Ok(TypedQconn::new(
            BoundedStream {
                stream,
                deadline: self.deadline,
            },
            BoundedStream {
                stream: writer,
                deadline: self.deadline,
            },
        ))
    }

    pub(crate) fn receipt(&self, executable: &str, argv: &[&str]) -> Result<Vec<u8>> {
        self.receipt_typed(executable, argv).map_err(String::from)
    }

    pub(crate) fn receipt_typed(&self, executable: &str, argv: &[&str]) -> TransferResult<Vec<u8>> {
        self.connect()?.launch_receipt(executable, argv)
    }

    pub(crate) fn absent(&self, path: &str) -> Result<bool> {
        self.absent_typed(path).map_err(String::from)
    }

    pub(crate) fn absent_typed(&self, path: &str) -> TransferResult<bool> {
        let mut wire = self.connect()?;
        wire.begin_file()?;
        wire.probe_absent(path, protected::NOFOLLOW)
    }

    pub(crate) fn reboot(&self) -> Result<()> {
        self.reboot_typed().map_err(String::from)
    }

    pub(crate) fn reboot_typed(&self) -> TransferResult<()> {
        self.connect()?
            .launch("/bin/shutdown", &["/bin/shutdown", "-S", "reboot"])
            .map(|_| ())
    }

    pub(crate) fn read(&self, path: &str, maximum: usize) -> Result<Vec<u8>> {
        self.read_typed(path, maximum).map_err(String::from)
    }

    pub(crate) fn read_typed(&self, path: &str, maximum: usize) -> TransferResult<Vec<u8>> {
        let mut wire = self.connect()?;
        wire.begin_file()?;
        protected::read_file_typed(&mut wire, path, maximum)
    }

    pub(crate) fn upload_typed(&self, path: &str, bytes: &[u8], mode: u32) -> TransferResult<()> {
        let maximum = crate::config::MAX_NATIVE_EXECUTABLE_BYTES;
        if bytes.is_empty() || bytes.len() > maximum || !matches!(mode, 0o600 | 0o700) {
            return Err(Error::rejected("Cluster upload outside bound"));
        }
        let mut wire = self.connect()?;
        wire.begin_file()?;
        protected::upload_resumable_typed(&mut wire, path, bytes, mode, maximum)
    }

    pub(crate) fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.rename_typed(from, to).map_err(String::from)
    }

    pub(crate) fn rename_typed(&self, from: &str, to: &str) -> TransferResult<()> {
        let mut wire = self.connect()?;
        wire.begin_file()?;
        wire.rename(from, to)
    }
}

impl voboost_qconn::bootstrap::Transport for Transport {
    fn protect_bootstrap_staging(&mut self) -> Result<()> {
        let readonly =
            voboost_qconn::install_staging::verify(|command, args| self.receipt(command, args))?;
        if readonly {
            let mut wire = self.connect()?;
            wire.begin_file()?;
            wire.probe_readonly_startup()?;
        }
        Ok(())
    }

    fn remove_owned_file(&mut self, path: &str) -> Result<()> {
        let mut wire = self.connect()?;
        wire.begin_file()?;
        wire.remove(path).map_err(String::from)
    }

    fn probe_absent(&mut self, path: &str) -> Result<bool> {
        self.absent(path)
    }

    fn read(&mut self, path: &str, maximum: usize) -> Result<Vec<u8>> {
        Transport::read(self, path, maximum)
    }

    fn read_boot_identity(&mut self, path: &str) -> Result<Vec<u8>> {
        let mut wire = self.connect()?;
        wire.begin_file()?;
        protected::read_boot_identity_typed(&mut wire, path).map_err(String::from)
    }

    fn upload(&mut self, path: &str, bytes: &[u8], mode: u32) -> Result<()> {
        let mut wire = self.connect()?;
        wire.begin_file()?;
        protected::upload_resumable_typed(
            &mut wire,
            path,
            bytes,
            mode,
            protected::MAX_BOOTSTRAP_ARTIFACT,
        )
        .map_err(String::from)
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        Transport::rename(self, from, to)
    }

    fn launch(&mut self, executable: &str, argv: &[&str]) -> Result<()> {
        self.connect()?
            .launch_complete(executable, argv)
            .map(|_| ())
            .map_err(String::from)
    }

    fn dispatch_reboot(&mut self) -> Result<()> {
        self.reboot()
    }

    fn launch_receipt(&mut self, executable: &str, argv: &[&str]) -> Result<Vec<u8>> {
        self.receipt(executable, argv)
    }

    fn cancelled(&self) -> bool {
        self.remaining().is_err()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expired_budget_never_connects() {
        let transport = Transport {
            deadline: Instant::now() - Duration::from_secs(1),
            cancelled: None,
        };
        assert!(transport.remaining().is_err());
        assert!(transport.connect().is_err());
    }
}

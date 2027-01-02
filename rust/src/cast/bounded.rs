//! Absolute deadlines and cancellation at the socket boundary beneath rustls.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use super::IO_POLL;

#[derive(Clone, Debug)]
pub(super) struct Control(Arc<State>);

#[derive(Debug)]
struct State {
    cancelled: AtomicBool,
    deadline: Mutex<Instant>,
    socket: Mutex<Option<TcpStream>>,
}

impl Control {
    pub(super) fn new(deadline: Instant) -> Self {
        Self(Arc::new(State {
            cancelled: AtomicBool::new(false),
            deadline: Mutex::new(deadline),
            socket: Mutex::new(None),
        }))
    }

    pub(super) fn arm(&self, deadline: Instant) -> io::Result<()> {
        self.check()?;
        *self
            .0
            .deadline
            .lock()
            .map_err(|_| io::Error::other("deadline lock poisoned"))? = deadline;
        self.check()
    }

    pub(super) fn check(&self) -> io::Result<()> {
        if self.0.cancelled.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "Cast operation cancelled",
            ));
        }
        Ok(())
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.check()?;
        let deadline = *self
            .0
            .deadline
            .lock()
            .map_err(|_| io::Error::other("deadline lock poisoned"))?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "Cast operation deadline exceeded")
            })?;
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Cast operation deadline exceeded",
            ));
        }
        Ok(remaining.min(IO_POLL))
    }

    pub(super) fn register(&self, socket: &TcpStream) -> io::Result<()> {
        let mut slot = self
            .0
            .socket
            .lock()
            .map_err(|_| io::Error::other("socket lock poisoned"))?;
        self.check()?;
        *slot = Some(socket.try_clone()?);
        self.check()?;
        Ok(())
    }

    pub(super) fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::Release);
        if let Ok(slot) = self.0.socket.lock()
            && let Some(socket) = slot.as_ref()
        {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
}

#[derive(Debug)]
pub(super) struct Socket {
    socket: TcpStream,
    control: Control,
}

impl Socket {
    pub(super) fn new(socket: TcpStream, control: Control) -> io::Result<Self> {
        control.register(&socket)?;
        Ok(Self { socket, control })
    }
}

impl Read for Socket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket
            .set_read_timeout(Some(self.control.remaining()?))?;
        let count = self.socket.read(buf)?;
        self.control.remaining()?;
        Ok(count)
    }
}

impl Write for Socket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            self.socket
                .set_write_timeout(Some(self.control.remaining()?))?;
            match self.socket.write(buf) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Ok(count) => {
                    self.control.remaining()?;
                    return Ok(count);
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.control.check()?;
        self.socket.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn cancellation_stops_rustls_handshake_worker() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let (mut server, _) = listener.accept()?;
        server.set_read_timeout(Some(Duration::from_secs(2)))?;
        let control = Control::new(Instant::now() + Duration::from_secs(30));
        let worker_control = control.clone();
        let (finished, result) = std::sync::mpsc::sync_channel(1);
        let worker = thread::spawn(move || -> anyhow::Result<()> {
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(rust_cast::NoCertificateVerification))
            .with_no_client_auth();
            let mut connection = rustls::ClientConnection::new(
                Arc::new(config),
                rustls::pki_types::ServerName::from(std::net::IpAddr::V4(
                    std::net::Ipv4Addr::LOCALHOST,
                )),
            )?;
            let mut socket = Socket::new(client, worker_control)?;
            let error = connection
                .complete_io(&mut socket)
                .expect_err("must cancel handshake");
            finished.send(error.kind())?;
            Ok(())
        });
        let mut hello = [0; 1024];
        assert!(server.read(&mut hello)? > 0);
        control.cancel();
        assert_eq!(
            result.recv_timeout(Duration::from_secs(2))?,
            io::ErrorKind::ConnectionAborted
        );
        worker
            .join()
            .map_err(|_| io::Error::other("worker panicked"))??;
        Ok(())
    }

    #[test]
    fn rustls_handshake_partial_records_respect_absolute_deadline() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let (mut server, _) = listener.accept()?;
        let writer = thread::spawn(move || {
            let _ = server.write_all(&[22, 3, 3, 2, 0]);
            for _ in 0..512 {
                if server.write_all(&[0]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
        });
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(rust_cast::NoCertificateVerification))
        .with_no_client_auth();
        let mut connection = rustls::ClientConnection::new(
            Arc::new(config),
            rustls::pki_types::ServerName::from(std::net::IpAddr::V4(
                std::net::Ipv4Addr::LOCALHOST,
            )),
        )?;
        let control = Control::new(Instant::now() + Duration::from_millis(200));
        let mut socket = Socket::new(client, control.clone())?;
        let start = Instant::now();
        let error = loop {
            match connection.complete_io(&mut socket) {
                Ok(_) if connection.is_handshaking() => continue,
                Ok(_) => anyhow::bail!("partial TLS record unexpectedly succeeded"),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) && start.elapsed() < Duration::from_millis(200) =>
                {
                    continue;
                }
                Err(error) => break error,
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
        control.cancel();
        writer
            .join()
            .map_err(|_| io::Error::other("writer panicked"))?;
        Ok(())
    }

    #[test]
    fn slow_draining_peer_cannot_extend_write_deadline() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let (mut server, _) = listener.accept()?;
        let reader = thread::spawn(move || {
            let mut byte = [0; 1];
            for _ in 0..200 {
                if server.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
        });
        let deadline = Instant::now() + Duration::from_millis(250);
        let control = Control::new(deadline);
        let mut socket = Socket::new(client, control.clone())?;
        let start = Instant::now();
        let result = socket.write_all(&vec![0; 32 * 1024 * 1024]);
        let error = result.expect_err("slow peer must not accept an unbounded write");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= Duration::from_millis(150));
        assert!(start.elapsed() < Duration::from_secs(2));
        control.cancel();
        reader
            .join()
            .map_err(|_| io::Error::other("reader panicked"))?;
        Ok(())
    }
}

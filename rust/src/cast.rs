//! Discovery and bounded control of Google Cast receivers.
//!
//! Discovery does not authenticate receiver identity. Every connection requires
//! Cast device authentication before any application or media command is sent.

mod bounded;
mod device_auth;
mod transport;

use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use mdns_sd::{ServiceDaemon, ServiceEvent};
use rustls::{ClientConfig, ClientConnection, StreamOwned, pki_types::ServerName};
use serde_json::Value;

const SERVICE: &str = "_googlecast._tcp.local.";
const IO_POLL: Duration = Duration::from_millis(100);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
// Allow for TLS handshake plus launching the default receiver.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(42);
const OPERATION_TIMEOUT: Duration = Duration::from_secs(16);

/// A discovered receiver. Discovery does not authenticate its identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Device {
    /// User-facing name from the receiver's mDNS record.
    pub name: String,
    /// IPv4 address announced by the receiver.
    pub address: IpAddr,
    /// Cast protocol port announced by the receiver.
    pub port: u16,
}

/// Browse the local network for up to `timeout`. This is a blocking operation.
///
/// # Errors
/// Returns an error if the mDNS service cannot be started or browsed.
pub fn discover(timeout: Duration) -> Result<Vec<Device>> {
    let daemon = ServiceDaemon::new().context("start mDNS service")?;
    let events = daemon
        .browse(SERVICE)
        .context("browse Chromecast devices")?;
    let start = Instant::now();
    let mut devices = Vec::new();
    while let Some(remaining) = timeout.checked_sub(start.elapsed()) {
        let Ok(event) = events.recv_timeout(remaining) else {
            break;
        };
        if let ServiceEvent::ServiceResolved(info) = event {
            let Some(address) = info.get_addresses_v4().into_iter().min() else {
                continue;
            };
            let device = Device {
                name: info
                    .get_property_val_str("fn")
                    .unwrap_or(&info.fullname)
                    .to_owned(),
                address: IpAddr::V4(address),
                port: info.port,
            };
            if !devices
                .iter()
                .any(|d: &Device| d.address == device.address && d.port == device.port)
            {
                devices.push(device);
            }
        }
    }
    let _ = daemon.stop_browse(SERVICE);
    let _ = daemon.shutdown();
    devices.sort_by(|a, b| a.name.cmp(&b.name).then(a.address.cmp(&b.address)));
    Ok(devices)
}

fn tls_stream(
    device: &Device,
    control: &bounded::Control,
) -> Result<StreamOwned<ClientConnection, bounded::Socket>> {
    let builder = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("configure TLS versions")?;
    // Cast receivers use self-signed TLS certificates. This provisional verifier
    // still checks handshake signatures; no commands are sent until the Cast
    // challenge cryptographically authenticates this exact TLS certificate.
    let config = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(rust_cast::NoCertificateVerification))
        .with_no_client_auth();
    let name = ServerName::from(device.address);
    let mut connection =
        ClientConnection::new(Arc::new(config), name).context("configure Cast TLS")?;
    control.check().context("Cast connection cancelled")?;
    let socket = TcpStream::connect_timeout(
        &SocketAddr::new(device.address, device.port),
        CONNECT_TIMEOUT,
    )
    .context("connect to Cast receiver")?;
    let mut socket =
        bounded::Socket::new(socket, control.clone()).context("register Cast socket")?;
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    control
        .arm(deadline)
        .context("set TLS handshake deadline")?;
    while connection.is_handshaking() {
        anyhow::ensure!(Instant::now() < deadline, "Cast TLS handshake timed out");
        match connection.complete_io(&mut socket) {
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error).context("Cast TLS handshake"),
        }
    }
    anyhow::ensure!(Instant::now() < deadline, "Cast TLS handshake timed out");
    control.check().context("Cast connection cancelled")?;
    Ok(StreamOwned::new(connection, socket))
}

/// Whether an error represents a rejected command that leaves the session usable.
///
/// This includes local validation failures and correlated receiver rejections,
/// even when additional `anyhow` context was attached. Transport failures and
/// timeouts are not recoverable; reconnect before issuing further commands.
#[must_use]
pub fn is_recoverable(error: &anyhow::Error) -> bool {
    error.downcast_ref::<transport::Recoverable>().is_some()
}

/// Cast media stream type declared in the LOAD request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MediaStreamType {
    /// A finite, buffered media resource.
    Buffered,
    /// A live resource of unknown or indefinite duration.
    Live,
}

/// A connection with a single background owner that services Cast heartbeats.
///
/// A disconnected session is not reused: create a new `Session` to reconnect.
#[derive(Debug)]
pub struct Session {
    requests: mpsc::SyncSender<transport::Request>,
    control: bounded::Control,
}

impl Session {
    /// Authenticate the Cast receiver and start its default media application.
    ///
    /// # Errors
    /// Returns an error if the connection, verification or application launch fails.
    pub fn connect(device: &Device) -> Result<Self> {
        Self::open(device)
    }

    fn open(device: &Device) -> Result<Self> {
        Self::open_with_timeout(device, STARTUP_TIMEOUT)
    }

    fn open_with_timeout(device: &Device, timeout: Duration) -> Result<Self> {
        let device = device.clone();
        let control = bounded::Control::new(Instant::now() + timeout);
        let worker_control = control.clone();
        let (requests, receiver) = mpsc::sync_channel(1);
        let (ready, wait) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("humbra-cast".into())
            .spawn(move || match tls_stream(&device, &worker_control) {
                Ok(stream) => {
                    let leaf = stream
                        .conn
                        .peer_certificates()
                        .and_then(|chain| chain.first())
                        .map(|cert| cert.as_ref().to_vec());
                    match leaf {
                        Some(leaf) => {
                            transport::run(stream, &leaf, ready, receiver, worker_control)
                        }
                        None => {
                            let _ =
                                ready.send(Err(anyhow!("Cast receiver sent no TLS certificate")));
                        }
                    }
                }
                Err(error) => {
                    let _ = ready.send(Err(error));
                }
            })
            .context("start Cast worker")?;
        match wait.recv_timeout(timeout) {
            Ok(Ok(())) => Ok(Self { requests, control }),
            Ok(Err(error)) => Err(error),
            Err(error) => {
                control.cancel();
                Err(error).context("Cast connection timed out or worker stopped")
            }
        }
    }

    fn command(&mut self, command: transport::Command) -> Result<Value> {
        let (reply, response) = mpsc::sync_channel(1);
        self.requests
            .try_send(transport::Request { command, reply })
            .map_err(|error| match error {
                mpsc::TrySendError::Full(_) => {
                    anyhow!("Cast worker is busy; reconnect if it does not recover")
                }
                mpsc::TrySendError::Disconnected(_) => {
                    anyhow!("Cast receiver disconnected; reconnect to continue")
                }
            })?;
        match response.recv_timeout(OPERATION_TIMEOUT) {
            Ok(result) => result,
            Err(error) => {
                self.control.cancel();
                Err(error).context("Cast request timed out or connection closed")
            }
        }
    }

    /// Load a media URL on the receiver.
    ///
    /// # Errors
    /// Returns an error on communication failure or if no media session is returned.
    pub fn load(&mut self, url: &str, content_type: &str) -> Result<()> {
        self.load_with_stream_type(url, content_type, MediaStreamType::Buffered)
    }

    /// Load a media URL with an explicit Cast stream type.
    ///
    /// # Errors
    /// Returns an error on communication failure or if no media session is returned.
    pub fn load_with_stream_type(
        &mut self,
        url: &str,
        content_type: &str,
        stream_type: MediaStreamType,
    ) -> Result<()> {
        self.command(transport::Command::Load(
            url.to_owned(),
            content_type.to_owned(),
            stream_type,
        ))
        .map(|_| ())
    }
    /// Pause the active media session.
    ///
    /// # Errors
    /// Returns an error if media has not been loaded or the command fails.
    pub fn pause(&mut self) -> Result<()> {
        self.command(transport::Command::Pause).map(|_| ())
    }
    /// Resume the active media session.
    ///
    /// # Errors
    /// Returns an error if media has not been loaded or the command fails.
    pub fn play(&mut self) -> Result<()> {
        self.command(transport::Command::Play).map(|_| ())
    }
    /// Stop the active media session.
    ///
    /// # Errors
    /// Returns an error if media has not been loaded or the command fails.
    pub fn stop(&mut self) -> Result<()> {
        self.command(transport::Command::Stop).map(|_| ())
    }
    /// Seek to an absolute position in seconds.
    ///
    /// # Errors
    /// Returns an error if the time is invalid, media is not loaded, or the request fails.
    pub fn seek(&mut self, seconds: f64) -> Result<()> {
        self.command(transport::Command::Seek(seconds)).map(|_| ())
    }
    /// Request the receiver's current media status as a Cast JSON message.
    ///
    /// # Errors
    /// Returns an error if the request fails or the receiver disconnects.
    pub fn status(&mut self) -> Result<Value> {
        self.command(transport::Command::Status)
    }
}

#[cfg(test)]
mod tls_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};

    use openssl::{
        asn1::Asn1Time,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::{X509, X509NameBuilder},
    };
    use protobuf::Message;
    use rust_cast::cast::cast_channel::{
        CastMessage,
        cast_message::{PayloadType, ProtocolVersion},
    };
    use rustls::{
        ServerConfig, ServerConnection,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    };

    #[test]
    #[ignore = "manual local network discovery; requires multicast access"]
    fn manual_local_network_discovery() -> Result<()> {
        let devices = discover(Duration::from_secs(5))?;
        println!("discovered {} Cast receivers", devices.len());
        Ok(())
    }

    fn server_config() -> Result<Arc<ServerConfig>> {
        let key = PKey::from_rsa(Rsa::generate(2048)?)?;
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_text("CN", "untrusted-test-receiver")?;
        let name = name.build();
        let mut cert = X509::builder()?;
        cert.set_version(2)?;
        cert.set_subject_name(&name)?;
        cert.set_issuer_name(&name)?;
        cert.set_pubkey(&key)?;
        let not_before = Asn1Time::days_from_now(0)?;
        let not_after = Asn1Time::days_from_now(1)?;
        cert.set_not_before(&not_before)?;
        cert.set_not_after(&not_after)?;
        cert.sign(&key, MessageDigest::sha256())?;
        let cert = CertificateDer::from(cert.build().to_der()?);
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.private_key_to_pkcs8()?));
        let config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
        Ok(Arc::new(config))
    }

    fn accept_with_deadline(listener: &TcpListener) -> Result<TcpStream> {
        listener.set_nonblocking(true)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match listener.accept() {
                Ok((socket, _)) => return Ok(socket),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(error) => return Err(error).context("test receiver accept"),
            }
        }
    }

    fn drip_until_closed(socket: &mut TcpStream, data: &[u8]) -> Result<bool> {
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        for byte in data {
            match socket.write_all(&[*byte]) {
                Ok(()) => thread::sleep(Duration::from_millis(10)),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    return Ok(true);
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(false)
    }

    #[test]
    fn startup_timeout_cancels_trickled_tls_handshake() -> Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let server = thread::spawn(move || -> Result<bool> {
            let mut socket = accept_with_deadline(&listener)?;
            socket.write_all(&[22, 3, 3, 2, 0])?;
            drip_until_closed(&mut socket, &[0; 512])
        });
        let device = Device {
            name: "slow handshake".into(),
            address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
        };
        let start = Instant::now();
        let error = Session::open_with_timeout(&device, Duration::from_millis(500))
            .expect_err("slow handshake must time out");
        assert!(format!("{error:#}").contains("timed out"));
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(
            server.join().map_err(|_| anyhow!("server panicked"))??,
            "startup timeout must shut down socket"
        );
        Ok(())
    }

    #[test]
    fn startup_timeout_cancels_trickled_tls_application_record() -> Result<()> {
        let config = server_config()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let server = thread::spawn(move || -> Result<bool> {
            let socket = accept_with_deadline(&listener)?;
            socket.set_read_timeout(Some(Duration::from_secs(2)))?;
            let connection = ServerConnection::new(config)?;
            let mut tls = StreamOwned::new(connection, socket);
            let mut prefix = [0_u8; 4];
            tls.read_exact(&mut prefix)?;
            let mut challenge = vec![0; usize::try_from(u32::from_be_bytes(prefix))?];
            tls.read_exact(&mut challenge)?;
            // Construct a complete encrypted TLS record, but drip it byte by byte.
            tls.conn.writer().write_all(&[0_u8; 2048])?;
            let mut encrypted = Vec::new();
            while tls.conn.wants_write() {
                tls.conn.write_tls(&mut encrypted)?;
            }
            drip_until_closed(&mut tls.sock, &encrypted)
        });
        let device = Device {
            name: "slow encrypted record".into(),
            address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
        };
        let start = Instant::now();
        let error = Session::open_with_timeout(&device, Duration::from_millis(800))
            .expect_err("trickled record must time out");
        assert!(format!("{error:#}").contains("timed out"));
        assert!(start.elapsed() < Duration::from_secs(3));
        assert!(
            server.join().map_err(|_| anyhow!("server panicked"))??,
            "startup timeout must shut down socket"
        );
        Ok(())
    }

    #[test]
    fn invalid_device_proof_never_sends_launch_or_movie_url_over_tls() -> Result<()> {
        let config = server_config()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let server = thread::spawn(move || -> Result<()> {
            let socket = accept_with_deadline(&listener)?;
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
            socket.set_write_timeout(Some(Duration::from_secs(3)))?;
            let connection = ServerConnection::new(config)?;
            let mut tls = StreamOwned::new(connection, socket);
            let mut prefix = [0_u8; 4];
            tls.read_exact(&mut prefix)?;
            let length = usize::try_from(u32::from_be_bytes(prefix))?;
            anyhow::ensure!(length <= 1024 * 1024, "bad client frame");
            let mut frame = vec![0; length];
            tls.read_exact(&mut frame)?;
            let challenge = CastMessage::parse_from_bytes(&frame)?;
            assert_eq!(
                challenge.namespace(),
                "urn:x-cast:com.google.cast.tp.deviceauth"
            );
            assert_eq!(challenge.payload_type(), PayloadType::BINARY);
            let mut bad = CastMessage::new();
            bad.set_protocol_version(ProtocolVersion::CASTV2_1_0);
            bad.set_source_id("receiver-0".into());
            bad.set_destination_id("sender-0".into());
            bad.set_namespace("urn:x-cast:com.google.cast.tp.deviceauth".into());
            bad.set_payload_type(PayloadType::BINARY);
            bad.set_payload_binary(vec![0]);
            let body = bad.write_to_bytes()?;
            tls.write_all(&u32::try_from(body.len())?.to_be_bytes())?;
            tls.write_all(&body)?;
            tls.flush()?;
            let mut unexpected = [0; 1];
            match tls.read(&mut unexpected) {
                Ok(0) => Ok(()),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                    ) =>
                {
                    Ok(())
                }
                other => Err(anyhow!(
                    "received data or timed out after rejecting proof: {other:?}"
                )),
            }
        });
        let device = Device {
            name: "untrusted test receiver".into(),
            address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
        };
        let error =
            Session::connect(&device).expect_err("invalid device proof must not authenticate");
        assert!(format!("{error:#}").contains("authentication failed"));
        server
            .join()
            .map_err(|_| anyhow!("test server panicked"))??;
        Ok(())
    }
}

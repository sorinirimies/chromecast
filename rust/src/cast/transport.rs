//! Bounded Cast framing and the single-owner session event loop.

use std::io::{self, Read, Write};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use protobuf::Message;
use rust_cast::cast::cast_channel::{
    CastMessage,
    cast_message::{PayloadType, ProtocolVersion},
};
use serde_json::{Value, json};

const MAX_FRAME: usize = 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(12);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(15);
const RECEIVER: &str = "receiver-0";
const SENDER: &str = "sender-0";
const CONNECTION: &str = "urn:x-cast:com.google.cast.tp.connection";
const HEARTBEAT: &str = "urn:x-cast:com.google.cast.tp.heartbeat";
const DEVICE_AUTH: &str = "urn:x-cast:com.google.cast.tp.deviceauth";
const RECEIVER_NS: &str = "urn:x-cast:com.google.cast.receiver";
const MEDIA: &str = "urn:x-cast:com.google.cast.media";

#[derive(Debug)]
pub(super) struct Recoverable(String);

impl std::fmt::Display for Recoverable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Recoverable {}

pub(super) enum Command {
    Load(String, String, super::MediaStreamType),
    Pause,
    Play,
    Stop,
    Seek(f64),
    Status,
}

pub(super) struct Request {
    pub command: Command,
    pub reply: SyncSender<Result<Value>>,
}

struct Transport<S> {
    stream: S,
    control: super::bounded::Control,
    deadline: Instant,
    received: Vec<u8>,
    next_id: u64,
    request_timeout: Duration,
    next_ping: Instant,
    outstanding_ping: Option<Instant>,
    app_transport: String,
    app_session: String,
    media_session: Option<i64>,
}

impl<S: Read + Write> Transport<S> {
    fn new(stream: S, control: super::bounded::Control) -> Self {
        Self {
            stream,
            control,
            deadline: Instant::now() + REQUEST_TIMEOUT,
            received: Vec::new(),
            next_id: 1,
            request_timeout: REQUEST_TIMEOUT,
            next_ping: Instant::now() + HEARTBEAT_INTERVAL,
            outstanding_ping: None,
            app_transport: String::new(),
            app_session: String::new(),
            media_session: None,
        }
    }

    fn send(&mut self, namespace: &str, destination: &str, payload: &Value) -> Result<()> {
        let mut message = CastMessage::new();
        message.set_protocol_version(ProtocolVersion::CASTV2_1_0);
        message.set_source_id(SENDER.to_owned());
        message.set_destination_id(destination.to_owned());
        message.set_namespace(namespace.to_owned());
        message.set_payload_type(PayloadType::STRING);
        message.set_payload_utf8(payload.to_string());
        self.send_frame(&message)
    }

    fn send_frame(&mut self, message: &CastMessage) -> Result<()> {
        self.control
            .arm(self.deadline)
            .context("Cast write cancelled")?;
        let bytes = message.write_to_bytes().context("encode Cast message")?;
        ensure!(bytes.len() <= MAX_FRAME, "Cast message exceeds frame limit");
        let len = u32::try_from(bytes.len()).context("Cast frame length")?;
        self.stream
            .write_all(&len.to_be_bytes())
            .context("write Cast frame length")?;
        self.stream.write_all(&bytes).context("write Cast frame")?;
        self.stream.flush().context("flush Cast frame")?;
        Ok(())
    }

    fn read_frame(&mut self) -> Result<Option<CastMessage>> {
        // Preserve partial frames over timeout: TLS/TCP may split at any byte.
        if self.received.len() >= 4 {
            let size =
                u32::from_be_bytes(self.received[..4].try_into().context("frame prefix")?) as usize;
            ensure!(
                size > 0 && size <= MAX_FRAME,
                "invalid Cast frame length {size}"
            );
            if self.received.len() >= size + 4 {
                // proto2 `required` fields that carry their default value may be
                // omitted by another implementation. Decode structurally and apply
                // the proto2 defaults, matching the Blood decoder and Chromium's
                // tolerant readers, instead of refusing the frame.
                let mut frame = CastMessage::default();
                frame
                    .merge_from_bytes(&self.received[4..size + 4])
                    .context("decode Cast frame")?;
                self.received.drain(..size + 4);
                frame
                    .protocol_version
                    .get_or_insert(::protobuf::EnumOrUnknown::new(ProtocolVersion::CASTV2_1_0));
                frame
                    .payload_type
                    .get_or_insert(::protobuf::EnumOrUnknown::new(PayloadType::STRING));
                ensure!(
                    frame
                        .protocol_version
                        .as_ref()
                        .is_some_and(|version| version.value() == 0)
                        && !frame.continued()
                        && !frame.has_remaining_length(),
                    "unsupported Cast protocol framing"
                );
                return Ok(Some(frame));
            }
        }
        self.control
            .arm(self.deadline)
            .context("Cast read cancelled")?;
        let mut bytes = [0_u8; 8192];
        match self.stream.read(&mut bytes) {
            Ok(0) => bail!("Cast receiver disconnected"),
            Ok(n) => self.received.extend_from_slice(&bytes[..n]),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error).context("read Cast frame"),
        }
        ensure!(
            self.received.len() <= MAX_FRAME + 4 + 8192,
            "Cast receive buffer exceeded limit"
        );
        Ok(None)
    }

    fn pump(&mut self) -> Result<Option<(String, Value)>> {
        let now = Instant::now();
        if self
            .outstanding_ping
            .is_some_and(|sent| now.duration_since(sent) >= HEARTBEAT_TIMEOUT)
        {
            bail!("Cast heartbeat timed out");
        }
        if now >= self.next_ping {
            self.send(HEARTBEAT, RECEIVER, &json!({"type":"PING"}))?;
            if self.outstanding_ping.is_none() {
                self.outstanding_ping = Some(now);
            }
            self.next_ping = now + HEARTBEAT_INTERVAL;
        }
        let Some(message) = self.read_frame()? else {
            return Ok(None);
        };
        // Only accept a message addressed to this sender, on an expected channel.
        if message.destination_id() != SENDER && message.destination_id() != "*" {
            return Ok(None);
        }
        let namespace = message.namespace();
        let source = message.source_id();
        let active_app = !self.app_transport.is_empty() && source == self.app_transport;
        let expected = (namespace == HEARTBEAT || namespace == RECEIVER_NS) && source == RECEIVER
            || namespace == MEDIA && active_app
            || namespace == CONNECTION
                && (source == RECEIVER || active_app)
                && message.destination_id() == SENDER;
        if !expected || message.payload_type() != PayloadType::STRING {
            return Ok(None);
        }
        let payload: Value =
            serde_json::from_str(message.payload_utf8()).context("invalid Cast JSON")?;
        if namespace == HEARTBEAT && message.source_id() == RECEIVER {
            match payload.get("type").and_then(Value::as_str) {
                Some("PING") => self.send(HEARTBEAT, RECEIVER, &json!({"type":"PONG"}))?,
                Some("PONG") => self.outstanding_ping = None,
                _ => {}
            }
            return Ok(None);
        }
        if namespace == CONNECTION && payload.get("type").and_then(Value::as_str) == Some("CLOSE") {
            bail!("Cast receiver closed the channel");
        }
        if namespace == RECEIVER_NS && message.source_id() == RECEIVER
            || namespace == MEDIA && message.source_id() == self.app_transport
        {
            return Ok(Some((namespace.to_owned(), payload)));
        }
        Ok(None)
    }

    fn request(&mut self, namespace: &str, destination: &str, mut payload: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .context("Cast request ID exhausted")?;
        payload["requestId"] = json!(id);
        let deadline = Instant::now() + self.request_timeout;
        self.deadline = deadline;
        self.send(namespace, destination, &payload)?;
        while Instant::now() < deadline {
            if let Some((response_namespace, value)) = self.pump()? {
                ensure!(Instant::now() < deadline, "Cast request timed out");
                if response_namespace != namespace
                    || value.get("requestId").and_then(Value::as_u64) != Some(id)
                {
                    continue;
                }
                match value.get("type").and_then(Value::as_str) {
                    Some("RECEIVER_STATUS" | "MEDIA_STATUS") => return Ok(value),
                    Some(
                        "LAUNCH_ERROR"
                        | "LOAD_FAILED"
                        | "LOAD_CANCELLED"
                        | "INVALID_REQUEST"
                        | "INVALID_PLAYER_STATE"
                        | "ERROR",
                    ) => {
                        return Err(Recoverable(format!(
                            "Cast receiver rejected request: {value}"
                        ))
                        .into());
                    }
                    _ => {}
                }
            }
        }
        bail!("Cast request timed out")
    }

    fn authenticate(&mut self, peer_der: &[u8]) -> Result<()> {
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce)
            .map_err(|error| anyhow!("cannot generate Cast challenge nonce: {error}"))?;
        let mut message = CastMessage::new();
        message.set_protocol_version(ProtocolVersion::CASTV2_1_0);
        message.set_source_id(SENDER.to_owned());
        message.set_destination_id(RECEIVER.to_owned());
        message.set_namespace(DEVICE_AUTH.to_owned());
        message.set_payload_type(PayloadType::BINARY);
        message.set_payload_binary(super::device_auth::challenge(&nonce)?);
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        self.deadline = deadline;
        self.send_frame(&message)?;
        while Instant::now() < deadline {
            if let Some(response) = self.read_frame()? {
                if response.source_id() != RECEIVER
                    || response.destination_id() != SENDER
                    || response.namespace() != DEVICE_AUTH
                {
                    continue;
                }
                ensure!(
                    response.payload_type() == PayloadType::BINARY && response.has_payload_binary(),
                    "invalid Cast authentication response"
                );
                ensure!(
                    Instant::now() < deadline,
                    "Cast receiver authentication timed out"
                );
                super::device_auth::verify(
                    peer_der,
                    &nonce,
                    response.payload_binary(),
                    std::time::SystemTime::now(),
                )
                .context("Cast receiver authentication failed")?;
                self.control
                    .check()
                    .context("Cast authentication cancelled")?;
                ensure!(
                    Instant::now() < deadline,
                    "Cast receiver authentication timed out"
                );
                return Ok(());
            }
        }
        bail!("Cast receiver authentication timed out")
    }

    fn start(&mut self) -> Result<()> {
        self.control.check().context("Cast startup cancelled")?;
        self.deadline = Instant::now() + REQUEST_TIMEOUT;
        self.send(CONNECTION, RECEIVER, &json!({"type":"CONNECT","origin":{}}))?;
        self.control
            .check()
            .context("Cast startup cancelled before launch")?;
        let response = self.request(
            RECEIVER_NS,
            RECEIVER,
            json!({"type":"LAUNCH","appId":"CC1AD845"}),
        )?;
        let app = response
            .pointer("/status/applications")
            .and_then(Value::as_array)
            .and_then(|apps| {
                apps.iter()
                    .find(|app| app.get("appId").and_then(Value::as_str) == Some("CC1AD845"))
            })
            .context("default media receiver was not launched")?;
        self.app_transport = app
            .get("transportId")
            .and_then(Value::as_str)
            .context("missing application transport ID")?
            .to_owned();
        self.app_session = app
            .get("sessionId")
            .and_then(Value::as_str)
            .context("missing application session ID")?
            .to_owned();
        self.control
            .check()
            .context("Cast startup cancelled before application connect")?;
        self.deadline = Instant::now() + REQUEST_TIMEOUT;
        self.send(
            CONNECTION,
            &self.app_transport.clone(),
            &json!({"type":"CONNECT","origin":{}}),
        )?;
        Ok(())
    }

    fn execute(&mut self, command: Command) -> Result<Value> {
        let destination = self.app_transport.clone();
        let value = match command {
            Command::Load(url, content_type, stream_type) => {
                let kind = match stream_type {
                    super::MediaStreamType::Buffered => "BUFFERED",
                    super::MediaStreamType::Live => "LIVE",
                };
                json!({"type":"LOAD", "sessionId": self.app_session, "autoplay": true, "currentTime": 0, "media": {"contentId":url,"contentType":content_type,"streamType":kind}})
            }
            Command::Status => json!({"type":"GET_STATUS"}),
            Command::Pause | Command::Play | Command::Stop | Command::Seek(_) => {
                let id = self
                    .media_session
                    .ok_or_else(|| Recoverable("no active media session".into()))?;
                match command {
                    Command::Pause => json!({"type":"PAUSE","mediaSessionId":id}),
                    Command::Play => json!({"type":"PLAY","mediaSessionId":id}),
                    Command::Stop => json!({"type":"STOP","mediaSessionId":id}),
                    Command::Seek(seconds) => {
                        if !seconds.is_finite() || seconds < 0.0 {
                            return Err(Recoverable(
                                "seek position must be finite and nonnegative".into(),
                            )
                            .into());
                        }
                        json!({"type":"SEEK","mediaSessionId":id,"currentTime":seconds})
                    }
                    _ => return Err(anyhow!("invalid command")),
                }
            }
        };
        let is_stop = value["type"] == "STOP";
        let is_load = value["type"] == "LOAD";
        let response = self.request(MEDIA, &destination, value)?;
        let status = response
            .get("status")
            .and_then(Value::as_array)
            .and_then(|s| s.first());
        if is_load {
            self.media_session = Some(
                status
                    .and_then(|s| s.get("mediaSessionId"))
                    .and_then(Value::as_i64)
                    .context("receiver returned no media session")?,
            );
        } else if is_stop {
            self.media_session = None;
        }
        Ok(response)
    }
}

struct ShutdownOnDrop(super::bounded::Control);

impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

pub(super) fn run<S: Read + Write>(
    stream: S,
    peer_der: &[u8],
    ready: SyncSender<Result<()>>,
    requests: Receiver<Request>,
    control: super::bounded::Control,
) {
    let _shutdown = ShutdownOnDrop(control.clone());
    let mut transport = Transport::new(stream, control);
    if let Err(error) = transport.authenticate(peer_der) {
        let _ = ready.send(Err(error));
        return;
    }
    run_authenticated(transport, ready, requests);
}

fn run_authenticated<S: Read + Write>(
    mut transport: Transport<S>,
    ready: SyncSender<Result<()>>,
    requests: Receiver<Request>,
) {
    if let Err(error) = transport.start() {
        let _ = ready.send(Err(error));
        return;
    }
    if ready.send(Ok(())).is_err() {
        return;
    }
    loop {
        match requests.try_recv() {
            Ok(request) => {
                let result = transport.execute(request.command);
                // Correlated rejections and local validation do not desynchronise
                // the stream. Transport/protocol failures and timeouts do.
                let failed = result
                    .as_ref()
                    .err()
                    .is_some_and(|error| !super::is_recoverable(error));
                let _ = request.reply.send(result);
                if failed {
                    break;
                }
            }
            Err(mpsc::TryRecvError::Disconnected) => break,
            Err(mpsc::TryRecvError::Empty) => {}
        }
        transport.deadline = Instant::now() + super::IO_POLL;
        if transport.pump().is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    fn read_message(stream: &mut TcpStream) -> Result<(CastMessage, Value)> {
        let mut length = [0; 4];
        stream.read_exact(&mut length)?;
        let mut frame = vec![0; u32::from_be_bytes(length) as usize];
        stream.read_exact(&mut frame)?;
        let mut message = CastMessage::default();
        message.merge_from_bytes(&frame)?;
        let payload = serde_json::from_str(message.payload_utf8())?;
        Ok((message, payload))
    }

    fn response(
        stream: &mut TcpStream,
        source: &str,
        namespace: &str,
        payload: Value,
        fragment: bool,
    ) -> Result<()> {
        let mut message = CastMessage::new();
        message.set_protocol_version(ProtocolVersion::CASTV2_1_0);
        message.set_source_id(source.to_owned());
        message.set_destination_id(SENDER.to_owned());
        message.set_namespace(namespace.to_owned());
        message.set_payload_type(PayloadType::STRING);
        message.set_payload_utf8(payload.to_string());
        let frame = message.write_to_bytes()?;
        let mut bytes = u32::try_from(frame.len())?.to_be_bytes().to_vec();
        bytes.extend(frame);
        if fragment {
            for chunk in bytes.chunks(3) {
                stream.write_all(chunk)?;
                thread::sleep(Duration::from_millis(1));
            }
        } else {
            stream.write_all(&bytes)?;
        }
        Ok(())
    }

    fn pair() -> Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let (server, _) = listener.accept()?;
        client.set_read_timeout(Some(Duration::from_millis(30)))?;
        client.set_write_timeout(Some(Duration::from_secs(2)))?;
        server.set_read_timeout(Some(Duration::from_secs(3)))?;
        server.set_write_timeout(Some(Duration::from_secs(3)))?;
        Ok((client, server))
    }

    fn start_server(stream: &mut TcpStream) -> Result<()> {
        let (_, connect) = read_message(stream)?;
        assert_eq!(connect["type"], "CONNECT");
        let (_, launch) = read_message(stream)?;
        assert_eq!(launch["type"], "LAUNCH");
        response(
            stream,
            RECEIVER,
            RECEIVER_NS,
            json!({"type":"RECEIVER_STATUS", "requestId": launch["requestId"], "status":{"applications":[{"appId":"CC1AD845","transportId":"app-1","sessionId":"session-1"}]}}),
            true,
        )?;
        let (frame, connect) = read_message(stream)?;
        assert_eq!(frame.destination_id(), "app-1");
        assert_eq!(connect["type"], "CONNECT");
        Ok(())
    }

    #[test]
    fn fragmented_reply_unsolicited_status_and_ping_do_not_steal_request() -> Result<()> {
        let (client, mut server) = pair()?;
        let server_thread = thread::spawn(move || -> Result<()> {
            start_server(&mut server)?;
            let (frame, load) = read_message(&mut server)?;
            assert_eq!(frame.destination_id(), "app-1");
            assert_eq!(load["type"], "LOAD");
            assert_eq!(load["media"]["streamType"], "LIVE");
            assert_eq!(
                load["media"]["contentType"],
                "application/vnd.apple.mpegurl"
            );
            assert_eq!(load["currentTime"], 0);
            response(
                &mut server,
                "app-1",
                MEDIA,
                json!({"type":"MEDIA_STATUS","requestId":999,"status":[]}),
                false,
            )?;
            response(
                &mut server,
                RECEIVER,
                HEARTBEAT,
                json!({"type":"PING"}),
                true,
            )?;
            let (pong_frame, pong) = read_message(&mut server)?;
            assert_eq!(pong_frame.namespace(), HEARTBEAT);
            assert_eq!(pong["type"], "PONG");
            response(
                &mut server,
                "app-1",
                MEDIA,
                json!({"type":"MEDIA_STATUS","requestId":load["requestId"],"status":[{"mediaSessionId":17}]}),
                true,
            )?;
            let (_, seek) = read_message(&mut server)?;
            assert_eq!(seek["type"], "SEEK");
            assert_eq!(seek["mediaSessionId"], 17);
            assert_eq!(seek["currentTime"], 5.5);
            response(
                &mut server,
                "app-1",
                MEDIA,
                json!({"type":"MEDIA_STATUS","requestId":seek["requestId"],"status":[]}),
                false,
            )?;
            Ok(())
        });
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (tx, rx) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            run_authenticated(
                Transport::new(
                    client,
                    super::super::bounded::Control::new(Instant::now() + REQUEST_TIMEOUT),
                ),
                ready_tx,
                rx,
            )
        });
        ready_rx.recv_timeout(Duration::from_secs(3))??;
        let (reply, result) = mpsc::sync_channel(1);
        tx.send(Request {
            command: Command::Load(
                "http://example/movie.m3u8".into(),
                "application/vnd.apple.mpegurl".into(),
                super::super::MediaStreamType::Live,
            ),
            reply,
        })?;
        result.recv_timeout(Duration::from_secs(3))??;
        let (reply, result) = mpsc::sync_channel(1);
        tx.send(Request {
            command: Command::Seek(5.5),
            reply,
        })?;
        result.recv_timeout(Duration::from_secs(3))??;
        drop(tx);
        worker.join().map_err(|_| anyhow!("worker panicked"))?;
        server_thread
            .join()
            .map_err(|_| anyhow!("server panicked"))??;
        Ok(())
    }

    #[test]
    fn idle_connection_responds_to_receiver_ping() -> Result<()> {
        let (client, mut server) = pair()?;
        let server_thread = thread::spawn(move || -> Result<()> {
            start_server(&mut server)?;
            response(
                &mut server,
                RECEIVER,
                HEARTBEAT,
                json!({"type":"PING"}),
                false,
            )?;
            let (_, pong) = read_message(&mut server)?;
            assert_eq!(pong["type"], "PONG");
            Ok(())
        });
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (tx, rx) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            run_authenticated(
                Transport::new(
                    client,
                    super::super::bounded::Control::new(Instant::now() + REQUEST_TIMEOUT),
                ),
                ready_tx,
                rx,
            )
        });
        ready_rx.recv_timeout(Duration::from_secs(3))??;
        server_thread
            .join()
            .map_err(|_| anyhow!("server panicked"))??;
        drop(tx);
        worker.join().map_err(|_| anyhow!("worker panicked"))?;
        Ok(())
    }

    #[test]
    fn receiver_ping_timeout_and_request_deadline_are_bounded() -> Result<()> {
        let (client, mut server) = pair()?;
        let mut transport = Transport::new(
            client,
            super::super::bounded::Control::new(Instant::now() + REQUEST_TIMEOUT),
        );
        transport.request_timeout = Duration::from_millis(150);
        let started = Instant::now();
        let error = transport
            .request(RECEIVER_NS, RECEIVER, json!({"type":"GET_STATUS"}))
            .expect_err("silent receiver must time out");
        assert!(error.to_string().contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(2));
        let (_, request) = read_message(&mut server)?;
        assert_eq!(request["type"], "GET_STATUS");
        transport.outstanding_ping = Some(Instant::now() - HEARTBEAT_TIMEOUT);
        assert!(
            transport
                .pump()
                .expect_err("missing PONG must fail")
                .to_string()
                .contains("heartbeat")
        );
        Ok(())
    }

    #[test]
    fn periodic_ping_is_sent_and_matching_pong_clears_deadline() -> Result<()> {
        let (client, mut server) = pair()?;
        let mut transport = Transport::new(
            client,
            super::super::bounded::Control::new(Instant::now() + REQUEST_TIMEOUT),
        );
        transport.next_ping = Instant::now();
        transport.pump()?;
        let (frame, ping) = read_message(&mut server)?;
        assert_eq!(frame.namespace(), HEARTBEAT);
        assert_eq!(ping["type"], "PING");
        assert!(transport.outstanding_ping.is_some());
        response(
            &mut server,
            RECEIVER,
            HEARTBEAT,
            json!({"type":"PONG"}),
            false,
        )?;
        let deadline = Instant::now() + Duration::from_secs(2);
        while transport.outstanding_ping.is_some() && Instant::now() < deadline {
            transport.pump()?;
        }
        assert!(transport.outstanding_ping.is_none());
        Ok(())
    }

    #[test]
    fn oversized_frame_is_rejected_without_allocation() -> Result<()> {
        let (client, mut server) = pair()?;
        let mut transport = Transport::new(
            client,
            super::super::bounded::Control::new(Instant::now() + REQUEST_TIMEOUT),
        );
        let size = u32::try_from(MAX_FRAME + 1)?;
        server.write_all(&size.to_be_bytes())?;
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match transport.pump() {
                Err(error) => {
                    assert!(error.to_string().contains("frame length"));
                    break;
                }
                Ok(_) if Instant::now() >= deadline => bail!("oversized frame was not rejected"),
                Ok(_) => {}
            }
        }
        Ok(())
    }

    #[test]
    fn mid_request_disconnect_is_reported_and_requires_reconnect() -> Result<()> {
        let (client, mut server) = pair()?;
        let server_thread = thread::spawn(move || -> Result<()> {
            start_server(&mut server)?;
            let (_, load) = read_message(&mut server)?;
            assert_eq!(load["type"], "LOAD");
            // Prefix of a valid frame followed by EOF: incomplete replies must not
            // be mistaken for success or leave the request waiting forever.
            server.write_all(&20_u32.to_be_bytes())?;
            server.write_all(&[8, 0])?;
            Ok(())
        });
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (tx, rx) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            run_authenticated(
                Transport::new(
                    client,
                    super::super::bounded::Control::new(Instant::now() + REQUEST_TIMEOUT),
                ),
                ready_tx,
                rx,
            )
        });
        ready_rx.recv_timeout(Duration::from_secs(3))??;
        let (reply, result) = mpsc::sync_channel(1);
        tx.send(Request {
            command: Command::Load(
                "http://example/movie".into(),
                "video/mp4".into(),
                super::super::MediaStreamType::Buffered,
            ),
            reply,
        })?;
        assert!(
            format!(
                "{:#}",
                result
                    .recv_timeout(Duration::from_secs(3))?
                    .expect_err("EOF must fail")
            )
            .contains("disconnected")
        );
        worker.join().map_err(|_| anyhow!("worker panicked"))?;
        assert!(
            tx.send(Request {
                command: Command::Status,
                reply: mpsc::sync_channel(1).0
            })
            .is_err()
        );
        server_thread
            .join()
            .map_err(|_| anyhow!("server panicked"))??;
        Ok(())
    }

    #[test]
    fn cancelled_start_never_emits_connect_or_launch() -> Result<()> {
        let (client, mut server) = pair()?;
        let control = super::super::bounded::Control::new(Instant::now() + REQUEST_TIMEOUT);
        let mut transport = Transport::new(client, control.clone());
        control.cancel();
        assert!(transport.start().is_err());
        server.set_read_timeout(Some(Duration::from_millis(150)))?;
        let mut byte = [0; 1];
        let error = server
            .read(&mut byte)
            .expect_err("cancelled start sent data");
        assert!(matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
        Ok(())
    }

    #[test]
    fn unrelated_routes_are_ignored_and_rejected_command_can_be_retried() -> Result<()> {
        let (client, mut server) = pair()?;
        let server_thread = thread::spawn(move || -> Result<()> {
            start_server(&mut server)?;
            let (_, load) = read_message(&mut server)?;
            assert_eq!(load["type"], "LOAD");
            // Bad JSON from an unrelated route must not be parsed.
            let mut unrelated = CastMessage::new();
            unrelated.set_protocol_version(ProtocolVersion::CASTV2_1_0);
            unrelated.set_source_id("stranger".into());
            unrelated.set_destination_id(SENDER.into());
            unrelated.set_namespace("urn:x-cast:unknown".into());
            unrelated.set_payload_type(PayloadType::STRING);
            unrelated.set_payload_utf8("not JSON".into());
            let data = unrelated.write_to_bytes()?;
            server.write_all(&u32::try_from(data.len())?.to_be_bytes())?;
            server.write_all(&data)?;
            response(
                &mut server,
                "stranger",
                CONNECTION,
                json!({"type":"CLOSE"}),
                false,
            )?;
            unrelated.set_source_id("app-1".into());
            unrelated.set_destination_id("*".into());
            unrelated.set_namespace(CONNECTION.into());
            unrelated.set_payload_utf8(json!({"type":"CLOSE"}).to_string());
            let data = unrelated.write_to_bytes()?;
            server.write_all(&u32::try_from(data.len())?.to_be_bytes())?;
            server.write_all(&data)?;
            response(
                &mut server,
                "app-1",
                MEDIA,
                json!({"type":"ERROR","requestId":load["requestId"]}),
                false,
            )?;
            let (_, retry) = read_message(&mut server)?;
            assert_eq!(retry["type"], "LOAD");
            response(
                &mut server,
                "app-1",
                MEDIA,
                json!({"type":"MEDIA_STATUS","requestId":retry["requestId"],"status":[{"mediaSessionId":17}]}),
                false,
            )?;
            let (_, status) = read_message(&mut server)?;
            assert_eq!(status["type"], "GET_STATUS");
            response(
                &mut server,
                "app-1",
                MEDIA,
                json!({"type":"MEDIA_STATUS","requestId":status["requestId"],"status":[]}),
                false,
            )?;
            Ok(())
        });
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (tx, rx) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            run_authenticated(
                Transport::new(
                    client,
                    super::super::bounded::Control::new(Instant::now() + REQUEST_TIMEOUT),
                ),
                ready_tx,
                rx,
            )
        });
        ready_rx.recv_timeout(Duration::from_secs(3))??;
        let (reply, result) = mpsc::sync_channel(1);
        tx.send(Request {
            command: Command::Pause,
            reply,
        })?;
        let error = result
            .recv_timeout(Duration::from_secs(3))?
            .expect_err("pause before load must be rejected");
        assert!(super::super::is_recoverable(&error.context("control")));
        assert!(!super::super::is_recoverable(
            &anyhow!("connection failed").context("control")
        ));
        for attempt in 0..2 {
            let (reply, result) = mpsc::sync_channel(1);
            tx.send(Request {
                command: Command::Load(
                    "http://example/movie".into(),
                    "video/mp4".into(),
                    super::super::MediaStreamType::Buffered,
                ),
                reply,
            })?;
            let result = result.recv_timeout(Duration::from_secs(3))?;
            if attempt == 0 {
                let error = result.expect_err("receiver must reject the first load");
                assert!(super::super::is_recoverable(&error.context("load")));
            } else {
                result?;
            }
        }
        let (reply, result) = mpsc::sync_channel(1);
        tx.send(Request {
            command: Command::Seek(f64::NAN),
            reply,
        })?;
        assert!(result.recv_timeout(Duration::from_secs(3))?.is_err());
        let (reply, result) = mpsc::sync_channel(1);
        tx.send(Request {
            command: Command::Status,
            reply,
        })?;
        result.recv_timeout(Duration::from_secs(3))??;
        drop(tx);
        worker.join().map_err(|_| anyhow!("worker panicked"))?;
        server_thread
            .join()
            .map_err(|_| anyhow!("server panicked"))??;
        Ok(())
    }

    #[test]
    fn receiver_error_and_disconnect_are_reported() -> Result<()> {
        let (client, mut server) = pair()?;
        let server_thread = thread::spawn(move || -> Result<()> {
            start_server(&mut server)?;
            let (_, load) = read_message(&mut server)?;
            response(
                &mut server,
                "app-1",
                MEDIA,
                json!({"type":"LOAD_FAILED","requestId":load["requestId"]}),
                false,
            )?;
            Ok(())
        });
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (tx, rx) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            run_authenticated(
                Transport::new(
                    client,
                    super::super::bounded::Control::new(Instant::now() + REQUEST_TIMEOUT),
                ),
                ready_tx,
                rx,
            )
        });
        ready_rx.recv_timeout(Duration::from_secs(3))??;
        let (reply, result) = mpsc::sync_channel(1);
        tx.send(Request {
            command: Command::Load(
                "http://example/movie".into(),
                "video/mp4".into(),
                super::super::MediaStreamType::Live,
            ),
            reply,
        })?;
        assert!(result.recv_timeout(Duration::from_secs(3))?.is_err());
        worker.join().map_err(|_| anyhow!("worker panicked"))?;
        assert!(
            tx.send(Request {
                command: Command::Status,
                reply: mpsc::sync_channel(1).0
            })
            .is_err()
        );
        server_thread
            .join()
            .map_err(|_| anyhow!("server panicked"))??;
        Ok(())
    }
}

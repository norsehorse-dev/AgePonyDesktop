//! Delivery of a key transfer over the local network (3.0.0 RC5).
//!
//! This is the one module in AgePony that opens a socket, and it only ever
//! does so while the user has the Receive keys or Send keys screen open and
//! has asked for the direct route. `tests/no_network.rs` holds the rest of
//! the code to that: `std::net` appears nowhere else.
//!
//! The receiving side listens on a TCP port and puts everything the sender
//! needs in its QR code: the one-time `age1pq1` recipient, a random 16-byte
//! token, the port and its local addresses. The sender encrypts the transfer
//! to that recipient exactly as for the file route, connects, and pushes the
//! ciphertext. The network only ever carries ciphertext; the token just stops
//! anyone else on the network from filling the receiver's slot.
//!
//! Framing is RelayPony's wire protocol v1, the same as the phones'
//! `LanTransfer`: frames are `type(1) | length(4, big-endian) | payload`.
//!
//! ```text
//! sender   -> HELLO(v1, scheme age, device name, handle = token hex)
//! sender   -> FILE_BEGIN(u64 size) FILE_CHUNK* FILE_END(sha256) DONE
//! receiver -> ACK(1 byte: 1 accepted, 0 refused)
//! ```

use crate::error::{CoreError, Result};
use sha2::{Digest as _, Sha256};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq as _;

const HELLO: u8 = 0x01;
const FILE_BEGIN: u8 = 0x03;
const FILE_CHUNK: u8 = 0x04;
const FILE_END: u8 = 0x05;
const ACK: u8 = 0x06;
const DONE: u8 = 0x07;
const WIRE_VERSION: u8 = 1;
const SCHEME_AGE: u8 = 0x01;
const CHUNK: usize = 64 * 1024;
const PREFIX: &str = "AGEPONY:XFER1/";

/// Bytes in the token.
pub const TOKEN_SIZE: usize = 16;
/// Largest transfer taken or sent directly.
pub const MAX_BYTES: usize = 16 * 1024 * 1024;
/// HELLO with the right token must arrive within this long of connecting.
pub const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
/// Once the token checks out, the whole transfer must arrive within this long.
pub const TRANSFER_DEADLINE: Duration = Duration::from_secs(120);
/// Connections served at once; the oldest one without a valid token makes
/// room for a new one.
pub const MAX_CONNECTIONS: usize = 4;
const IDLE_READ: Duration = Duration::from_secs(30);
const ACCEPT_POLL: Duration = Duration::from_millis(100);

/// Why a direct transfer did not go through, for the screen to put in words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The text is not a receive code.
    NotAnInvite,
    /// It is a receive code, but damaged.
    DamagedInvite,
    /// The other side did not speak the protocol.
    Protocol,
    /// Too large to send directly.
    TooLarge,
    /// The other side closed the connection.
    Closed,
    /// The other side refused the transfer.
    Refused,
    /// No address in the code could be reached.
    Unreachable,
    /// The wait was cancelled, or nothing arrived in time.
    Stopped,
}

fn fail(reason: Reason) -> CoreError {
    let words = match reason {
        Reason::NotAnInvite => "That isn't an AgePony receive code.",
        Reason::DamagedInvite => "That receive code is damaged.",
        Reason::Protocol => "The other device sent something AgePony does not understand.",
        Reason::TooLarge => "The transfer is too large to send directly.",
        Reason::Closed => "The other device closed the connection.",
        Reason::Refused => {
            "The other device refused the transfer. Start Receive keys again there and \
             use the new code."
        }
        Reason::Unreachable => {
            "Couldn't reach the other device. Put both on the same Wi-Fi or network."
        }
        Reason::Stopped => "No transfer arrived.",
    };
    CoreError::Transfer {
        reason,
        message: words.to_owned(),
    }
}

/// What the receiver's QR code carries. Encoded upper-case in the QR
/// alphanumeric character set
/// (`AGEPONY:XFER1/<RECIPIENT>/<TOKEN HEX>/<PORT>/<IP>+<IP>`), which keeps the
/// roughly 2000-character post-quantum recipient in a scannable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    /// The one-time recipient, lower case.
    pub recipient: String,
    /// The token the sender has to present.
    pub token: [u8; TOKEN_SIZE],
    /// The listening port.
    pub port: u16,
    /// The receiver's local addresses.
    pub hosts: Vec<String>,
}

impl Invite {
    /// The text of the code.
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "{PREFIX}{}/{}/{}/{}",
            self.recipient.trim(),
            hex(&self.token),
            self.port,
            self.hosts.join("+")
        )
        .to_uppercase()
    }

    /// Whether `s` looks like a receive code at all.
    #[must_use]
    pub fn is_invite(s: &str) -> bool {
        s.trim().to_uppercase().starts_with(PREFIX)
    }

    /// Read a receive code.
    ///
    /// # Errors
    ///
    /// [`CoreError::Transfer`] with [`Reason::NotAnInvite`] or
    /// [`Reason::DamagedInvite`].
    pub fn decode(s: &str) -> Result<Self> {
        let t = s.trim().to_uppercase();
        let rest = t
            .strip_prefix(PREFIX)
            .ok_or_else(|| fail(Reason::NotAnInvite))?;
        let parts: Vec<&str> = rest.split('/').collect();
        let [recipient, token, port, hosts] = parts.as_slice() else {
            return Err(fail(Reason::DamagedInvite));
        };
        let token = unhex(token).ok_or_else(|| fail(Reason::DamagedInvite))?;
        let port: u16 = port.parse().map_err(|_| fail(Reason::DamagedInvite))?;
        if port == 0 {
            return Err(fail(Reason::DamagedInvite));
        }
        // Only literal addresses: a receive code never makes AgePony look a
        // name up.
        let hosts: Vec<String> = hosts
            .split('+')
            .filter(|h| !h.trim().is_empty())
            .map(|h| h.trim().to_lowercase())
            .collect();
        if hosts.iter().any(|h| h.parse::<IpAddr>().is_err()) {
            return Err(fail(Reason::DamagedInvite));
        }
        Ok(Self {
            recipient: recipient.to_lowercase(),
            token,
            port,
            hosts,
        })
    }
}

/// A fresh random token.
#[must_use]
pub fn new_token() -> [u8; TOKEN_SIZE] {
    use rand_core::RngCore as _;
    let mut t = [0_u8; TOKEN_SIZE];
    rand_core::OsRng.fill_bytes(&mut t);
    t
}

/// Whether an address is on a private network (or this computer): the only
/// kind a receive code offers and the only kind a transfer is sent to.
#[must_use]
pub fn is_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let first = v6.segments().first().copied().unwrap_or(0);
            // fc00::/7 unique local, fe80::/10 link local.
            v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

/// This computer's addresses on private networks, for the receive code.
///
/// Found by asking the system which local address it would use to reach each
/// private range. A UDP socket is connected for this and nothing is sent on
/// it: connecting a UDP socket only picks a route.
#[must_use]
pub fn local_addresses() -> Vec<Ipv4Addr> {
    const PROBES: [[u8; 4]; 6] = [
        [192, 168, 0, 1],
        [192, 168, 1, 1],
        [10, 0, 0, 1],
        [10, 255, 255, 254],
        [172, 16, 0, 1],
        [172, 31, 255, 254],
    ];
    let mut out: Vec<Ipv4Addr> = Vec::new();
    for probe in PROBES {
        let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
            continue;
        };
        if socket.connect((Ipv4Addr::from(probe), 9)).is_err() {
            continue;
        }
        if let Ok(SocketAddr::V4(local)) = socket.local_addr() {
            let ip = *local.ip();
            if ip.is_private() && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

// ---- receiver -----------------------------------------------------------

/// A listener waiting for one transfer. Dropping it, or calling
/// [`Listener::stop`], closes the port.
pub struct Listener {
    port: u16,
    stop: Arc<AtomicBool>,
    outcome: Arc<Mutex<Option<Vec<u8>>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Listener {
    /// Listen on an ephemeral port for a sender presenting `token`.
    ///
    /// `accept` is handed the exact sealed bytes before the sender is told
    /// anything: return `true` to take them (the sender then hears
    /// "accepted"), `false` to refuse and keep waiting. Connections with the
    /// wrong token, or that break the protocol, are refused and the wait goes
    /// on. Each connection is served on its own thread, at most
    /// [`MAX_CONNECTIONS`] at once, and has to present the token within
    /// [`HANDSHAKE_DEADLINE`] of connecting, so one that trickles bytes, or
    /// never sends any, cannot hold the slot the real sender needs.
    ///
    /// # Errors
    ///
    /// I/O opening the port.
    pub fn open(
        bind: IpAddr,
        token: [u8; TOKEN_SIZE],
        accept: impl Fn(&[u8]) -> bool + Send + Sync + 'static,
    ) -> Result<Self> {
        Self::open_with(bind, token, accept, HANDSHAKE_DEADLINE, MAX_CONNECTIONS)
    }

    /// [`Listener::open`] with its limits exposed, for tests.
    ///
    /// # Errors
    ///
    /// I/O opening the port.
    pub fn open_with(
        bind: IpAddr,
        token: [u8; TOKEN_SIZE],
        accept: impl Fn(&[u8]) -> bool + Send + Sync + 'static,
        handshake: Duration,
        max_connections: usize,
    ) -> Result<Self> {
        let io = |source| CoreError::Io {
            path: std::path::PathBuf::from("network"),
            source,
        };
        let server = TcpListener::bind((bind, 0)).map_err(io)?;
        server.set_nonblocking(true).map_err(io)?;
        let port = server.local_addr().map_err(io)?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let outcome = Arc::new(Mutex::new(None));
        let session = Arc::new(Session {
            token,
            accept: Box::new(accept),
            handshake,
            taken: Mutex::new(false),
            conns: Mutex::new(Vec::new()),
            outcome: Arc::clone(&outcome),
            stop: Arc::clone(&stop),
        });
        let thread = std::thread::Builder::new()
            .name("agepony-xfer-listen".to_owned())
            .spawn(move || {
                while !session.stop.load(Ordering::SeqCst) {
                    match server.accept() {
                        Ok((socket, _)) => Session::admit(&session, socket, max_connections),
                        Err(_) => std::thread::sleep(ACCEPT_POLL),
                    }
                }
                session.shutdown();
            })
            .map_err(io)?;
        Ok(Self {
            port,
            stop,
            outcome,
            thread: Some(thread),
        })
    }

    /// The port being listened on.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The accepted transfer, once there is one. Taking it stops the listener.
    pub fn take(&mut self) -> Option<Vec<u8>> {
        let got = self.outcome.lock().ok()?.take();
        if got.is_some() {
            self.stop();
        }
        got
    }

    /// Block until a transfer is accepted or `limit` passes.
    ///
    /// # Errors
    ///
    /// [`CoreError::Transfer`] with [`Reason::Stopped`] when nothing arrived.
    pub fn wait(&mut self, limit: Duration) -> Result<Vec<u8>> {
        let until = Instant::now() + limit;
        loop {
            if let Some(bytes) = self.take() {
                return Ok(bytes);
            }
            if Instant::now() >= until {
                self.stop();
                return Err(fail(Reason::Stopped));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Close the port and every open connection.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Conn {
    socket: TcpStream,
    started: Instant,
    authenticated: Arc<AtomicBool>,
}

/// Decides whether the bytes a sender delivered are taken.
type Accept = Box<dyn Fn(&[u8]) -> bool + Send + Sync>;

struct Session {
    token: [u8; TOKEN_SIZE],
    accept: Accept,
    handshake: Duration,
    taken: Mutex<bool>,
    conns: Mutex<Vec<Conn>>,
    outcome: Arc<Mutex<Option<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
}

impl Session {
    fn admit(this: &Arc<Self>, socket: TcpStream, max: usize) {
        let Ok(mut conns) = this.conns.lock() else {
            return;
        };
        if this.stop.load(Ordering::SeqCst) {
            return;
        }
        conns.retain(|c| c.socket.peer_addr().is_ok() || c.authenticated.load(Ordering::SeqCst));
        if conns.len() >= max {
            let victim = conns
                .iter()
                .enumerate()
                .filter(|(_, c)| !c.authenticated.load(Ordering::SeqCst))
                .min_by_key(|(_, c)| c.started)
                .map(|(i, _)| i);
            let Some(i) = victim else {
                // Every slot is mid-transfer: the newcomer is turned away.
                let _ = socket.shutdown(std::net::Shutdown::Both);
                return;
            };
            let old = conns.remove(i);
            let _ = old.socket.shutdown(std::net::Shutdown::Both);
        }
        let Ok(served) = socket.try_clone() else {
            return;
        };
        let authenticated = Arc::new(AtomicBool::new(false));
        conns.push(Conn {
            socket,
            started: Instant::now(),
            authenticated: Arc::clone(&authenticated),
        });
        drop(conns);
        let session = Arc::clone(this);
        let spawned = std::thread::Builder::new()
            .name("agepony-xfer-conn".to_owned())
            .spawn(move || session.serve(served, &authenticated));
        if spawned.is_err() {
            // The clone was moved into the closure and dropped with it.
        }
    }

    fn serve(&self, socket: TcpStream, authenticated: &AtomicBool) {
        let _ = socket.set_nonblocking(false);
        let mut input = DeadlineInput {
            socket: &socket,
            deadline: Instant::now() + self.handshake,
        };
        let bytes = read_transfer(&mut input, &self.token, MAX_BYTES, authenticated).ok();
        let ok = bytes.as_deref().is_some_and(|b| self.take(b));
        let mut out = &socket;
        let _ = write_frame(&mut out, ACK, &[u8::from(ok)]);
        let _ = out.flush();
        if ok {
            if let (Ok(mut slot), Some(bytes)) = (self.outcome.lock(), bytes) {
                *slot = Some(bytes);
            }
        }
        let _ = socket.shutdown(std::net::Shutdown::Both);
        if let (Ok(mut conns), Ok(peer)) = (self.conns.lock(), socket.peer_addr()) {
            conns.retain(|c| c.socket.peer_addr().ok() != Some(peer));
        }
    }

    /// Hand `bytes` to `accept`, one connection at a time, until one is taken.
    fn take(&self, bytes: &[u8]) -> bool {
        let Ok(mut taken) = self.taken.lock() else {
            return false;
        };
        if *taken || self.stop.load(Ordering::SeqCst) {
            return false;
        }
        let ok = (self.accept)(bytes);
        if ok {
            *taken = true;
        }
        ok
    }

    fn shutdown(&self) {
        if let Ok(mut conns) = self.conns.lock() {
            for c in conns.drain(..) {
                let _ = c.socket.shutdown(std::net::Shutdown::Both);
            }
        }
    }
}

/// A socket's input with an overall deadline: each read waits at most until
/// the deadline (and at most [`IDLE_READ`]), so a sender that trickles bytes
/// is cut off on time and cannot reset a per-read timeout for ever.
struct DeadlineInput<'a> {
    socket: &'a TcpStream,
    deadline: Instant,
}

impl Read for DeadlineInput<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.socket.set_read_timeout(Some(left.min(IDLE_READ)))?;
        let mut s = self.socket;
        s.read(buf)
    }
}

fn protocol() -> CoreError {
    fail(Reason::Protocol)
}

fn read_transfer(
    input: &mut DeadlineInput<'_>,
    token: &[u8; TOKEN_SIZE],
    max_bytes: usize,
    authenticated: &AtomicBool,
) -> Result<Vec<u8>> {
    let (kind, hello) = read_frame(input, 4096)?.ok_or_else(protocol)?;
    if kind != HELLO {
        return Err(protocol());
    }
    let handle = parse_hello_handle(&hello)?;
    let want = hex(token);
    if !bool::from(handle.as_bytes().ct_eq(want.as_bytes())) {
        return Err(protocol());
    }
    authenticated.store(true, Ordering::SeqCst);
    input.deadline = Instant::now() + TRANSFER_DEADLINE;

    let (kind, begin) = read_frame(input, 64)?.ok_or_else(protocol)?;
    let size: [u8; 8] = begin.as_slice().try_into().map_err(|_| protocol())?;
    if kind != FILE_BEGIN {
        return Err(protocol());
    }
    let size = usize::try_from(u64::from_be_bytes(size)).map_err(|_| fail(Reason::TooLarge))?;
    if size > max_bytes {
        return Err(fail(Reason::TooLarge));
    }
    let mut body = Vec::with_capacity(size);
    loop {
        let (kind, payload) = read_frame(input, CHUNK)?.ok_or_else(protocol)?;
        match kind {
            FILE_CHUNK => {
                if body.len() + payload.len() > size {
                    return Err(protocol());
                }
                body.extend_from_slice(&payload);
            }
            FILE_END => {
                if body.len() != size
                    || !bool::from(Sha256::digest(&body).as_slice().ct_eq(&payload))
                {
                    return Err(protocol());
                }
                let (kind, _) = read_frame(input, 16)?.ok_or_else(protocol)?;
                if kind != DONE {
                    return Err(protocol());
                }
                return Ok(body);
            }
            _ => return Err(protocol()),
        }
    }
}

// ---- sender -------------------------------------------------------------

/// Deliver `sealed` to the receiver in `invite`, trying each advertised
/// address in turn. Returns normally only when the receiver acknowledged the
/// transfer. Show [`crate::portability::transfer_code`] over `sealed`
/// afterwards so the receiver can check it got this transfer and not someone
/// else's.
///
/// Only addresses on a private network are tried: a receive code cannot make
/// AgePony connect out to the internet.
///
/// # Errors
///
/// [`CoreError::Transfer`] with the reason.
pub fn send(invite: &Invite, sealed: &[u8], device_name: &str) -> Result<()> {
    if sealed.len() > MAX_BYTES {
        return Err(fail(Reason::TooLarge));
    }
    for host in &invite.hosts {
        let Ok(ip) = host.parse::<IpAddr>() else {
            continue;
        };
        if !is_local(&ip) {
            continue;
        }
        let Ok(socket) =
            TcpStream::connect_timeout(&SocketAddr::new(ip, invite.port), Duration::from_secs(5))
        else {
            continue;
        };
        return push(&socket, &invite.token, sealed, device_name);
    }
    Err(fail(Reason::Unreachable))
}

fn push(socket: &TcpStream, token: &[u8; TOKEN_SIZE], sealed: &[u8], name: &str) -> Result<()> {
    let closed = |_| fail(Reason::Closed);
    socket.set_read_timeout(Some(IDLE_READ)).map_err(closed)?;
    socket.set_write_timeout(Some(IDLE_READ)).map_err(closed)?;
    let mut out = std::io::BufWriter::new(socket);
    write_frame(&mut out, HELLO, &hello(name, &hex(token))).map_err(closed)?;
    write_frame(&mut out, FILE_BEGIN, &(sealed.len() as u64).to_be_bytes()).map_err(closed)?;
    for chunk in sealed.chunks(CHUNK) {
        write_frame(&mut out, FILE_CHUNK, chunk).map_err(closed)?;
    }
    write_frame(&mut out, FILE_END, &Sha256::digest(sealed)).map_err(closed)?;
    write_frame(&mut out, DONE, &[]).map_err(closed)?;
    out.flush().map_err(closed)?;
    drop(out);
    let mut input = socket;
    match read_frame(&mut input, 16) {
        Ok(Some((ACK, payload))) if payload.first() == Some(&1) => Ok(()),
        Ok(Some(_)) => Err(fail(Reason::Refused)),
        Ok(None) | Err(_) => Err(fail(Reason::Closed)),
    }
}

// ---- RelayPony framing --------------------------------------------------

fn hello(device_name: &str, handle: &str) -> Vec<u8> {
    let mut name = device_name.as_bytes();
    if name.len() > 200 {
        let mut end = 200;
        while !device_name.is_char_boundary(end) {
            end -= 1;
        }
        name = name.get(..end).unwrap_or_default();
    }
    let mut b = vec![WIRE_VERSION, SCHEME_AGE];
    b.extend_from_slice(&(name.len() as u16).to_be_bytes());
    b.extend_from_slice(name);
    b.extend_from_slice(&(handle.len() as u16).to_be_bytes());
    b.extend_from_slice(handle.as_bytes());
    b
}

fn parse_hello_handle(p: &[u8]) -> Result<String> {
    fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
        if rest.len() < n {
            return Err(protocol());
        }
        let (head, tail) = rest.split_at(n);
        *rest = tail;
        Ok(head)
    }
    fn len(rest: &mut &[u8]) -> Result<usize> {
        let b: [u8; 2] = take(rest, 2)?.try_into().map_err(|_| protocol())?;
        Ok(usize::from(u16::from_be_bytes(b)))
    }
    let mut rest = p;
    let head = take(&mut rest, 2)?;
    if head.first().is_none_or(|v| *v < 1) || head.get(1) != Some(&SCHEME_AGE) {
        return Err(protocol());
    }
    let n = len(&mut rest)?;
    take(&mut rest, n)?;
    let n = len(&mut rest)?;
    String::from_utf8(take(&mut rest, n)?.to_vec()).map_err(|_| protocol())
}

fn write_frame(out: &mut impl Write, kind: u8, payload: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(payload.len()).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    out.write_all(&[kind])?;
    out.write_all(&len.to_be_bytes())?;
    out.write_all(payload)
}

/// Read one frame, refusing a payload longer than `max`. `None` at a clean
/// end of stream.
fn read_frame(input: &mut impl Read, max: usize) -> Result<Option<(u8, Vec<u8>)>> {
    let mut kind = [0_u8; 1];
    match input.read(&mut kind) {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(_) => return Err(fail(Reason::Closed)),
    }
    let mut len = [0_u8; 4];
    input.read_exact(&mut len).map_err(|_| protocol())?;
    let len = usize::try_from(u32::from_be_bytes(len)).map_err(|_| protocol())?;
    if len > max {
        return Err(protocol());
    }
    let mut payload = vec![0_u8; len];
    input.read_exact(&mut payload).map_err(|_| protocol())?;
    Ok(Some((kind[0], payload)))
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, v| {
        let _ = write!(s, "{v:02x}");
        s
    })
}

fn unhex(s: &str) -> Option<[u8; TOKEN_SIZE]> {
    if s.len() != TOKEN_SIZE * 2 || !s.is_ascii() {
        return None;
    }
    let mut out = [0_u8; TOKEN_SIZE];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    fn invite(port: u16, token: [u8; TOKEN_SIZE]) -> Invite {
        Invite {
            recipient: "age1pq1example".to_owned(),
            token,
            port,
            hosts: vec!["127.0.0.1".to_owned()],
        }
    }

    #[test]
    fn invite_round_trips_and_stays_in_the_qr_alphanumeric_set() {
        let inv = Invite {
            recipient: "age1pq1qqqsexample".to_owned(),
            token: new_token(),
            port: 49152,
            hosts: vec!["192.168.1.20".to_owned(), "10.0.0.5".to_owned()],
        };
        let text = inv.encode();
        assert!(text.starts_with("AGEPONY:XFER1/AGE1PQ1QQQSEXAMPLE/"));
        assert!(
            text.chars()
                .all(|c| "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:".contains(c)),
            "{text}"
        );
        assert_eq!(Invite::decode(&text).unwrap(), inv);
        assert!(Invite::is_invite(&text.to_lowercase()));
        assert!(!Invite::is_invite("age1pq1..."));
        // Damaged codes, and a code that names a host instead of an address.
        for bad in [
            "AGEPONY:XFER1/AGE1/00/1/10.0.0.1",
            "AGEPONY:XFER1/AGE1/000102030405060708090A0B0C0D0E0F/0/10.0.0.1",
            "AGEPONY:XFER1/AGE1/000102030405060708090A0B0C0D0E0F/99999/10.0.0.1",
            "AGEPONY:XFER1/AGE1/000102030405060708090A0B0C0D0E0F/80/EXAMPLE.COM",
            "AGEPONY:XFER1/AGE1/000102030405060708090A0B0C0D0E0F/80",
        ] {
            assert!(Invite::decode(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn delivers_over_loopback_and_refuses_a_wrong_token() {
        let token = new_token();
        let mut listener = Listener::open(LOOPBACK, token, |_| true).unwrap();
        let port = listener.port();
        let sealed: Vec<u8> = (0..200_000_u32).map(|i| (i % 251) as u8).collect();

        let mut wrong = token;
        wrong[0] ^= 1;
        let err = send(&invite(port, wrong), &sealed, "test").unwrap_err();
        assert!(
            matches!(
                err,
                CoreError::Transfer {
                    reason: Reason::Refused | Reason::Closed,
                    ..
                }
            ),
            "{err:?}"
        );
        assert!(listener.take().is_none());

        send(&invite(port, token), &sealed, "test").unwrap();
        assert_eq!(listener.wait(Duration::from_secs(5)).unwrap(), sealed);
    }

    #[test]
    fn the_sender_only_hears_accepted_once_the_receiver_took_it() {
        let token = new_token();
        let mut listener =
            Listener::open(LOOPBACK, token, |bytes| bytes == b"the real one").unwrap();
        let port = listener.port();
        let err = send(&invite(port, token), b"a forgery", "test").unwrap_err();
        assert!(
            matches!(
                err,
                CoreError::Transfer {
                    reason: Reason::Refused,
                    ..
                }
            ),
            "{err:?}"
        );
        send(&invite(port, token), b"the real one", "test").unwrap();
        assert_eq!(
            listener.wait(Duration::from_secs(5)).unwrap(),
            b"the real one"
        );
        // Taken: the port is closed and a second sender gets nowhere.
        assert!(send(&invite(port, token), b"the real one", "test").is_err());
    }

    #[test]
    fn silent_connections_cannot_hold_the_slots() {
        let token = new_token();
        let mut listener =
            Listener::open_with(LOOPBACK, token, |_| true, Duration::from_millis(300), 2).unwrap();
        let port = listener.port();
        // More silent connections than there are slots.
        let idle: Vec<TcpStream> = (0..4)
            .map(|_| TcpStream::connect((LOOPBACK, port)).unwrap())
            .collect();
        std::thread::sleep(Duration::from_millis(250));
        send(&invite(port, token), b"sealed", "test").unwrap();
        assert_eq!(listener.wait(Duration::from_secs(5)).unwrap(), b"sealed");
        drop(idle);
    }

    #[test]
    fn a_transfer_too_large_or_misframed_is_refused() {
        let token = new_token();
        let mut listener = Listener::open(LOOPBACK, token, |_| true).unwrap();
        let port = listener.port();
        // Announces more than the limit.
        let socket = TcpStream::connect((LOOPBACK, port)).unwrap();
        let mut out = &socket;
        write_frame(&mut out, HELLO, &hello("x", &hex(&token))).unwrap();
        write_frame(&mut out, FILE_BEGIN, &(MAX_BYTES as u64 + 1).to_be_bytes()).unwrap();
        let mut input = &socket;
        let ack = read_frame(&mut input, 16).unwrap().unwrap();
        assert_eq!(ack, (ACK, vec![0]));
        // A checksum that does not match.
        let socket = TcpStream::connect((LOOPBACK, port)).unwrap();
        let mut out = &socket;
        write_frame(&mut out, HELLO, &hello("x", &hex(&token))).unwrap();
        write_frame(&mut out, FILE_BEGIN, &3_u64.to_be_bytes()).unwrap();
        write_frame(&mut out, FILE_CHUNK, b"abc").unwrap();
        write_frame(&mut out, FILE_END, &[0_u8; 32]).unwrap();
        write_frame(&mut out, DONE, &[]).unwrap();
        let mut input = &socket;
        assert_eq!(read_frame(&mut input, 16).unwrap().unwrap(), (ACK, vec![0]));
        assert!(listener.take().is_none());
        listener.stop();
        assert!(TcpStream::connect((LOOPBACK, port)).is_err());
    }

    #[test]
    fn only_private_addresses_are_local() {
        for yes in [
            "192.168.1.4",
            "10.1.2.3",
            "172.20.0.9",
            "127.0.0.1",
            "169.254.3.4",
            "fe80::1",
            "fd00::5",
            "::1",
        ] {
            assert!(is_local(&yes.parse().unwrap()), "{yes}");
        }
        for no in ["8.8.8.8", "172.32.0.1", "2001:db8::1", "100.64.0.1"] {
            assert!(!is_local(&no.parse().unwrap()), "{no}");
        }
        // An invite that only names a public address is never dialled.
        let inv = Invite {
            recipient: "age1".to_owned(),
            token: new_token(),
            port: 9,
            hosts: vec!["8.8.8.8".to_owned()],
        };
        let err = send(&inv, b"x", "test").unwrap_err();
        assert!(matches!(
            err,
            CoreError::Transfer {
                reason: Reason::Unreachable,
                ..
            }
        ));
        assert!(local_addresses().iter().all(Ipv4Addr::is_private));
    }
}

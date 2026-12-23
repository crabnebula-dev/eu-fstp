//! The client side of a witness connection, which the cell's and the
//! vault's witness links share (ADR-010 "Witnesses", R-NF-09).
//!
//! The witness closes a connection that sends no frame for
//! [`IDLE_TIMEOUT`], and a request written into it is lost. So a
//! [`ClientConn`] replaces a stream idle for [`REUSE_IDLE`] before sending.
//!
//! The network may still close a reused stream first. Then a [`retryable`]
//! request runs once more on a fresh connection. A timed-out or garbled
//! answer never runs again, since the witness may have acted on it.

use std::future::Future;
use std::io;
use std::time::{Duration, Instant};

use fstp_rt::{AsyncRead, AsyncWrite, Runtime};

use crate::message::WitnessMessage;
use crate::service::IDLE_TIMEOUT;
use crate::wire::{WireReply, WireRequest, decode_reply, encode_request, read_frame, write_frame};

/// How long a client may leave its stream unused and still send on it:
/// half the witness's [`IDLE_TIMEOUT`], so a stream is never reused near
/// the moment the witness closes it.
pub const REUSE_IDLE: Duration = Duration::from_secs(IDLE_TIMEOUT.as_secs() / 2);

/// The time limits of a client connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// How long one connection, handshake included, may take.
    pub connect: Duration,
    /// How long one exchange, request and reply, may take.
    pub exchange: Duration,
    /// How long the stream may stay unused before the next exchange
    /// opens a fresh connection instead. Below the witness's
    /// [`IDLE_TIMEOUT`].
    pub reuse_idle: Duration,
}

/// Why an exchange produced no reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientFault {
    /// The request does not encode. Nothing was sent.
    Encode,
    /// No usable answer: the connection failed, or the answer was lost,
    /// late or garbled. The witness's state is unknown.
    Unreachable,
}

/// How one attempt ended without a reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Missed {
    /// No connection could be opened.
    NoConnection,
    /// The stream closed or failed before a whole reply frame arrived.
    Closed,
    /// The reply did not arrive in time, or did not decode.
    Lost,
}

/// Whether the witness answers `req` sent twice as it answers it sent
/// once, so a lost answer may be asked for again.
///
/// A resent prepare of the outstanding head gets its stored receipt
/// ([`crate::ChainWitness::prepare`]). Reads change nothing. A resent
/// abort or in-doubt record finds no outstanding prepare and is answered
/// `UnknownPrepare`, and a declaration is recorded once, so these never
/// run again.
#[must_use]
pub fn retryable(req: &WireRequest) -> bool {
    match req {
        WireRequest::Message(WitnessMessage::Prepare(_))
        | WireRequest::Outstanding { .. }
        | WireRequest::Log { .. }
        | WireRequest::LogAfter { .. }
        | WireRequest::Declarations { .. } => true,
        WireRequest::Message(
            WitnessMessage::Abort { .. } | WitnessMessage::InDoubtAbsent { .. },
        )
        | WireRequest::Declare { .. } => false,
    }
}

/// One stream to the witness and when it was last used (module
/// documentation). Callers hold it under a lock, so one exchange runs at a
/// time.
pub struct ClientConn<S> {
    stream: Option<S>,
    last_used: Option<Instant>,
}

impl<S> Default for ClientConn<S> {
    fn default() -> Self {
        ClientConn {
            stream: None,
            last_used: None,
        }
    }
}

impl<S> std::fmt::Debug for ClientConn<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConn")
            .field("open", &self.stream.is_some())
            .field("last_used", &self.last_used)
            .finish()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> ClientConn<S> {
    /// Drops the stream when it has been unused for `reuse_idle` or more.
    /// Returns whether a stream remains.
    fn drop_stale(&mut self, reuse_idle: Duration) -> bool {
        let fresh = self.last_used.is_some_and(|t| t.elapsed() < reuse_idle);
        if !fresh {
            self.stream = None;
        }
        self.stream.is_some()
    }

    /// The held stream if fit for reuse, or a new one from `connect`.
    async fn ensure<R, F, Fut>(&mut self, rt: &R, limits: &Limits, connect: &F) -> Option<&mut S>
    where
        R: Runtime,
        F: Fn() -> Fut,
        Fut: Future<Output = io::Result<S>>,
    {
        if self.drop_stale(limits.reuse_idle) {
            return self.stream.as_mut();
        }
        let stream = fstp_rt::timeout(rt, limits.connect, connect())
            .await
            .ok()?
            .ok()?;
        self.last_used = Some(Instant::now());
        Some(self.stream.insert(stream))
    }

    /// Makes sure a connection fit for reuse is open, opening one with
    /// `connect` if needed. A completed `connect` proves what its TLS
    /// configuration checks.
    ///
    /// # Errors
    ///
    /// [`ClientFault::Unreachable`] when no connection opens in time.
    pub async fn connected<R, F, Fut>(
        &mut self,
        rt: &R,
        limits: &Limits,
        connect: F,
    ) -> Result<(), ClientFault>
    where
        R: Runtime,
        F: Fn() -> Fut,
        Fut: Future<Output = io::Result<S>>,
    {
        match self.ensure(rt, limits, &connect).await {
            Some(_) => Ok(()),
            None => Err(ClientFault::Unreachable),
        }
    }

    /// Sends `req` and reads its reply. A stream unused for
    /// `limits.reuse_idle` is replaced before sending. A failure drops the
    /// stream. A [`retryable`] request whose reused stream closed before a
    /// whole reply frame runs once more on a fresh connection.
    ///
    /// # Errors
    ///
    /// [`ClientFault::Encode`] when `req` does not encode, and
    /// [`ClientFault::Unreachable`] when no usable reply came.
    pub async fn exchange<R, F, Fut>(
        &mut self,
        rt: &R,
        limits: &Limits,
        req: &WireRequest,
        connect: F,
    ) -> Result<WireReply, ClientFault>
    where
        R: Runtime,
        F: Fn() -> Fut,
        Fut: Future<Output = io::Result<S>>,
    {
        let bytes = encode_request(req).map_err(|_| ClientFault::Encode)?;
        let reused = self.drop_stale(limits.reuse_idle);
        match self.attempt(rt, limits, &bytes, &connect).await {
            Ok(reply) => Ok(reply),
            Err(Missed::Closed) if reused && retryable(req) => self
                .attempt(rt, limits, &bytes, &connect)
                .await
                .map_err(|_| ClientFault::Unreachable),
            Err(Missed::NoConnection | Missed::Closed | Missed::Lost) => {
                Err(ClientFault::Unreachable)
            }
        }
    }

    /// One exchange over the held stream, or over a new one.
    async fn attempt<R, F, Fut>(
        &mut self,
        rt: &R,
        limits: &Limits,
        bytes: &[u8],
        connect: &F,
    ) -> Result<WireReply, Missed>
    where
        R: Runtime,
        F: Fn() -> Fut,
        Fut: Future<Output = io::Result<S>>,
    {
        let Some(stream) = self.ensure(rt, limits, connect).await else {
            return Err(Missed::NoConnection);
        };
        let run = async {
            write_frame(stream, bytes).await?;
            read_frame(stream).await
        };
        let outcome = match fstp_rt::timeout(rt, limits.exchange, run).await {
            Ok(Ok(Some(frame))) => decode_reply(&frame).map_err(|_| Missed::Lost),
            Ok(Ok(None) | Err(_)) => Err(Missed::Closed),
            Err(_) => Err(Missed::Lost),
        };
        match outcome {
            Ok(reply) => {
                self.last_used = Some(Instant::now());
                Ok(reply)
            }
            Err(m) => {
                self.stream = None;
                Err(m)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};

    use fstp_audit::{CellId, ChainId, Link};
    use fstp_rt::Listener;
    use fstp_rt::tokio::{TcpStream, TokioRuntime};

    use super::*;
    use crate::wire::{decode_request, encode_reply};

    const CELL: CellId = CellId([0x5C; 16]);

    /// How long the fake witness lets a connection stay idle.
    const FAKE_IDLE: Duration = Duration::from_millis(150);

    /// A wait past the fake witness's idle limit.
    const PAST_IDLE: Duration = Duration::from_millis(400);

    fn outstanding() -> WireRequest {
        WireRequest::Outstanding {
            cell: CELL,
            chain: ChainId::App,
        }
    }

    fn abort() -> WireRequest {
        WireRequest::Message(WitnessMessage::Abort {
            cell: CELL,
            chain: ChainId::App,
            n: 7,
            link: Link([0x0A; 32]),
        })
    }

    /// A plain TCP witness that answers each request with `Recorded`,
    /// closes a connection idle for [`FAKE_IDLE`], and counts connections
    /// and requests. A `silent` witness answers its first request only,
    /// then holds the connection and answers nothing.
    struct FakeWitness {
        addr: SocketAddr,
        connections: Arc<AtomicUsize>,
        requests: Arc<Mutex<Vec<WireRequest>>>,
    }

    impl FakeWitness {
        fn start(rt: &TokioRuntime, silent: bool) -> FakeWitness {
            let mut listener = rt
                .block_on(rt.bind_tcp(SocketAddr::from(([127, 0, 0, 1], 0))))
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let connections = Arc::new(AtomicUsize::new(0));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let (c, r, inner) = (connections.clone(), requests.clone(), rt.clone());
            drop(rt.spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    c.fetch_add(1, Ordering::SeqCst);
                    drop(inner.spawn(serve(inner.clone(), stream, r.clone(), silent)));
                }
            }));
            FakeWitness {
                addr,
                connections,
                requests,
            }
        }

        fn connections(&self) -> usize {
            self.connections.load(Ordering::SeqCst)
        }

        fn requests(&self) -> Vec<WireRequest> {
            self.requests
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    async fn serve(
        rt: TokioRuntime,
        mut stream: TcpStream,
        requests: Arc<Mutex<Vec<WireRequest>>>,
        silent: bool,
    ) {
        loop {
            let Ok(Ok(Some(frame))) =
                fstp_rt::timeout(&rt, FAKE_IDLE, read_frame(&mut stream)).await
            else {
                return;
            };
            let req = decode_request(&frame).unwrap();
            requests
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(req);
            let seen = requests
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len();
            if silent && seen > 1 {
                rt.sleep(Duration::from_secs(2)).await;
                return;
            }
            let out = encode_reply(&WireReply::Recorded).unwrap();
            if write_frame(&mut stream, &out).await.is_err() {
                return;
            }
        }
    }

    fn limits(reuse_idle: Duration) -> Limits {
        Limits {
            connect: Duration::from_secs(5),
            exchange: Duration::from_millis(300),
            reuse_idle,
        }
    }

    fn rt() -> TokioRuntime {
        TokioRuntime::new_multi_thread(2).unwrap()
    }

    fn send(
        rt: &TokioRuntime,
        conn: &mut ClientConn<TcpStream>,
        limits: &Limits,
        addr: SocketAddr,
        req: &WireRequest,
    ) -> Result<WireReply, ClientFault> {
        rt.block_on(conn.exchange(rt, limits, req, || rt.connect_tcp(addr)))
    }

    #[test]
    fn adr010_reuse_limit_is_below_the_witness_idle_limit() {
        assert!(REUSE_IDLE < IDLE_TIMEOUT);
        assert!(REUSE_IDLE > Duration::ZERO);
    }

    #[test]
    fn r_nf_09_a_busy_stream_is_reused() {
        let rt = rt();
        let w = FakeWitness::start(&rt, false);
        let mut conn = ClientConn::default();
        let l = limits(Duration::from_secs(60));
        for _ in 0..3 {
            assert_eq!(
                send(&rt, &mut conn, &l, w.addr, &abort()),
                Ok(WireReply::Recorded)
            );
        }
        assert_eq!(w.connections(), 1);
        assert_eq!(w.requests().len(), 3);
    }

    #[test]
    fn r_nf_09_an_idle_stream_is_replaced_before_sending() {
        let rt = rt();
        let w = FakeWitness::start(&rt, false);
        let mut conn = ClientConn::default();
        let l = limits(Duration::from_millis(50));
        assert_eq!(
            send(&rt, &mut conn, &l, w.addr, &abort()),
            Ok(WireReply::Recorded)
        );
        rt.block_on(rt.sleep(PAST_IDLE));
        assert_eq!(
            send(&rt, &mut conn, &l, w.addr, &abort()),
            Ok(WireReply::Recorded)
        );
        assert_eq!(w.connections(), 2);
        assert_eq!(w.requests(), vec![abort(), abort()]);
    }

    #[test]
    fn adr010_a_retryable_request_survives_a_closed_stream() {
        let rt = rt();
        let w = FakeWitness::start(&rt, false);
        let mut conn = ClientConn::default();
        // Above the fake witness's idle limit.
        let l = limits(Duration::from_secs(60));
        let req = outstanding();
        assert_eq!(
            send(&rt, &mut conn, &l, w.addr, &req),
            Ok(WireReply::Recorded)
        );
        rt.block_on(rt.sleep(PAST_IDLE));
        assert_eq!(
            send(&rt, &mut conn, &l, w.addr, &req),
            Ok(WireReply::Recorded)
        );
        assert_eq!(w.connections(), 2);
        assert_eq!(w.requests(), vec![req.clone(), req]);
    }

    #[test]
    fn i24_an_abort_on_a_closed_stream_is_not_sent_again() {
        let rt = rt();
        let w = FakeWitness::start(&rt, false);
        let mut conn = ClientConn::default();
        let l = limits(Duration::from_secs(60));
        assert_eq!(
            send(&rt, &mut conn, &l, w.addr, &outstanding()),
            Ok(WireReply::Recorded)
        );
        rt.block_on(rt.sleep(PAST_IDLE));
        assert_eq!(
            send(&rt, &mut conn, &l, w.addr, &abort()),
            Err(ClientFault::Unreachable)
        );
        assert_eq!(w.requests(), vec![outstanding()]);
        assert_eq!(
            send(&rt, &mut conn, &l, w.addr, &abort()),
            Ok(WireReply::Recorded)
        );
        assert_eq!(w.requests(), vec![outstanding(), abort()]);
    }

    #[test]
    fn i24_a_late_reply_is_not_asked_for_again() {
        let rt = rt();
        let w = FakeWitness::start(&rt, true);
        let mut conn = ClientConn::default();
        let l = limits(Duration::from_secs(60));
        assert_eq!(
            send(&rt, &mut conn, &l, w.addr, &outstanding()),
            Ok(WireReply::Recorded)
        );
        assert_eq!(
            send(&rt, &mut conn, &l, w.addr, &outstanding()),
            Err(ClientFault::Unreachable)
        );
        assert_eq!(w.requests(), vec![outstanding(), outstanding()]);
        assert_eq!(w.connections(), 1);
    }

    #[test]
    fn r_nf_09_no_witness_is_unreachable() {
        let rt = rt();
        let addr = {
            let l = rt
                .block_on(rt.bind_tcp(SocketAddr::from(([127, 0, 0, 1], 0))))
                .unwrap();
            l.local_addr().unwrap()
        };
        let mut conn = ClientConn::<TcpStream>::default();
        let l = limits(Duration::from_secs(60));
        assert_eq!(
            send(&rt, &mut conn, &l, addr, &outstanding()),
            Err(ClientFault::Unreachable)
        );
        assert_eq!(
            rt.block_on(conn.connected(&rt, &l, || rt.connect_tcp(addr))),
            Err(ClientFault::Unreachable)
        );
    }

    #[test]
    fn adr010_only_requests_answered_alike_twice_are_retryable() {
        assert!(retryable(&outstanding()));
        assert!(retryable(&WireRequest::Log {
            cell: CELL,
            chain: ChainId::Vault
        }));
        assert!(retryable(&WireRequest::LogAfter {
            cell: CELL,
            chain: ChainId::Vault,
            after: 3
        }));
        assert!(retryable(&WireRequest::Declarations { cell: CELL }));
        assert!(!retryable(&abort()));
        assert!(!retryable(&WireRequest::Message(
            WitnessMessage::InDoubtAbsent {
                cell: CELL,
                chain: ChainId::App,
                n: 7,
                link: Link([0x0A; 32]),
            }
        )));
    }
}

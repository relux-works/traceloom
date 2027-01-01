//! Inspect HTTP/1 framing before Hyper normalizes the request headers.
use std::{
    io::{self, IoSlice},
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll, Waker, ready},
};

use axum::serve::Listener;
use bytes::{Buf, Bytes, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
};

const MAX_HEAD: usize = 64 * 1024;
const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
const INVALID_JSON: &str = r#"{"type":"about:blank","title":"Bad Request","status":400,"detail":"Invalid JSON request body.","code":"INVALID_JSON"}"#;

pub struct GuardedListener(TcpListener);

/// Use with the collector router, which closes transfer-encoded requests.
#[must_use]
pub fn guarded_listener(listener: TcpListener) -> GuardedListener {
    GuardedListener(listener)
}

impl Listener for GuardedListener {
    type Io = GuardedStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        // Retain Axum's handling and backoff for transient accept errors.
        let (inner, addr) = Listener::accept(&mut self.0).await;
        let stream = GuardedStream {
            inner,
            buffered: BytesMut::new(),
            phase: Phase::Head { scanned: 0 },
        };
        (stream, addr)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

pub struct GuardedStream {
    inner: TcpStream,
    // May also contain the start of the body or the next request.
    buffered: BytesMut,
    phase: Phase,
}

enum Phase {
    Head { scanned: usize },
    Fixed { head_left: usize, body_left: u64 },
    AwaitFlush { reader: Option<Waker>, wrote: bool },
    PassThrough,
    Refuse(Bytes),
    Closed,
}

fn refuse() -> Phase {
    let csp = crate::webui::CSP_VALUE;
    let response = format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/problem+json\r\n\
         Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: {csp}\r\nX-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\n\
         Content-Length: {}\r\n\r\n{INVALID_JSON}",
        INVALID_JSON.len()
    );
    Phase::Refuse(response.into())
}

fn inspect(head: &[u8]) -> Option<Phase> {
    // Require one line-ending convention throughout. Never allow Hyper to
    // see an earlier end of headers than the one inspected here.
    let mut lines = head.split_inclusive(|&b| b == b'\n');
    let request = lines.next()?.strip_suffix(b"\r\n")?;
    if request.is_empty() || request.contains(&b'\r') {
        return None;
    }
    let mut length = None;
    let mut has_te = false;
    for line in lines {
        let line = line.strip_suffix(b"\r\n")?;
        if line.is_empty() {
            break;
        }
        if line.contains(&b'\r') {
            return None;
        }
        let colon = line.iter().position(|&b| b == b':')?;
        let name = line[..colon].trim_ascii();
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            has_te = true;
        } else if name.eq_ignore_ascii_case(b"content-length") {
            let value = line[colon + 1..].trim_ascii();
            if length.is_some() || value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return None;
            }
            length = Some(str::from_utf8(value).ok()?.parse::<u64>().ok()?);
        }
    }
    if has_te {
        // Hyper owns the entire chunked stream. The router closes after
        // this response so no subsequent request can bypass inspection.
        return length.is_none().then_some(Phase::PassThrough);
    }
    Some(Phase::Fixed {
        head_left: head.len(),
        body_left: length.unwrap_or(0),
    })
}

impl GuardedStream {
    fn deliver(&mut self, dst: &mut ReadBuf<'_>, limit: usize) -> usize {
        let n = self.buffered.len().min(dst.remaining()).min(limit);
        dst.put_slice(&self.buffered[..n]);
        if n == self.buffered.len() {
            self.buffered.clear();
        } else {
            self.buffered.advance(n);
        }
        n
    }

    fn poll_body(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
        left: u64,
    ) -> Poll<io::Result<usize>> {
        let limit = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(dst.remaining());
        if !self.buffered.is_empty() {
            return Poll::Ready(Ok(self.deliver(dst, limit)));
        }
        let mut part = ReadBuf::new(dst.initialize_unfilled_to(limit));
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut part))?;
        let n = part.filled().len();
        dst.advance(n);
        Poll::Ready(Ok(n))
    }
}

impl AsyncRead for GuardedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match this.phase {
                Phase::Head { scanned } => {
                    let start = scanned.saturating_sub(3);
                    if let Some(offset) = this.buffered[start..]
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                    {
                        let head = &this.buffered[..start + offset + 4];
                        this.phase = inspect(head).unwrap_or_else(refuse);
                        continue;
                    }
                    let len = this.buffered.len();
                    if len == MAX_HEAD {
                        this.phase = refuse();
                        continue;
                    }
                    this.phase = Phase::Head { scanned: len };
                    let mut block = [0; 8192];
                    let cap = block.len().min(MAX_HEAD - len);
                    let mut read = ReadBuf::new(&mut block[..cap]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
                    if read.filled().is_empty() {
                        this.phase = if len == 0 { Phase::Closed } else { refuse() };
                    } else {
                        this.buffered.extend_from_slice(read.filled());
                    }
                }
                Phase::Fixed {
                    mut head_left,
                    mut body_left,
                } => {
                    // Return a complete head without waiting for even one body
                    // byte. Hyper may need to send 100 Continue first.
                    if head_left != 0 {
                        head_left -= this.deliver(dst, head_left);
                    } else {
                        body_left -= ready!(this.poll_body(cx, dst, body_left))? as u64;
                    }
                    this.phase = if head_left == 0 && body_left == 0 {
                        Phase::AwaitFlush {
                            reader: None,
                            wrote: false,
                        }
                    } else {
                        Phase::Fixed {
                            head_left,
                            body_left,
                        }
                    };
                    return Poll::Ready(Ok(()));
                }
                Phase::AwaitFlush { ref mut reader, .. } => {
                    // Hyper can read ahead during a handler. A pipelined
                    // refusal must never overtake the previous response.
                    *reader = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Phase::PassThrough => {
                    if this.buffered.is_empty() {
                        return Pin::new(&mut this.inner).poll_read(cx, dst);
                    }
                    this.deliver(dst, usize::MAX);
                    return Poll::Ready(Ok(()));
                }
                Phase::Refuse(ref mut response) => {
                    let mut socket = Pin::new(&mut this.inner);
                    while !response.is_empty() {
                        let n = ready!(socket.as_mut().poll_write(cx, response))?;
                        if n == 0 {
                            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                        }
                        response.advance(n);
                    }
                    ready!(socket.poll_shutdown(cx))?;
                    this.phase = Phase::Closed;
                }
                Phase::Closed => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for GuardedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[IoSlice::new(buf)])
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let n = ready!(Pin::new(&mut this.inner).poll_write_vectored(cx, bufs))?;
        // Hyper can queue an interim response even when the body arrived
        // with the head. Ignore a standalone Continue, including short writes.
        if let Phase::AwaitFlush { wrote, .. } = &mut this.phase
            && n > 0
            && !matches!(bufs, [only] if CONTINUE.ends_with(only))
        {
            *wrote = true;
        }
        Poll::Ready(Ok(n))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
        if let Phase::AwaitFlush {
            reader,
            wrote: true,
        } = &mut this.phase
        {
            if let Some(waker) = reader.take() {
                waker.wake();
            }
            this.phase = Phase::Head { scanned: 0 };
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

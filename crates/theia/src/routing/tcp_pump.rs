//! Unprivileged TCP data-plane component shared by the Windows actor and
//! the native ring fixture. It owns no OS socket, WFP permission or adapter.
//! The caller remains responsible for authorization before each pump step
//! and before publishing every stack output ticket.
use super::tun_stack::{
    flow_stack::{Error as StackError, FlowId, FlowStack, Read},
    MTU,
};
use std::{
    pin::Pin,
    sync::{atomic::Ordering, Arc},
    task::{Context, Poll, Wake, Waker},
};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

pub const TCP_PIPE_BYTES: usize = 16 * 1024;

#[derive(Debug)]
pub enum PumpError {
    Stack(StackError),
    Io,
}

// A duplex read may become ready between fair sweeps even when the
// application has no more queued input. Preserve that wake as a bounded
// per-job scheduling hint, rather than polling the pipe with a noop waker.
// The hint carries no authority and cannot extend the flow lifetime.
#[derive(Default)]
pub(crate) struct PipeReady(std::sync::atomic::AtomicBool);

impl Wake for PipeReady {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

impl PipeReady {
    pub(crate) fn pending(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    pub(crate) fn begin_poll(&self) {
        self.0.swap(false, Ordering::AcqRel);
    }
}

pub struct TcpPump {
    pipe: DuplexStream,
    pub(crate) pipe_read_ready: Arc<PipeReady>,
    pub(crate) pipe_write_ready: Arc<PipeReady>,
    pub(crate) up: Vec<u8>,
    pub(crate) down: Vec<u8>,
    pub(crate) upload_eof: bool,
    pub(crate) download_eof: bool,
}

impl TcpPump {
    pub fn new(pipe: DuplexStream) -> Self {
        Self {
            pipe,
            pipe_read_ready: Arc::default(),
            pipe_write_ready: Arc::default(),
            up: Vec::new(),
            down: Vec::new(),
            upload_eof: false,
            download_eof: false,
        }
    }

    pub fn drained(&self) -> bool {
        self.upload_eof && self.download_eof && self.up.is_empty() && self.down.is_empty()
    }

    /// Drive one bounded nonblocking step on an already admitted stack flow.
    /// Counters describe bytes moved across the respective component boundaries,
    /// not physical transmission or remote delivery.
    pub fn step(
        &mut self,
        stack: &mut FlowStack,
        id: FlowId,
        uploaded: &mut u64,
        downloaded: &mut u64,
        staged: &mut u64,
    ) -> Result<(), PumpError> {
        // Each direction has one bounded staging chunk and a bounded duplex
        // buffer. Poll once per actor tick; never wait on a worker while
        // holding the native ring or smoltcp socket.
        if self.up.is_empty() && !self.upload_eof {
            let mut buf = [0; MTU];
            match stack.read(id, &mut buf) {
                Ok(Read::Data(n)) => self.up.extend_from_slice(&buf[..n]),
                Ok(Read::Eof) => self.upload_eof = true,
                Ok(Read::Pending) | Err(StackError::Backpressure) => {}
                Err(error) => return Err(PumpError::Stack(error)),
            }
        }
        if !self.up.is_empty() {
            self.pipe_write_ready.begin_poll();
            let wake = Waker::from(self.pipe_write_ready.clone());
            let mut cx = Context::from_waker(&wake);
            match Pin::new(&mut self.pipe).poll_write(&mut cx, &self.up) {
                Poll::Ready(Ok(n)) if n != 0 && n <= self.up.len() => {
                    self.up.drain(..n);
                    if !self.up.is_empty() {
                        self.pipe_write_ready.wake_by_ref();
                    }
                    *uploaded = uploaded.saturating_add(n as u64);
                }
                Poll::Pending => {}
                _ => return Err(PumpError::Io),
            }
        }
        if self.upload_eof && self.up.is_empty() {
            self.pipe_write_ready.begin_poll();
            let wake = Waker::from(self.pipe_write_ready.clone());
            let mut cx = Context::from_waker(&wake);
            if let Poll::Ready(Err(_)) = Pin::new(&mut self.pipe).poll_shutdown(&mut cx) {
                return Err(PumpError::Io);
            }
        }
        if self.down.is_empty() && !self.download_eof {
            self.pipe_read_ready.begin_poll();
            let wake = Waker::from(self.pipe_read_ready.clone());
            let mut cx = Context::from_waker(&wake);
            let mut buf = [0; MTU];
            let mut read = ReadBuf::new(&mut buf);
            match Pin::new(&mut self.pipe).poll_read(&mut cx, &mut read) {
                Poll::Ready(Ok(())) if read.filled().is_empty() => self.download_eof = true,
                Poll::Ready(Ok(())) => {
                    self.down.extend_from_slice(read.filled());
                    *downloaded = downloaded.saturating_add(read.filled().len() as u64);
                    // A successful bounded read may leave more bytes.
                    // Poll again after the staged chunk has been consumed.
                    self.pipe_read_ready.wake_by_ref();
                }
                Poll::Pending => {}
                Poll::Ready(Err(_)) => return Err(PumpError::Io),
            }
        }
        if !self.down.is_empty() {
            match stack.write(id, &self.down) {
                Ok(n) if n != 0 && n <= self.down.len() => {
                    self.down.drain(..n);
                    *staged = staged.saturating_add(n as u64);
                }
                Ok(_) | Err(StackError::Backpressure) => {}
                Err(error) => return Err(PumpError::Stack(error)),
            }
        }
        if self.download_eof && self.down.is_empty() {
            match stack.finish_tx(id) {
                Ok(()) | Err(StackError::Backpressure) => {}
                Err(error) => return Err(PumpError::Stack(error)),
            }
        }
        Ok(())
    }
}

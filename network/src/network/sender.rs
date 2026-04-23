use std::cmp::{self, Reverse};
use std::collections::{BinaryHeap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use log;
use rand::Rng;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task;
use tokio::time::{sleep, sleep_until, Duration, Instant};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

use utils::{close_and_drain, shutdown_done};

use crate::network::{SENDER_BACKOFF_BASE, SENDER_BACKOFF_MAX_DELAY, SENDER_BUFFER_LIMIT};

use super::messages::SenderMsg;

/// A [Sender] forwards received [Message]s to a remote [peer].
/// It is reliable in the sense that it buffers received messages and retries to failed the
/// connections.
pub(super) struct Sender {
    peer: SocketAddr,
    manager: mpsc::Receiver<SenderMsg>,
    buffer: Arc<Mutex<VecDeque<Bytes>>>,
    ready_notify: Arc<Notify>,
    backoff: ExponentialBackoff,
    delayed_sender: Option<mpsc::UnboundedSender<Bytes>>,
    exit: Option<oneshot::Sender<()>>,
}

#[derive(Debug, Clone)]
struct ScheduledMessage {
    scheduled_at: Instant,
    arrival_at: Instant,
    sequence: u64,
    bytes: Bytes,
}

impl PartialEq for ScheduledMessage {
    fn eq(&self, other: &Self) -> bool {
        self.arrival_at == other.arrival_at
            && self.sequence == other.sequence
            && self.scheduled_at == other.scheduled_at
    }
}

impl Eq for ScheduledMessage {}

impl PartialOrd for ScheduledMessage {
    fn partial_cmp(&self, other: &Self) -> Option<cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScheduledMessage {
    fn cmp(&self, other: &Self) -> cmp::Ordering {
        self.arrival_at
            .cmp(&other.arrival_at)
            .then_with(|| self.sequence.cmp(&other.sequence))
    }
}

struct DelayedSender {
    input: mpsc::UnboundedReceiver<Bytes>,
    input_closed: bool,
    ready: Arc<Mutex<VecDeque<Bytes>>>,
    ready_notify: Arc<Notify>,
    queue: BinaryHeap<Reverse<ScheduledMessage>>,
    latency: Duration,
    next_sequence: u64,
}

impl DelayedSender {
    fn new(
        input: mpsc::UnboundedReceiver<Bytes>,
        ready: Arc<Mutex<VecDeque<Bytes>>>,
        ready_notify: Arc<Notify>,
        latency: Duration,
    ) -> Self {
        Self {
            input,
            input_closed: false,
            ready,
            ready_notify,
            queue: BinaryHeap::new(),
            latency,
            next_sequence: 0,
        }
    }

    async fn run(&mut self) {
        loop {
            self.flush_ready();

            if self.input_closed && self.queue.is_empty() {
                break;
            }

            if let Some(Reverse(next)) = self.queue.peek() {
                let sleep = sleep_until(next.arrival_at);
                tokio::pin!(sleep);

                if self.input_closed {
                    sleep.await;
                    continue;
                }

                tokio::select! {
                    maybe_bytes = self.input.recv() => {
                        match maybe_bytes {
                            Some(bytes) => self.schedule(bytes),
                            None => self.input_closed = true,
                        }
                    }
                    _ = &mut sleep => {}
                }
            } else {
                match self.input.recv().await {
                    Some(bytes) => self.schedule(bytes),
                    None => self.input_closed = true,
                }
            }
        }
    }

    fn flush_ready(&mut self) {
        let now = Instant::now();
        while let Some(Reverse(next)) = self.queue.peek() {
            if next.arrival_at > now {
                break;
            }

            let Reverse(msg) = self.queue.pop().expect("Delayed sender queue is empty");
            if latency_trace_enabled() {
                println!(
                    "[LATENCY TRACE] released seq={} waited_ms={} target_ms={} remaining_queue={}",
                    msg.sequence,
                    now.duration_since(msg.scheduled_at).as_millis(),
                    self.latency.as_millis(),
                    self.queue.len()
                );
            }
            let mut ready = self
                .ready
                .lock()
                .expect("Delayed sender ready queue lock poisoned");
            ready.push_back(msg.bytes);
            if ready.len() > SENDER_BUFFER_LIMIT {
                let _ = ready.pop_front();
            }
            drop(ready);
            self.ready_notify.notify_one();
        }
    }

    fn schedule(&mut self, bytes: Bytes) {
        let now = Instant::now();
        let msg = ScheduledMessage {
            scheduled_at: now,
            arrival_at: now + self.latency,
            sequence: self.next_sequence,
            bytes,
        };
        if latency_trace_enabled() {
            println!(
                "[LATENCY TRACE] scheduled seq={} target_ms={} queue_len={}",
                msg.sequence,
                self.latency.as_millis(),
                self.queue.len() + 1
            );
        }
        self.queue.push(Reverse(msg));
        self.next_sequence = self.next_sequence.wrapping_add(1);

        if self.queue.len() > SENDER_BUFFER_LIMIT {
            let _ = self.queue.pop();
        }
    }
}

// Helper macro for correctly managing the various queues on an error inside [send_loop].
// Takes a Result<T, E> and either returns T or returns from the method with
// anyhow::Result<()>::Err.
macro_rules! throw {
    ($x: expr, $sender: expr, $ack: expr) => {
        match $x {
            Ok(x) => x,
            x => {
                $sender.requeue_pending_ack(&mut $ack).await;
                // This turns any Result<T, E> into anyhow::Result<()>
                return Err(x.with_context(|| "Sender error").expect_err(""));
            }
        }
    };
}
fn global_manual_latency_ms() -> u64 {
    std::env::var("MANUAL_LAT_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn latency_trace_enabled() -> bool {
    std::env::var("LATENCY_TRACE")
        .ok()
        .map(|value| {
            let value = value.trim().to_ascii_lowercase();
            matches!(value.as_str(), "1" | "true" | "yes" | "on")
        })
        .unwrap_or(false)
}

impl Sender {
    /// Creates a new [Sender] for the given [peer].
    pub(super) fn new(
        manager: mpsc::Receiver<SenderMsg>,
        peer: SocketAddr,
        manual_latency_ms: u64,
    ) -> Self {
        let total_latency_ms = manual_latency_ms.saturating_add(global_manual_latency_ms());
        let buffer = Arc::new(Mutex::new(VecDeque::new()));
        let ready_notify = Arc::new(Notify::new());
        let manual_latency = Duration::from_millis(total_latency_ms);
        if !manual_latency.is_zero() {
            println!(
                "[LATENCY ACTIVE] peer={} manual_latency_ms={}",
                peer, total_latency_ms
            );
        }
        let delayed_sender = if manual_latency.is_zero() {
            None
        } else {
            let (delay_tx, delay_rx) = mpsc::unbounded_channel();
            let mut delayed = DelayedSender::new(
                delay_rx,
                Arc::clone(&buffer),
                Arc::clone(&ready_notify),
                manual_latency,
            );
            tokio::spawn(async move {
                delayed.run().await;
            });
            Some(delay_tx)
        };

        Self {
            peer,
            manager,
            buffer,
            ready_notify,
            exit: None,
            delayed_sender,
            backoff: ExponentialBackoff::new(SENDER_BACKOFF_BASE, SENDER_BACKOFF_MAX_DELAY),
        }
    }

    pub(super) async fn run(&mut self) {
        loop {
            match TcpStream::connect(self.peer).await {
                Ok(stream) => {
                    // Successful connection. Reset backoff.
                    self.backoff.reset();
                    match self.send_loop(stream).await {
                        Ok(_) => {
                            // Ok(_) indicates that send_loop stopped without error, i.e., Shutdown.
                            // We can unwrap here since we know self.exit must be set.
                            log::debug!("Sender for {} shut down.", self.peer);
                            shutdown_done!(self.exit.take().unwrap());
                        }
                        Err(e) => {
                            log::debug!("Connection dropped: {}! Retrying...", e);
                        }
                    }
                }
                Err(e) => {
                    log::debug!("Can't connect: {}! Retrying...", e);
                    let sleep = sleep(self.backoff.duration());
                    tokio::pin!(sleep);

                    if let Some(tx) = self.exit.take() {
                        log::info!("Failed to send remaining messages on shutdown to {} as peer is still unreachable!", self.peer);
                        close_and_drain!(self.manager);
                        log::debug!("Sender for {} shut down.", self.peer);
                        shutdown_done!(tx);
                    }

                    loop {
                        tokio::select! {
                            // Wake up
                            _ = &mut sleep => break,
                            // Check if we are getting messages from manager while sleeping
                            Some(msg) = self.manager.recv() => {
                                if self.handle_sender_msg(msg) {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    async fn send_loop(&mut self, stream: TcpStream) -> Result<()> {
        let (mut tx, mut rx) = Framed::new(stream, LengthDelimitedCodec::new()).split();
        let mut pending_ack = VecDeque::new();
        let mut ack_overflow = 0usize; // This tracks pending_ack messages that have been discarded due to buffer overflow.
        loop {
            // First, try to clear the buffer.
            while let Some(bytes) = self.pop_buffer_front() {
                pending_ack.push_back(bytes.clone());
                // If the pending_ack queue exceeds the buffer limit, we forget the last message and won't retransmit it.
                if pending_ack.len() > SENDER_BUFFER_LIMIT {
                    pending_ack.pop_front();
                    ack_overflow = ack_overflow + 1;
                }

                throw!(tx.send(bytes).await, self, pending_ack);
            }

            // If the exit flag is set, we close tx and drain the manager channel.
            if let Some(_) = &self.exit {
                let _ = tx.close().await;
                close_and_drain!(self.manager);
                return Ok(());
            }

            // Second, Check other channels
            // If a new message to send is received, this select returns and control flow resumes at
            // the top of the loop and will thus attempt to send the message.
            tokio::select! {
                // Handle ACKs. TCP ensures that messages are in order so we can just pop the front.
                Some(ack) = rx.next() => {
                    throw!(ack, self, pending_ack);
                    // Here the message is confirmed to be received
                    // If we threw away some pending_ack messages, we need to decrement the overflow
                    // counter. Otherwise, just pop the front of pending_ack.
                    if ack_overflow != 0 {
                        ack_overflow = ack_overflow - 1;
                    } else {
                        pending_ack.pop_front();
                    }
                },
                Some(msg) = self.manager.recv() => {
                    // If we should shutdown here, we will anyways enter the if let above the select!.
                    let _ = self.handle_sender_msg(msg);
                },
                _ = self.ready_notify.notified() => {}
            }
        }
    }

    fn pop_buffer_front(&self) -> Option<Bytes> {
        self.buffer
            .lock()
            .expect("Sender buffer lock poisoned")
            .pop_front()
    }

    fn push_buffer_back(&self, msg: Bytes) {
        let mut buffer = self.buffer.lock().expect("Sender buffer lock poisoned");
        buffer.push_back(msg);
        if buffer.len() > SENDER_BUFFER_LIMIT {
            let _ = buffer.pop_front();
        }
        drop(buffer);
        self.ready_notify.notify_one();
    }

    fn push_buffer_front_if_space(&self, msg: Bytes) {
        let mut buffer = self.buffer.lock().expect("Sender buffer lock poisoned");
        if buffer.len() < SENDER_BUFFER_LIMIT {
            buffer.push_front(msg);
        }
        drop(buffer);
        self.ready_notify.notify_one();
    }

    async fn requeue_pending_ack(&self, pending_ack: &mut VecDeque<Bytes>) {
        while let Some(msg) = pending_ack.pop_back() {
            self.push_buffer_front_if_space(msg);
            task::yield_now().await;
        }
    }

    fn handle_sender_msg(&mut self, msg: SenderMsg) -> bool {
        match msg {
            SenderMsg::Shutdown(tx) => {
                self.exit = Some(tx);
                true
            }
            SenderMsg::Send(msg) => {
                if let Some(delayed_sender) = &self.delayed_sender {
                    if let Err(e) = delayed_sender.send(msg) {
                        self.push_buffer_back(e.0);
                    }
                } else {
                    self.push_buffer_back(msg);
                }
                false
            }
        }
    }
}

/// Keeps track of a delay counter that follows an exponential backoff approach.
/// The delay is the minimum of [base * 2^i] (where [i] is the current attempt) and [max_delay].
/// Additionally, jitter is added by multiplying this value by a random value (0,1].
struct ExponentialBackoff {
    base: u64,
    max_delay: Option<u64>,
    delay: u64,
}

impl ExponentialBackoff {
    /// Creates a new instance with [base] and [max_delay] set, both in ms.
    fn new(base: u64, max_delay: Option<u64>) -> Self {
        Self {
            base,
            max_delay,
            delay: base,
        }
    }

    /// Resets the attempts.
    fn reset(&mut self) {
        self.delay = self.base;
    }

    /// Returns the current delay and increments the delay.
    fn duration(&mut self) -> Duration {
        // Duration to sleep for. Multiplies the delay with jitter in the range (0,1].
        let duration = Duration::from_millis(self.delay)
            .mul_f64(rand::thread_rng().sample(rand::distributions::OpenClosed01));

        // Increment
        self.delay = match self.max_delay {
            None => 2 * self.delay,
            Some(min) => cmp::min(2 * self.delay, min),
        };

        duration
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_backoff() {
        let mut eb = ExponentialBackoff::new(500, Some(1_500));
        assert_eq!(eb.delay, 500);
        let d = eb.duration();
        assert!(d > Duration::from_millis(0) && d <= Duration::from_millis(500));
        assert_eq!(eb.delay, 1_000);
        let d = eb.duration();
        assert!(d > Duration::from_millis(0) && d <= Duration::from_millis(1_000));
        assert_eq!(eb.delay, 1_500);
        let d = eb.duration();
        assert!(d > Duration::from_millis(0) && d <= Duration::from_millis(1_500));
        assert_eq!(eb.delay, 1_500);
        let d = eb.duration();
        assert!(d > Duration::from_millis(0) && d <= Duration::from_millis(1_500));
        eb.reset();
        assert_eq!(eb.delay, 500);
    }

    #[test]
    fn test_scheduled_message_priority() {
        let now = Instant::now();
        let mut queue = BinaryHeap::new();
        queue.push(Reverse(ScheduledMessage {
            scheduled_at: now,
            arrival_at: now + Duration::from_millis(10),
            sequence: 1,
            bytes: Bytes::from_static(b"b"),
        }));
        queue.push(Reverse(ScheduledMessage {
            scheduled_at: now,
            arrival_at: now + Duration::from_millis(5),
            sequence: 2,
            bytes: Bytes::from_static(b"c"),
        }));
        queue.push(Reverse(ScheduledMessage {
            scheduled_at: now,
            arrival_at: now + Duration::from_millis(5),
            sequence: 0,
            bytes: Bytes::from_static(b"a"),
        }));

        let Reverse(first) = queue.pop().unwrap();
        let Reverse(second) = queue.pop().unwrap();
        let Reverse(third) = queue.pop().unwrap();

        assert_eq!(first.sequence, 0);
        assert_eq!(second.sequence, 2);
        assert_eq!(third.sequence, 1);
    }
}

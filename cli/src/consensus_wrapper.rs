use crate::init::{build_node_new, generate_node_keys, make_committee};
use acss::rbc::RBCParams;
use anyhow::Result;
use config::NodeNew;
use consensus2::LargeFieldSer;
use network::message::Id;
use network::network::manager::ManagerHandle;
use protocol::Node;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle as StdJoinHandle};
use std::time::Instant as StdInstant;
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tokio::sync::oneshot;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

const READY_BARRIER_CH: usize = 999;
const CONSENSUS_PROTOCOL_LABEL: &str = "ConsensusProtocol";
const CONSENSUS_PROTOCOL_RAW_OUTPUT_EVENT: &str = "raw_output_ready";

type ConsensusOutput = (usize, Vec<usize>);

#[derive(Clone, Debug)]
struct ConsensusCpuMeasurement {
    label: &'static str,
    wall_ms: u128,
    cpu_ms: u128,
}

#[derive(Clone, Copy, Debug)]
pub enum ConsensusKind {
    ACS,
    HotStuff,
}

enum ConsensusState {
    NotStarted,
    Running,
}

enum ProtocolInput {
    ACS(Sender<(usize, usize, Vec<LargeFieldSer>)>),
    HotStuff(Sender<()>),
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ReadyMsg {
    pub sender: usize,
    pub instance: u64,
    pub input: Vec<ConsensusInput>,
}

impl ReadyMsg {
    pub fn new(sender: usize, instance: u64, input: Vec<ConsensusInput>) -> Self {
        Self {
            sender,
            instance,
            input,
        }
    }
}

pub struct AcsInstance {
    pub term_event_tx: Sender<(usize, usize, Vec<LargeFieldSer>)>,
    pub acs_out_rx: Option<Receiver<(usize, Vec<usize>)>>,
    pub shutdown_tx: Option<oneshot::Sender<()>>,
    pub thread_handle: Option<StdJoinHandle<()>>,
}

pub struct HotStuffInstance {
    pub shutdown_tx: Option<oneshot::Sender<()>>,
    pub thread_handle: Option<StdJoinHandle<()>>,
}

use consensus3::{Block, Parameters};
use consensus3::BlockStore;
use hs_crypto::SignatureService;
use std::net::SocketAddr;
use tokio::sync::broadcast;

enum RunningConsensus {
    ACS(AcsInstance),
    HotStuff(HotStuffInstance),
}

type ConsensusInput = u32;

fn thread_cpu_time_nanos() -> u128 {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        if rc == 0 {
            (ts.tv_sec as u128) * 1_000_000_000u128 + (ts.tv_nsec as u128)
        } else {
            0
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

pub struct Consensus {
    kind: ConsensusKind,
    state: ConsensusState,
    node: Arc<Node<RBCParams>>,
    handle: ManagerHandle<usize>,
    myid: usize,
    barrier_instance: u64,
    submit_threshold: usize,
    barrier_id: Id,
    barrier_rx: Option<Receiver<network::message::Message<usize>>>,
    barrier_listener_task: Option<JoinHandle<()>>,
    output_tx: Sender<ConsensusOutput>,
    output_rx: Receiver<ConsensusOutput>,
    pending_inputs: Vec<ConsensusInput>,
    protocol_input: Option<ProtocolInput>,
    input: HashSet<usize>,
    running_instance: Option<RunningConsensus>,
    input_by_sender: Arc<Mutex<HashMap<usize, Vec<ConsensusInput>>>>,
    completed_inputs: Arc<Mutex<HashSet<ConsensusInput>>>,
    cpu_measurement_tx: Sender<ConsensusCpuMeasurement>,
    cpu_measurement_rx: Receiver<ConsensusCpuMeasurement>,
    current_round: Option<Arc<AtomicU64>>,
}

impl Consensus {
    fn drain_cpu_measurements(&mut self) {
        loop {
            match self.cpu_measurement_rx.try_recv() {
                Ok(measurement) => {
                    println!(
                        "[CONSENSUS CPU] {} wall={} ms cpu={} ms",
                        measurement.label, measurement.wall_ms, measurement.cpu_ms
                    );
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break,
            }
        }
    }

    pub async fn new(
        kind: ConsensusKind,
        node: Arc<Node<RBCParams>>,
        handle: ManagerHandle<usize>,
        myid: usize,
        submit_threshold: usize,
    ) -> Self {
        let (out_tx, out_rx) = channel::<ConsensusOutput>(1024);
        let (cpu_measurement_tx, cpu_measurement_rx) = channel::<ConsensusCpuMeasurement>(32);

        let barrier_id = Id::new(0, vec![1000]);
        let barrier_rx = network::subscribe_msg!(handle, &barrier_id, ReadyMsg);

        Self {
            kind,
            state: ConsensusState::NotStarted,

            node,
            handle,
            myid,

            barrier_instance: 0,
            submit_threshold,

            barrier_id,
            barrier_rx: Some(barrier_rx),
            barrier_listener_task: None,

            output_tx: out_tx,
            output_rx: out_rx,

            pending_inputs: Vec::new(),
            protocol_input: None,
            input: HashSet::<usize>::new(),
            running_instance: None,
            input_by_sender: Arc::new(Mutex::new(HashMap::new())),
            completed_inputs: Arc::new(Mutex::new(HashSet::new())),
            cpu_measurement_tx,
            cpu_measurement_rx,
            current_round: match kind {
                ConsensusKind::HotStuff => Some(Arc::new(AtomicU64::new(0))),
                ConsensusKind::ACS => None,
            },
        }
    }

    pub fn current_round(&self) -> Option<usize> {
        self.current_round
            .as_ref()
            .map(|round| round.load(Ordering::Relaxed) as usize)
    }

    fn spawn_barrier_listener(&mut self, instance: u64) {
        if self.barrier_listener_task.is_some() {
            return;
        }

        let Some(mut barrier_rx) = self.barrier_rx.take() else {
            return;
        };

        let input_by_sender = self.input_by_sender.clone();
        let myid = self.myid;

        self.barrier_listener_task = Some(tokio::spawn(async move {
            while let Some(msg) = barrier_rx.recv().await {
                let net_sender = *msg.get_sender();

                let Ok(ready_msg) = msg.get_content::<ReadyMsg>() else {
                    continue;
                };

                if ready_msg.instance != instance {
                    continue;
                }

                let input_len = ready_msg.input.len();
                let mut locked = input_by_sender.lock().await;
                if locked.insert(net_sender, ready_msg.input).is_none() {
                    println!(
                        "Node {} learned late READY from {}, input_len={}",
                        myid, net_sender, input_len
                    );
                }
            }
        }));
    }

    async fn wait_until_start_barrier(&mut self) -> anyhow::Result<()> {
        use std::collections::HashSet;
        use tokio::time::{Duration, Instant};

        const READY_BARRIER_CH: usize = 999;

        let n = self.node.get_num_nodes();
        let f = self.node.get_threshold();
        let threshold = 2 * f + 1;
        let instance = self.barrier_instance;

        let mut my_input: Vec<ConsensusInput> = self.pending_inputs.clone();
        my_input.sort_unstable();
        self.input_by_sender
            .lock()
            .await
            .insert(self.myid, my_input.clone());

        let mut ready_set = HashSet::<usize>::new();
        ready_set.insert(self.myid);

        let mut tick = tokio::time::interval(Duration::from_millis(300));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let deadline = Instant::now() + Duration::from_secs(10);

        println!(
            "Node {} waiting start barrier: instance={}, threshold={}",
            self.myid, instance, threshold
        );

        {
            let msg = ReadyMsg::new(self.myid, instance, my_input);
            for peer in 0..n {
                if peer == self.myid {
                    continue;
                }
                self.handle.send(peer, &self.barrier_id, &msg).await;
            }
        }

        let deadline = Instant::now() + Duration::from_secs(10);

        loop {
            if ready_set.len() >= threshold {
                println!(
                    "Node {} passed start barrier: {}/{} ready",
                    self.myid,
                    ready_set.len(),
                    threshold
                );
                self.spawn_barrier_listener(instance);
                self.barrier_instance += 1;
                self.input = ready_set.clone();
                return Ok(());
            }

            if Instant::now() >= deadline {
                anyhow::bail!(
                    "start barrier timeout: ready_count={}, threshold={}",
                    ready_set.len(),
                    threshold
                );
            }

            tokio::select! {
                maybe_msg = self.barrier_rx.as_mut().expect("barrier_rx missing").recv() => {
                    match maybe_msg {
                        Some(msg) => {
                            let net_sender = *msg.get_sender();

                            if let Ok(ready_msg) = msg.get_content::<ReadyMsg>() {
                                if ready_msg.instance != instance {
                                    continue;
                                }

                                self.input_by_sender
                                    .lock()
                                    .await
                                    .entry(net_sender)
                                    .or_insert_with(|| ready_msg.input.clone());

                                if ready_set.insert(net_sender) {
                                    println!(
                                        "Node {} got READY from {}, count={}",
                                        self.myid,
                                        net_sender,
                                        ready_set.len()
                                    );
                                }
                            }
                        }
                        None => {
                            anyhow::bail!("barrier_rx closed");
                        }
                    }
                }

                _ = tokio::time::sleep_until(deadline) => {
                    anyhow::bail!(
                        "start barrier timeout: ready_count={}, threshold={}",
                        ready_set.len(),
                        threshold
                    );
                }
            }
        }
    }
    pub async fn submit(&mut self, input: usize) -> Result<()> {
        let x = input as ConsensusInput;
        log::info!("Submitting input: {}", input);
        self.completed_inputs.lock().await.insert(x);

        if matches!(self.state, ConsensusState::NotStarted) {
            self.pending_inputs.push(x);

            if self.pending_inputs.len() < self.submit_threshold {
                return Ok(());
            }

            self.wait_until_start_barrier().await?;
            self.spawn_protocol().await?;
            self.state = ConsensusState::Running;
            self.flush_pending_inputs().await?;
            return Ok(());
        }

        Ok(())
    }

    async fn flush_pending_inputs(&mut self) -> Result<()> {
        println!("Flushing");
        let inputs = std::mem::take(&mut self.pending_inputs);
        for x in &inputs {
            println!("SENDING {}", x);
            self.send_to_protocol(*x).await?;
        }

        let n = self.node.get_num_nodes() as usize;
        let mut seen = vec![false; n];
        for &x in &inputs {
            if (x as usize) < n {
                seen[x as usize] = true;
            }
        }
        for i in 0..n {
            if !seen[i] {
                println!("SENDING {}", i);
                self.send_to_protocol(i as ConsensusInput).await?;
            }
        }

        Ok(())
    }

    async fn send_to_protocol(&mut self, input: ConsensusInput) -> Result<()> {
        match self.protocol_input.as_ref().expect("protocol not spawned") {
            ProtocolInput::ACS(tx) => {
                let acs_input: (usize, usize, Vec<LargeFieldSer>) =
                    (0usize, input as usize, vec![]);
                println!("Sending ACS - : {:?}", acs_input);
                tx.send(acs_input).await?;
            }
            ProtocolInput::HotStuff(tx) => {
                let _ = tx;
            }
        }
        Ok(())
    }

    pub async fn recv_output(&mut self) -> Option<ConsensusOutput> {
        let mut output = self.output_rx.recv().await;
        self.drain_cpu_measurements();

        if let Some((_, v)) = output.as_mut() {
            if matches!(v.as_slice(), [x] if *x > 10000) {
                let idx = (v[0] - 10000) as usize;

                if let Some(new_vec) = self.input_by_sender.lock().await.get(&idx).cloned() {
                    *v = new_vec.iter().map(|x| *x as usize).collect();
                }
            }
        }

        println!("after:  {:?}", output);

        output
    }
}

impl Consensus {
    async fn spawn_protocol(&mut self) -> Result<()> {
        match self.kind {
            ConsensusKind::ACS => {
                let acs = self.spawn_acs().await?;

                Ok(())
            }
            ConsensusKind::HotStuff => {
                let hotstuff = self.spawn_hotstuff().await?;

                Ok(())
            }
        }
    }
}

impl Consensus {
    pub async fn shutdown(&mut self) {
        if let Some(r) = self.running_instance.as_mut() {
            match r {
                RunningConsensus::ACS(inst) => {
                    if let Some(tx) = inst.shutdown_tx.take() {
                        let _ = tx.send(());
                    }
                    if let Some(handle) = inst.thread_handle.take() {
                        let _ = handle.join();
                    }
                }
                RunningConsensus::HotStuff(inst) => {
                    if let Some(tx) = inst.shutdown_tx.take() {
                        let _ = tx.send(());
                    }
                    if let Some(handle) = inst.thread_handle.take() {
                        let _ = handle.join();
                    }
                }
            }
        }

        if let Some(task) = self.barrier_listener_task.take() {
            task.abort();
            let _ = task.await;
        }

        self.drain_cpu_measurements();
    }

    async fn spawn_hotstuff(&mut self) -> Result<()> {
        println!("Spawning hotstuff (consensus3)");

        let peers = self.node.get_socket_addrs();

        let mut addr2id: HashMap<SocketAddr, usize> = HashMap::new();
        for (i, addr) in peers.iter().enumerate() {
            addr2id.insert(*addr, i);
        }

        let n = peers.len();
        anyhow::ensure!(self.myid < n, "id={} >= node count {}", self.myid, n);

        let keys = generate_node_keys(n, self.myid);
        let committee = make_committee(peers, &keys.public_keys);

        let store = BlockStore::new();
        let signature_service = SignatureService::new(keys.secret);
        let (tx_commit, rx_commit) = channel::<Block>(1024);
        let (tx_termination, _rx_termination) =
            broadcast::channel(consensus3::consensus::CHANNEL_CAPACITY);
        let parameters = Parameters {
            timeout_delay: 10000,
            ..Parameters::default()
        };

        let (hs_in_tx, _hs_in_rx) = channel::<()>(1024);
        self.protocol_input = Some(ProtocolInput::HotStuff(hs_in_tx));

        let output_tx = self.output_tx.clone();
        let input_by_sender = self.input_by_sender.clone();
        let submit_threshold = self.submit_threshold;
        let cpu_measurement_tx = self.cpu_measurement_tx.clone();
        let handle = self.handle.clone();
        let completed_inputs = self.completed_inputs.clone();
        let myid = self.myid;
        let current_round = self
            .current_round
            .as_ref()
            .cloned()
            .unwrap_or_else(|| Arc::new(AtomicU64::new(0)));
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let thread_handle = thread::Builder::new()
            .name(format!("consensus-hotstuff-{}", self.myid))
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("failed to build HotStuff runtime");

                runtime.block_on(async move {
                    let mut shutdown_rx = shutdown_rx;
                    let mut rx_commit = rx_commit;
                    let mut consensus_stats = handle.clone();
                    consensus_stats.handle_stats_start(CONSENSUS_PROTOCOL_LABEL);

                    let cpu_start_ns = thread_cpu_time_nanos();
                    let wall_start = StdInstant::now();
                    current_round.store(1, Ordering::Relaxed);

                    consensus3::consensus::Consensus::spawn(
                        keys.name,
                        committee,
                        parameters,
                        signature_service,
                        store,
                        tx_commit,
                        handle,
                        Id::new(0, vec![2000]),
                        myid,
                        addr2id,
                        tx_termination.clone(),
                        input_by_sender.clone(),
                        completed_inputs,
                        current_round.clone(),
                    );

                    let first_block = tokio::select! {
                        _ = &mut shutdown_rx => {
                            let _ = tx_termination.send(1);
                            consensus_stats.handle_stats_end().await;
                            return;
                        }
                        maybe_block = rx_commit.recv() => maybe_block,
                    };

                    let block0 = match first_block {
                        Some(block) => block,
                        None => {
                            consensus_stats.handle_stats_end().await;
                            return;
                        }
                    };

                    let block = if block0.payload.is_empty() {
                        log::warn!("First block had no payload, waiting for the next one");
                        tokio::select! {
                            _ = &mut shutdown_rx => {
                                let _ = tx_termination.send(1);
                                consensus_stats.handle_stats_end().await;
                                return;
                            }
                            maybe_block = rx_commit.recv() => {
                                match maybe_block {
                                    Some(block) => block,
                                    None => {
                                        consensus_stats.handle_stats_end().await;
                                        return;
                                    }
                                }
                            }
                        }
                    } else {
                        block0
                    };

                    let cpu_ms = thread_cpu_time_nanos().saturating_sub(cpu_start_ns) / 1_000_000;
                    let wall_ms = wall_start.elapsed().as_millis();
                    let _ = cpu_measurement_tx
                        .send(ConsensusCpuMeasurement {
                            label: CONSENSUS_PROTOCOL_LABEL,
                            wall_ms,
                            cpu_ms,
                        })
                        .await;

                    consensus_stats.handle_stats_event(CONSENSUS_PROTOCOL_RAW_OUTPUT_EVENT);
                    consensus_stats.handle_stats_end().await;

                    let set = block.proposer_set.clone();
                    log::info!("FINAL: {:?} {} {:?}", block, block.round, set);

                    if let Some(author) = block.proposer_set.first() {
                        log::info!("Block author is node {}", author);
                        let mut wait_rounds = 0usize;

                        loop {
                            let author_input = {
                                let locked = input_by_sender.lock().await;
                                locked.get(author).cloned()
                            };

                            if let Some(author_input) = author_input {
                                if author_input.len() >= submit_threshold {
                                    log::info!("Author {} input = {:?}", author, author_input);

                                    let round = block.round as usize;
                                    let author_input_usize: Vec<usize> =
                                        author_input.iter().map(|x| *x as usize).collect();

                                    let _ = output_tx.send((round, author_input_usize)).await;
                                    break;
                                }

                                log::warn!(
                                    "Author {} input present but too small: {} < {}",
                                    author,
                                    author_input.len(),
                                    submit_threshold
                                );
                            } else if wait_rounds % 10 == 0 {
                                log::warn!(
                                    "Waiting for VSS input of committed author {} before emitting HotStuff output",
                                    author
                                );
                            }

                            wait_rounds += 1;
                            tokio::select! {
                                _ = &mut shutdown_rx => {
                                    let _ = tx_termination.send(1);
                                    return;
                                }
                                _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                            }
                        }
                    }

                    let _ = tx_termination.send(1);
                });
            })?;

        self.running_instance = Some(RunningConsensus::HotStuff(HotStuffInstance {
            shutdown_tx: Some(shutdown_tx),
            thread_handle: Some(thread_handle),
        }));

        println!("Spawning hotstuff done");
        Ok(())
    }

    async fn spawn_acs(&mut self) -> Result<()> {
        println!("Spawning acs");

        let config = build_node_new(
            self.myid,
            self.node.get_num_nodes(),
            self.node.get_threshold(),
        );
        println!("Spawning acs1");

        let id = Id::new(0, vec![2000]);

        let (term_event_tx, term_event_rx) = channel::<(usize, usize, Vec<LargeFieldSer>)>(10_000);
        let (acs_out_tx, acs_out_rx) = channel::<(usize, Vec<usize>)>(10_000);

        println!("Spawning acs2");

        self.protocol_input = Some(ProtocolInput::ACS(term_event_tx.clone()));
        let output_tx = self.output_tx.clone();
        let cpu_measurement_tx = self.cpu_measurement_tx.clone();
        let handle = self.handle.clone();
        let myid = self.myid;
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let thread_handle = thread::Builder::new()
            .name(format!("consensus-acs-{}", self.myid))
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("failed to build ACS runtime");

                runtime.block_on(async move {
                    let mut shutdown_rx = shutdown_rx;
                    let mut acs_out_rx = acs_out_rx;
                    let mut consensus_stats = handle.clone();
                    consensus_stats.handle_stats_start(CONSENSUS_PROTOCOL_LABEL);

                    let cpu_start_ns = thread_cpu_time_nanos();
                    let wall_start = StdInstant::now();

                    let protocol_shutdown = acs2::Context::spawn(
                        config,
                        term_event_rx,
                        acs_out_tx,
                        true,
                        handle,
                        id,
                    )
                    .expect("failed to spawn ACS");

                    println!("Spawning acs3");

                    let first_output = tokio::select! {
                        _ = &mut shutdown_rx => {
                            let _ = protocol_shutdown.0.send(());
                            consensus_stats.handle_stats_end().await;
                            return;
                        }
                        maybe_output = acs_out_rx.recv() => maybe_output,
                    };

                    let output = match first_output {
                        Some(output) => output,
                        None => {
                            consensus_stats.handle_stats_end().await;
                            return;
                        }
                    };

                    let cpu_ms = thread_cpu_time_nanos().saturating_sub(cpu_start_ns) / 1_000_000;
                    let wall_ms = wall_start.elapsed().as_millis();
                    let _ = cpu_measurement_tx
                        .send(ConsensusCpuMeasurement {
                            label: CONSENSUS_PROTOCOL_LABEL,
                            wall_ms,
                            cpu_ms,
                        })
                        .await;

                    consensus_stats.handle_stats_event(CONSENSUS_PROTOCOL_RAW_OUTPUT_EVENT);
                    consensus_stats.handle_stats_end().await;

                    println!("ACS output: {:?}", output);
                    let _ = output_tx.send(output).await;
                    let _ = protocol_shutdown.0.send(());
                });
                println!("ACS dedicated runtime finished for node {}", myid);
            })?;

        self.running_instance = Some(RunningConsensus::ACS(AcsInstance {
            term_event_tx: term_event_tx.clone(),
            acs_out_rx: None,
            shutdown_tx: Some(shutdown_tx),
            thread_handle: Some(thread_handle),
        }));

        println!("Spawning acs4");
        println!("Spawning acs5");

        Ok(())
    }

    async fn run_acs_from_self(&mut self) -> Result<()> {
        let config: config::NodeNew = build_node_new(
            self.myid,
            self.node.get_num_nodes(),
            self.node.get_threshold(),
        );
        let myid: usize = self.myid;
        let handle: ManagerHandle<usize> = self.handle.clone();
        let id: Id = Id::new(0, vec![2000]);

        let (term_event_tx, term_event_rx): (
            Sender<(usize, usize, Vec<LargeFieldSer>)>,
            Receiver<(usize, usize, Vec<LargeFieldSer>)>,
        ) = channel(10_000);

        let (acs_out_tx, mut acs_out_rx): (
            Sender<(usize, Vec<usize>)>,
            Receiver<(usize, Vec<usize>)>,
        ) = channel(10_000);

        let mut shutdown_tx =
            acs2::Context::spawn(config, term_event_rx, acs_out_tx, true, handle, id)
                .expect("failed to spawn ACS");

        let instance = 0;

        tokio::select! {
            maybe = acs_out_rx.recv() => {
                match maybe {
                    Some((inst, subset)) if inst == instance => {
                        println!(
                            "[node {}] ACS DECIDED -> instance={}, subset={:?}",
                            myid, inst, subset
                        );
                    }
                    Some(other) => {
                        println!("[node {}] ACS EVENT (ignored): {:?}", myid, other);
                    }
                    None => {
                        log::warn!("ACS output channel closed");
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => {
                log::warn!("Ctrl-C received, shutting down ACS");
            }
        }

        let _ = &mut shutdown_tx;

        Ok(())
    }
}

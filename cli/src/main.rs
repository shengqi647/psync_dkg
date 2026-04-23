use network::message::Message;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{fs, io, thread};

use acss::rbc::RBCParams;
use acss::vss::batch_low_bls_acss::{
    BatchLowBLSReceiver, BatchLowBLSReceiverParams, BatchLowBLSSender, BatchLowBLSSenderParams,
};
use acss::vss::common::Share;
use acss::vss::groth_ni_acss::{
    GrothReceiver, GrothReceiverParams, GrothSender, GrothSenderParams,
};
use acss::vss::low_ed_acss::{LowEdReceiver, LowEdReceiverParams, LowEdSender, LowEdSenderParams};
use acss::vss::mixed_bls_acss::{
    MixedBLSReceiver, MixedBLSReceiverParams, MixedBLSSender, MixedBLSSenderParams,
};
use acss::vss::mixed_ed_acss::{
    MixedEdReceiver, MixedEdReceiverParams, MixedEdSender, MixedEdSenderParams,
};
use acss::vss::yurek_acss::{YurekReceiver, YurekReceiverParams, YurekSender, YurekSenderParams};
use rand::thread_rng;

use acss::pvss::SharingConfiguration;
use acss::vss::keys::InputSecret;
use acss::DST_PVSS_PUBLIC_PARAMS_GENERATION;
use anyhow::{anyhow, ensure, Result};
use blstrs::G1Projective;
use clap::{Parser, Subcommand};
use group::Group;
use log::debug;
use network::message::{Id, Instance};
use protocol::{run_protocol, Node, Protocol, ProtocolParams};
use serde::{Deserialize, Serialize};
use tokio;
use tokio::sync::mpsc::Receiver;
use network::network::statistics::{FinalizedHandleStats, FinalizedManagerStats};
use utils::{
    groth_params, low_bls_params, low_ed_params, mixed_bls_params, mixed_ed_params, yurek_params,
};

mod debug_bivariate;
mod init;
pub mod utils;
use debug_bivariate::{run_debug_bivariate_reshare, DeliveredBatchData};
use init::{read_config, NodeWithGens};
use tokio::sync::{mpsc, Mutex};
const BUCKET5_WAIT_FOR_AGREED_BATCHES_DONE_EVENT: &str = "bucket5_wait_for_agreed_batches_done";
const BUCKET5_PRINT_AGREED_BATCHES_DONE_EVENT: &str = "bucket5_print_agreed_batches_done";
const BUCKET5_DEBUG_BIVARIATE_DONE_EVENT: &str = "bucket5_debug_bivariate_done";

#[derive(Parser)]
#[clap(version)]
struct Cli {
    /// Enables debug output. Multiple occurrences increase its verbosity
    #[clap(short, long, parse(from_occurrences))]
    verbose: usize,
    #[clap(subcommand)]
    command: Commands,
}

enum Stats {
    Off,
    Partial,
    Full,
}

impl Stats {
    fn should_collect(&self) -> bool {
        match self {
            Stats::Off => false,
            _ => true,
        }
    }
}

impl FromStr for Stats {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "partial" => Ok(Self::Partial),
            "full" => Ok(Self::Full),
            x => Err(anyhow!("{} can't be turned into Stats!", x)),
        }
    }
}

enum ACSSType {
    Yurek,
    LowEd,
    LowBLS,
    MixEd,
    MixBLS,
    Groth,
}

impl FromStr for ACSSType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "yurek" => Ok(Self::Yurek),
            "low-ed" => Ok(Self::LowEd),
            "low-bls" => Ok(Self::LowBLS),
            "mix-ed" => Ok(Self::MixEd),
            "mix-bls" => Ok(Self::MixBLS),
            "groth" => Ok(Self::Groth),
            x => Err(anyhow!("{} can't be turned into ACSSType!", x)),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ConsensusMode {
    ACS,
    HotStuff,
}

impl FromStr for ConsensusMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "acs" => Ok(Self::ACS),
            "hotstuff" | "hs" => Ok(Self::HotStuff),
            x => Err(anyhow!("{} can't be turned into ConsensusMode!", x)),
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Generates an initial setup for all nodes given a list of socket addresses.
    Generate {
        /// Directory where the config files will be stored.
        #[clap(short, long, parse(from_os_str), value_name = "DIR")]
        dir: PathBuf,
        /// File to read the socket addresses from; one address per line. If not given, uses STDIN.
        #[clap(short, long, parse(from_os_str), value_name = "FILE")]
        file: Option<PathBuf>,

        /// Optional latency topology file to bake into generated node configs.
        #[clap(long, parse(from_os_str), value_name = "FILE")]
        latency_config: Option<PathBuf>,

        /// Whether to name the files using IPs
        #[clap(short, long)]
        ips: bool,
    },
    /// Runs a node given an initial config and a list of peers.
    Run {
        /// Config file.
        #[clap(short, long, parse(from_os_str), value_name = "FILE")]
        config: PathBuf,

        /// Optional latency topology file (json/toml/yaml).
        #[clap(long, parse(from_os_str), value_name = "FILE")]
        latency_config: Option<PathBuf>,

        #[clap(short, long, value_name = "TOKIO_THREADS")]
        tokio_threads: Option<usize>,

        #[clap(short, long, value_name = "RAYON_THREADS")]
        rayon_threads: Option<usize>,

        #[clap(short, long)]
        stats: Stats,

        #[clap(long, default_value = "acs")]
        consensus: ConsensusMode,

        #[clap(short, long)]
        acss_type: ACSSType,

        #[clap(short, long)]
        deg: usize,

        #[clap(short, long)]
        prg: usize, // Pseudorandom seed for generating keys

        #[clap(short, long)]
        wait: usize, // Wait time before broadcasting the RBC message

        #[clap(long)]
        stop_after_shares: bool,

        #[clap(long, parse(from_os_str), default_value = "bucket_stats")]
        bucket_stats_dir: PathBuf,
    },
}

fn read_to_string(path: &Option<PathBuf>) -> Result<String> {
    // Bit dirty but it's only for configs so doesn't really matter
    Ok(match path {
        None => {
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf)?;
            buf
        }
        Some(f) => fs::read_to_string(f)?,
    })
}

fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name)
        .map(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

use cli::consensus_wrapper::{Consensus, ConsensusKind};
use cli::init::{build_low_bls_params, LowBlsParams};
use network::network::manager::ManagerHandle;
use network::subscribe_msg;
use tokio::task::JoinHandle;
use tokio::time::timeout;

pub async fn spawn_low_bls_n_instances(
    handle: ManagerHandle<usize>,
    node: Arc<Node<RBCParams>>,
    sc: SharingConfiguration,
    bases: [G1Projective; 2],
    secrets: Vec<InputSecret>,
    dst2: String,
    submit_threshold: usize,
    submit_tx: mpsc::Sender<usize>,
    delivered_batches: Arc<Mutex<HashMap<usize, DeliveredBatchData>>>,
) -> Vec<JoinHandle<()>> {
    let n = node.get_num_nodes();
    let self_idx = node.get_own_idx();
    let threshold_only_senders = env_flag_enabled("THRESHOLD_ONLY_VSS_SENDERS");
    assert_eq!(
        secrets.len(),
        2,
        "cli main must use exactly 2 secrets per batch sender"
    );

    let (sk, vks) = low_bls_params(&sc, self_idx);

    let mut tasks: Vec<JoinHandle<()>> = Vec::with_capacity(n);

    for sender in 0..n {
        let id = Id::new(0 as usize, vec![sender as usize]);
        println!("[START] instance id={:?} sender={}", id, sender);

        let recv_params = BatchLowBLSReceiverParams::new(
            bases,
            vks.clone(),
            sk.clone(),
            sender,
            sc.clone(),
        );

        let (_, mut rx) = run_protocol!(
            BatchLowBLSReceiver,
            handle.clone(),
            node.clone(),
            id.clone(),
            dst2.clone(),
            recv_params
        );

        let submit_tx_cloned = submit_tx.clone();
        let delivered_batches = delivered_batches.clone();
        tasks.push(tokio::spawn(async move {
            match rx.recv().await {
                Some(msg) => {
                    {
                        let mut locked = delivered_batches.lock().await;
                        locked.insert(
                            sender as usize,
                            DeliveredBatchData {
                                ys: msg.ys.clone(),
                                coms: msg.coms.clone(),
                            },
                        );
                    }
                    println!(
                        "[DONE] instance id={:?} sender={} ys={:?} com_count={}",
                        id,
                        sender,
                        msg.ys,
                        msg.coms.len()
                    );

                    if let Err(e) = submit_tx_cloned.send(sender as usize).await {
                        eprintln!("[ERR] submit_tx.send failed (receiver dropped?): {:?}", e);
                    }
                }
                None => {
                    println!(
                        "[ERR] instance id={:?} sender={} receiver channel closed",
                        id, sender
                    );
                }
            }
        }));
    }
    if !threshold_only_senders || self_idx < submit_threshold {
        let sender = self_idx;
        let id = Id::new(0 as usize, vec![sender as usize]);

        let params = BatchLowBLSSenderParams::new(bases.clone(), vks.clone(), sc.clone(), secrets);

        let _ = run_protocol!(
            BatchLowBLSSender,
            handle.clone(),
            node.clone(),
            id,
            dst2.clone(),
            params
        );
    } else {
        println!(
            "[SKIP] THRESHOLD_ONLY_VSS_SENDERS enabled: node {} does not send VSS because submit_threshold={}",
            self_idx,
            submit_threshold
        );
    }

    tasks
}

async fn wait_for_agreed_batches(
    delivered_batches: Arc<Mutex<HashMap<usize, DeliveredBatchData>>>,
    agreed_set: &[usize],
    wait_for: Duration,
) -> HashMap<usize, DeliveredBatchData> {
    let deadline = tokio::time::Instant::now() + wait_for;

    loop {
        let snapshot = {
            let locked = delivered_batches.lock().await;
            locked.clone()
        };

        if agreed_set
            .iter()
            .all(|sender| snapshot.contains_key(sender))
        {
            return snapshot;
        }

        if tokio::time::Instant::now() >= deadline {
            return snapshot;
        }

        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn print_agreed_batches(
    self_idx: usize,
    agreed_set: &[usize],
    batches: &HashMap<usize, DeliveredBatchData>,
) {
    let mut agreed_sorted = agreed_set.to_vec();
    agreed_sorted.sort_unstable();

    println!(
        "[AGREED SHARES] node {} local batch shares for agreed VSS ids {:?}",
        self_idx, agreed_sorted
    );

    for sender in agreed_sorted {
        match batches.get(&sender) {
            Some(batch) => {
                println!(
                    "[AGREED SHARES] sender={} secret_count={} com_count={}",
                    sender, batch.ys.len(), batch.coms.len()
                );
                for (secret_idx, share) in batch.ys.iter().enumerate() {
                    println!(
                        "[AGREED SHARES] sender={} secret_idx={} local_share={:?}",
                        sender, secret_idx, share
                    );
                }
            }
            None => {
                println!(
                    "[AGREED SHARES] sender={} local_secret_shares=<missing>",
                    sender
                );
            }
        }
    }
}

fn event_time_ms(handle_stat: &FinalizedHandleStats, label: &str) -> Option<u128> {
    handle_stat
        .get_events()
        .iter()
        .find_map(|(event_label, ts)| (event_label == label).then_some(*ts))
}

fn elapsed_ms(start: Option<u128>, end: Option<u128>) -> u128 {
    match (start, end) {
        (Some(start), Some(end)) => end.saturating_sub(start),
        _ => 0,
    }
}

fn bucket_sum(map: &std::collections::BTreeMap<usize, usize>, buckets: &[usize]) -> usize {
    buckets
        .iter()
        .map(|bucket| map.get(bucket).copied().unwrap_or(0))
        .sum()
}

fn write_bucket_phase_stats(
    output_dir: &PathBuf,
    node_id: usize,
    manager_stats: &FinalizedManagerStats,
    handle_stat: &FinalizedHandleStats,
) -> Result<()> {
    fs::create_dir_all(output_dir)?;

    let path = output_dir.join(format!("node_{}.csv", node_id));
    let mut file = File::create(&path)?;

    let start = handle_stat.get_start();
    let sharing_done = event_time_ms(handle_stat, "sharing_done");
    let consensus_done = event_time_ms(handle_stat, "consensus_done");
    let end = handle_stat.get_end();

    let sharing_bytes = bucket_sum(manager_stats.sent_bytes_map(), &[0, 1]);
    let sharing_count = bucket_sum(manager_stats.sent_count_map(), &[0, 1]);
    let sharing_time_ms = elapsed_ms(start, sharing_done);

    let consensus_bytes = bucket_sum(manager_stats.sent_bytes_map(), &[2]);
    let consensus_count = bucket_sum(manager_stats.sent_count_map(), &[2]);
    let consensus_time_from_start_ms = elapsed_ms(start, consensus_done);

    let rest_bytes = bucket_sum(manager_stats.sent_bytes_map(), &[5]);
    let rest_count = bucket_sum(manager_stats.sent_count_map(), &[5]);
    let rest_time_ms = elapsed_ms(consensus_done, end);

    writeln!(
        file,
        "{},{},{},{},{},{},{},{},{}",
        sharing_bytes,
        sharing_count,
        sharing_time_ms,
        consensus_bytes,
        consensus_count,
        consensus_time_from_start_ms,
        rest_bytes,
        rest_count,
        rest_time_ms
    )?;

    println!("Bucket phase stats written to {}", path.display());
    Ok(())
}

fn write_bucket5_breakdown_stats(
    output_dir: &PathBuf,
    node_id: usize,
    handle_stat: &FinalizedHandleStats,
) -> Result<()> {
    fs::create_dir_all(output_dir)?;

    let path = output_dir.join(format!("bucket5_node_{}.csv", node_id));
    let mut file = File::create(&path)?;

    let consensus_done = event_time_ms(handle_stat, "consensus_done");
    let wait_done = event_time_ms(handle_stat, BUCKET5_WAIT_FOR_AGREED_BATCHES_DONE_EVENT);
    let print_done = event_time_ms(handle_stat, BUCKET5_PRINT_AGREED_BATCHES_DONE_EVENT);
    let debug_done = event_time_ms(handle_stat, BUCKET5_DEBUG_BIVARIATE_DONE_EVENT);
    let end = handle_stat.get_end();

    writeln!(file, "stage,start_ms,end_ms,duration_ms")?;

    for (stage, start, end) in [
        ("wait_for_agreed_batches", consensus_done, wait_done),
        ("print_agreed_batches", wait_done, print_done),
        ("run_debug_bivariate_reshare", print_done, debug_done),
    ] {
        if let (Some(start), Some(end)) = (start, end) {
            writeln!(file, "{},{},{},{}", stage, start, end, end.saturating_sub(start))?;
        }
    }

    let bucket5_tail_start = debug_done
        .or(print_done)
        .or(wait_done)
        .or(consensus_done);
    if let (Some(start), Some(end)) = (bucket5_tail_start, end) {
        writeln!(
            file,
            "{},{},{},{}",
            "bucket5_tail",
            start,
            end,
            end.saturating_sub(start)
        )?;
    }

    if let (Some(start), Some(end)) = (consensus_done, end) {
        writeln!(
            file,
            "{},{},{},{}",
            "bucket5_total",
            start,
            end,
            end.saturating_sub(start)
        )?;
    }

    println!("Bucket 5 breakdown written to {}", path.display());
    Ok(())
}

fn print_bucket5_breakdown_stats(node_id: usize, handle_stat: &FinalizedHandleStats) {
    let consensus_done = event_time_ms(handle_stat, "consensus_done");
    let wait_done = event_time_ms(handle_stat, BUCKET5_WAIT_FOR_AGREED_BATCHES_DONE_EVENT);
    let print_done = event_time_ms(handle_stat, BUCKET5_PRINT_AGREED_BATCHES_DONE_EVENT);
    let debug_done = event_time_ms(handle_stat, BUCKET5_DEBUG_BIVARIATE_DONE_EVENT);
    let end = handle_stat.get_end();

    println!("Bucket 5 breakdown for node {}:", node_id);

    for (stage, start, end) in [
        ("wait_for_agreed_batches", consensus_done, wait_done),
        ("print_agreed_batches", wait_done, print_done),
        ("run_debug_bivariate_reshare", print_done, debug_done),
    ] {
        if let (Some(start), Some(end)) = (start, end) {
            println!("  {}: {} ms", stage, end.saturating_sub(start));
        }
    }

    let bucket5_tail_start = debug_done
        .or(print_done)
        .or(wait_done)
        .or(consensus_done);
    if let (Some(start), Some(end)) = (bucket5_tail_start, end) {
        println!("  bucket5_tail: {} ms", end.saturating_sub(start));
    }

    if let (Some(start), Some(end)) = (consensus_done, end) {
        println!("  bucket5_total: {} ms", end.saturating_sub(start));
    }
}

fn print_node_stage_mark(stage: &str, elapsed_ms: u128, round: Option<usize>) {
    match round {
        Some(round) => println!(
            "[NODE MARK] stage=\"{}\" elapsed={} ms round={}",
            stage, elapsed_ms, round
        ),
        None => println!(
            "[NODE MARK] stage=\"{}\" elapsed={} ms round=n/a",
            stage, elapsed_ms
        ),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PingMsg {
    pub from: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PongMsg {
    pub from: usize,
}
pub async fn start_precheck_responder(handle: ManagerHandle<usize>, id: Id, self_idx: usize) {
    let mut rx_ping = subscribe_msg!(handle, &id, PingMsg);

    loop {
        match rx_ping.recv().await {
            Some(msg) => {
                let net_sender = *msg.get_sender();

                if let Ok(_ping_msg) = msg.get_content::<PingMsg>() {
                    let pong = PongMsg { from: self_idx };
                    handle.send(net_sender, &id, &pong).await;
                }
            }
            None => {
                eprintln!("[PRECHECK RESPONDER] rx_ping closed for node {}", self_idx);
                break;
            }
        }
    }
}

use anyhow::bail;
pub async fn run_precheck_once(
    handle: ManagerHandle<usize>,
    id: Id,
    n: usize,
    self_idx: usize,
) -> Result<()> {
    let mut rx_pong = subscribe_msg!(handle, &id, PongMsg);

    for i in 0..n {
        if i == self_idx {
            continue;
        }
        let ping = PingMsg { from: self_idx };
        handle.send(i, &id, &ping).await;
        println!("[PRECHECK SEND] {} -> {}", self_idx, i);
    }

    let mut seen = HashSet::new();

    loop {
        if seen.len() == n - 1 {
            println!("[PRECHECK OK] node {} received all pongs", self_idx);
            return Ok(());
        }

        let wait_secs = 20;
        let start = std::time::Instant::now();

        println!(
            "[PRECHECK WAIT] node {} waiting up to {}s, seen={}/{}",
            self_idx,
            wait_secs,
            seen.len(),
            n - 1
        );

        match timeout(Duration::from_secs(wait_secs), rx_pong.recv()).await {
            Ok(Some(msg)) => {
                let elapsed = start.elapsed().as_secs_f64();
                println!(
                    "[PRECHECK RECV] node {} got something after {:.3}s",
                    self_idx, elapsed
                );

                let net_sender = *msg.get_sender();

                if let Ok(pong_msg) = msg.get_content::<PongMsg>() {
                    let peer = pong_msg.from;

                    if peer == net_sender && peer != self_idx {
                        if seen.insert(peer) {
                            println!(
                                "[PRECHECK PONG] node {} got pong from {} ({}/{}) after {:.3}s",
                                self_idx,
                                peer,
                                seen.len(),
                                n - 1,
                                elapsed
                            );
                        }
                    }
                }
            }

            Ok(None) => {
                let elapsed = start.elapsed().as_secs_f64();
                bail!(
                    "[PRECHECK FAIL] node {} rx_pong closed after {:.3}s",
                    self_idx,
                    elapsed
                );
            }

            Err(_) => {
                let elapsed = start.elapsed().as_secs_f64();

                let mut missing = Vec::new();
                for i in 0..n {
                    if i != self_idx && !seen.contains(&i) {
                        missing.push(i);
                    }
                }

                bail!(
                    "[PRECHECK FAIL] node {} timeout after {:.3}s waiting for pong; missing {:?}",
                    self_idx,
                    elapsed,
                    missing
                );
            }
        }
    }
}

fn main() -> Result<()> {
    simple_logger::init_with_level(log::Level::Warn).expect("Initializing logger failed!");
    let cli = Cli::parse();

    match cli.command {
        Commands::Generate {
            mut dir,
            file,
            latency_config,
            ips,
        } => {
            ensure!(dir.is_dir(), "dir is not a directory!");

            let contents = read_to_string(&file)?;
            let mut node_addrs: Vec<_> = contents
                .lines()
                .map(|x| SocketAddr::from_str(x.trim()))
                .collect::<Result<Vec<_>, _>>()?;
            let n = node_addrs.len();
            let th = n / 3;
            assert!(n >= 3 * th + 1);

            // deduplicate addresses
            node_addrs.sort();
            node_addrs.dedup();
            ensure!(
                node_addrs.len() == n,
                "Contains at least one duplicate socket address!"
            );

            let seed = b"hello";
            let g = G1Projective::generator();
            let h = G1Projective::hash_to_curve(
                seed,
                DST_PVSS_PUBLIC_PARAMS_GENERATION.as_slice(),
                b"h",
            );
            let params = RBCParams::new(n, th);
            let latency_cfg = match latency_config {
                Some(path) => Some(config::LatencyConfig::from_path(path)?),
                None => None,
            };
            let configs: Vec<_> = Node::<RBCParams>::generate_nodes(node_addrs, th, params)?;

            for (i, mut cfg) in configs.into_iter().enumerate() {
                if let Some(latency_cfg) = &latency_cfg {
                    let peer_latencies: HashMap<usize, u64> = latency_cfg
                        .peer_latencies(cfg.get_own_idx(), cfg.get_num_nodes())?
                        .into_iter()
                        .collect();
                    cfg.set_peer_latencies_ms(peer_latencies);
                }

                if ips {
                    dir.push(format!("{}.cfg", cfg.get_own_socket_addr().ip()));
                } else {
                    dir.push(format!("node_{}.cfg", i));
                }
                let file = File::create(&dir)?;
                let node_gen = NodeWithGens { node: cfg, g, h };
                bincode::serialize_into(&file, &node_gen)?;
                dir.pop();
            }
            Ok(())
        }

        Commands::Run {
            config,
            latency_config,
            tokio_threads,
            rayon_threads,
            stats,
            consensus,
            acss_type,
            deg,
            prg,
            wait,
            stop_after_shares,
            bucket_stats_dir,
        } => {
            let NodeWithGens { node, g, h } = read_config(config).expect("");
            let mut rt = tokio::runtime::Builder::new_multi_thread();

            if let Some(num_threads) = rayon_threads {
                rayon::ThreadPoolBuilder::new()
                    .num_threads(num_threads)
                    .build_global()
                    .unwrap();
            }

            if let Some(num_threads) = tokio_threads {
                rt.worker_threads(num_threads);
            }
            rt.enable_all().build().unwrap().block_on(async move {
                let runtime_latency_override = latency_config.is_some();
                let peer_latencies: HashMap<usize, u64> = match latency_config {
                    Some(path) => {
                        let latency_cfg = config::LatencyConfig::from_path(&path)?;
                        latency_cfg
                            .peer_latencies(node.get_own_idx(), node.get_num_nodes())?
                            .into_iter()
                            .collect()
                    }
                    None => node.get_peer_latencies_ms().clone(),
                };

                let mut handle = if runtime_latency_override {
                    node.spawn_manager_with_peer_latencies(peer_latencies.clone(), stats.should_collect())
                } else {
                    node.spawn_manager(stats.should_collect())
                };

                let n = node.get_num_nodes();
                let self_idx = node.get_own_idx();
                let submit_threshold: usize = node.get_threshold() * 2 + 1;
                let threshold_only_senders = env_flag_enabled("THRESHOLD_ONLY_VSS_SENDERS");

                let LowBlsParams { sc, secret: s, bases, dst: dst2 } = build_low_bls_params(deg, n, g, h, self_idx);
                let batch_secrets = {
                    let mut rng = thread_rng();
                    vec![
                        s.clone(),
                        InputSecret::new_random(&sc, true, &mut rng),
                    ]
                };

                let hostname = std::process::Command::new("hostname")
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or("unknown".to_string());

                let ip = std::process::Command::new("hostname")
                    .arg("-I")
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or("unknown".to_string());

                println!(
                    "[NODE INFO] rank={} host={} ip={} total_nodes={}",
                    self_idx, hostname, ip, n
                );

                println!("================ NODE DEBUG ================");
                println!("self_idx = {}", self_idx);
                println!(
                    "[RUN MODE] THRESHOLD_ONLY_VSS_SENDERS={} submit_threshold={}",
                    threshold_only_senders,
                    submit_threshold
                );

                for i in 0..node.get_num_nodes() {
                    println!(
                        "[ADDR MAP] rank {} -> {}",
                        i,
                        node.get_socket_addrs()[i]
                    );
                }
                if !peer_latencies.is_empty() {
                    println!("[LATENCY MAP] outgoing latencies from node {}", self_idx);
                    for i in 0..node.get_num_nodes() {
                        let latency_ms = peer_latencies.get(&i).copied().unwrap_or(0);
                        println!("[LATENCY MAP] {} -> {} = {} ms", self_idx, i, latency_ms);
                    }
                }
                println!("============================================");

                let hostname = std::process::Command::new("hostname")
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap();

                println!("[LOCAL] rank={} host={}", self_idx, hostname);

                let start_delay = Duration::from_millis(5000);

                println!("DST = {}", dst2);

                let arc_node = Arc::new(node);

                let kind = match consensus {
                    ConsensusMode::ACS => ConsensusKind::ACS,
                    ConsensusMode::HotStuff => ConsensusKind::HotStuff,
                };




                let consensus_inner = Consensus::new(
                    kind,
                    arc_node.clone(),
                    handle.clone(),
                    arc_node.get_own_idx(),
                    2 * arc_node.get_threshold() + 1,
                ).await;

                let (submit_tx, mut submit_rx) = mpsc::channel::<usize>(10_000);

                let mut consensus = consensus_inner;
                let mut final_output: Option<Vec<usize>> = None;
                let mut submitted: usize = 0;
                let mut threshold_marked: bool = false;
                let delivered_batches: Arc<Mutex<HashMap<usize, DeliveredBatchData>>> =
                    Arc::new(Mutex::new(HashMap::new()));

                let id = Id::new(0 as usize, vec![654]);

                tokio::spawn(start_precheck_responder(
                    handle.clone(),
                    id.clone(),
                    self_idx,
                ));

                tokio::time::sleep(std::time::Duration::from_millis(6000)).await;

                run_precheck_once(
                    handle.clone(),
                    id.clone(),
                    n,
                    self_idx,
                ).await.expect("precheck failed");

                handle.handle_stats_start("Node");
                let node_stage_start = Instant::now();
                print_node_stage_mark("start", 0, consensus.current_round());

                let _tasks = spawn_low_bls_n_instances(
                    handle.clone(),
                    arc_node.clone(),
                    sc.clone(),
                    bases,
                    batch_secrets,
                    dst2.clone(),
                    submit_threshold,
                    submit_tx,
                    delivered_batches.clone(),
                ).await;

                let test_stop = stop_after_shares;
                loop {
                    tokio::select! {
                        maybe_in = submit_rx.recv() => {
                            match maybe_in {
                                Some(input) => {
                                    if test_stop {
                                        submitted += 1;
                                        println!("[TEST] reached {} completed BLS sharings, continuting", submitted);

                                        if !threshold_marked && submitted >= submit_threshold {
                                            threshold_marked = true;
                                            handle.handle_stats_event("sharing_done");
                                            print_node_stage_mark(
                                                "sharing_done",
                                                node_stage_start.elapsed().as_millis(),
                                                consensus.current_round(),
                                            );
                                            println!("[TEST] reached {} completed BLS sharings, exiting early", submit_threshold);
                                            break;
                                        }
                                    } else {
                                        submitted += 1;

                                        if !threshold_marked && submitted >= submit_threshold {
                                            threshold_marked = true;
                                            handle.handle_stats_event("sharing_done");
                                            print_node_stage_mark(
                                                "sharing_done",
                                                node_stage_start.elapsed().as_millis(),
                                                consensus.current_round(),
                                            );
                                        }

                                        if let Err(e) = consensus.submit(input).await {
                                            eprintln!("[ERR] submit({}) failed: {:?}", input, e);
                                        }
                                    }
                                }
                                None => {
                                }
                            }
                        }

                        maybe_out = consensus.recv_output(), if !test_stop => {
                            if let Some((inst, subset)) = maybe_out {
                                println!("Consensus output: {:?} {:?}", inst, subset);
                                handle.handle_stats_event("consensus_done");
                                let consensus_round = consensus.current_round().map(|_| inst);
                                print_node_stage_mark(
                                    "consensus_done",
                                    node_stage_start.elapsed().as_millis(),
                                    consensus_round,
                                );
                                final_output = Some(subset);
                                break;
                            }
                        }

                        _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {
                            println!("[tick] still running...");
                        }
                    }
                }

                println!("Consensus Closed");

                if let Some(agreed_set) = final_output.as_ref() {
                    let agreed_batches = wait_for_agreed_batches(
                        delivered_batches.clone(),
                        agreed_set,
                        Duration::from_secs(10),
                    ).await;
                    handle.handle_stats_event(BUCKET5_WAIT_FOR_AGREED_BATCHES_DONE_EVENT);
                    print_agreed_batches(self_idx, agreed_set, &agreed_batches);
                    handle.handle_stats_event(BUCKET5_PRINT_AGREED_BATCHES_DONE_EVENT);
                    run_debug_bivariate_reshare(
                        handle.clone(),
                        arc_node.clone(),
                        self_idx,
                        agreed_set,
                        bases,
                        &agreed_batches,
                    ).await;
                    handle.handle_stats_event(BUCKET5_DEBUG_BIVARIATE_DONE_EVENT);
                }

                print_node_stage_mark(
                    "all_done",
                    node_stage_start.elapsed().as_millis(),
                    consensus.current_round(),
                );
                handle.handle_stats_end().await;

                println!("Waiting for sometime before shutting down, so others can finish.");
                thread::sleep(start_delay);

                println!("Shutdown");
                consensus.shutdown().await;
                println!("Shutdown complete");

                // Stats
                let manager_stats = handle.sender_stats().await;
                // Shutdown handle gracefully
                handle.shutdown().await;

                if let Some(manager_stats) = manager_stats {
                    if let Some(handle_stat) = manager_stats
                        .handle_stats()
                        .iter()
                        .find(|handle_stat| handle_stat.get_label().as_deref() == Some("Node"))
                    {
                        write_bucket_phase_stats(
                            &bucket_stats_dir,
                            self_idx,
                            &manager_stats,
                            handle_stat,
                        )?;
                        write_bucket5_breakdown_stats(
                            &bucket_stats_dir,
                            self_idx,
                            handle_stat,
                        )?;
                        print_bucket5_breakdown_stats(self_idx, handle_stat);
                    }

                    match stats {
                        Stats::Full => {
                            let serialized = serde_json::to_string(&manager_stats)?;
                            println!("{}", serialized);
                        }
                        Stats::Partial => {
                            for handle_stat in manager_stats.handle_stats().iter() {
                                let label = handle_stat.get_label();
                                if label.is_some() && label.as_ref().unwrap() == "Node" {
                                    // csv node_id,sent_bytes,sent_count,duration
                                    // let total_duration = handle_stat.duration().expect("No duration!");
                                    // let duartion = total_duration-start_delay;
                                    if !test_stop {
                                        println!("Manual Latency = {:?}", std::env::var("MANUAL_LAT_MS"));
                                        println!("Final ooutput = {:?}", final_output.clone().unwrap());
                                    }
                                    println!("{},bytes = {},msg count = {}, time = {}", self_idx,
                                             manager_stats.sent_bytes(),
                                             manager_stats.sent_count(),
                                             handle_stat.duration().expect("No duration!"));
                                    manager_stats.dump_bucket_maps();
                                    handle_stat.dump_stages();
                                } else if label.is_some()
                                    && label.as_ref().unwrap() == "ConsensusProtocol"
                                {
                                    println!(
                                        "{},consensus-only time = {}",
                                        self_idx,
                                        handle_stat.duration().expect("No duration!")
                                    );
                                    handle_stat.dump_stages();
                                }
                            }
                        }
                        Stats::Off => {}
                    }
                }
                println!("END");
                Ok(())
            })
        }
    }
}

// hotstuff 0,bytes = 4344,msg count = 49, time = 344
// acs 0,bytes = 60473,msg count = 300, time = 462

use crate::config::Committee;
use crate::consensus::{ConsensusMessage, Round};
use crate::messages::{Block, QC, TC};
use crypto::{Digest, PublicKey, SignatureService};
use log::{debug, info};
// use network::{CancelHandler, ReliableSender};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use tokio::sync::broadcast;
use tokio::sync::mpsc::{Receiver, Sender};
use network::message::Id;
use network::network::manager::ManagerHandle;

#[derive(Debug)]
pub enum ProposerMessage {
    Make(Round, QC, Option<TC>),
    Cleanup(Vec<Digest>),
}

pub struct Proposer {
    name: PublicKey,
    committee: Committee,
    signature_service: SignatureService,
    // rx_mempool: Receiver<Digest>,
    rx_message: Receiver<ProposerMessage>,
    tx_loopback: Sender<Block>,
    buffer: HashSet<Digest>,
    // network: ReliableSender,
    pub handle_id: Id,
    pub handle: ManagerHandle<usize>,
    pub addr2id: HashMap<SocketAddr, usize>,
    pub my_id: usize,
}

impl Proposer {
    pub fn  spawn(
        name: PublicKey,
        committee: Committee,
        signature_service: SignatureService,
        // rx_mempool: Receiver<Digest>,
        rx_message: Receiver<ProposerMessage>,
        tx_loopback: Sender<Block>,
        handle: ManagerHandle<usize>,
        handle_id: Id,
        addr2id: HashMap<SocketAddr, usize>,
        my_id: usize,
        _tx_termination: broadcast::Sender<i32>,
    ) {
        tokio::spawn(async move {
            Self {
                name,
                committee,
                signature_service,
                // rx_mempool,
                rx_message,
                tx_loopback,
                buffer: HashSet::new(),
                // network: ReliableSender::new(),
                handle,
                handle_id,
                my_id,
                addr2id,
            }
            .run()
            .await;
        });
    }

    /// Helper function. It waits for a future to complete and then delivers a value.
    // async fn waiter(wait_for: CancelHandler, deliver: Stake) -> Stake {
    //     let _ = wait_for.await;
    //     deliver
    // }

    async fn make_block(&mut self, round: Round, qc: QC, tc: Option<TC>) {

        debug!("📦 Proposer {:?} round {} buffer before drain = {:?}", self.name, round, self.buffer);
        // Generate a new block.
        let raw = format!("{:?} Proposal from {:?}", self.name, self.name);
        let set = vec![self.my_id];
        let mut bytes = [0u8; 32];
        let raw_bytes = raw.as_bytes();
        let len = std::cmp::min(raw_bytes.len(), 32);
        bytes[..len].copy_from_slice(&raw_bytes[..len]);
        let fake_digest = Digest(bytes);
        let payload = vec![fake_digest];

        let block = Block::new(
            qc,
            tc,
            self.name,
            round,
            // /* payload */ self.buffer.drain().collect(),
            payload,
            set.clone(),
            self.signature_service.clone(),
        )
        .await;

        debug!("Created {} --> {:?} {:?} block.qc.round = {:?}", block, block.payload, set, block.qc.round);

        if !block.payload.is_empty() {
            info!("Created {}", block);

            #[cfg(feature = "benchmark")]
            for x in &block.payload {
                // NOTE: This log entry is used to compute performance.
                println!("Created {} -> {:?}", block, x);
                info!("Created {} -> {:?}", block, x);
            }
        }
        debug!("Created {:?}", block);

        // Broadcast our new block.
        debug!("Broadcasting {:?}", block);
        let addresses: Vec<SocketAddr> = self
            .committee
            .broadcast_addresses(&self.name)
            .iter()
            .map(|(_, addr)| *addr)
            .collect();
        // let message = bincode::serialize(&ConsensusMessage::Propose(block.clone()), set.clone())
        //     .expect("Failed to serialize block");

        debug!("Genblock {}, {:?}", block, set);

        for address in addresses {
            let target = *self.addr2id.get(&address).unwrap();
            self.handle.send(target, &self.handle_id, &ConsensusMessage::Propose(block.clone())).await;
        }


        // Send our block to the core for processing.
        self.tx_loopback
            .send(block)
            .await
            .expect("Failed to send block");

    }

    async fn run(&mut self) {
        loop {
            tokio::select! {
                // Some(digest) = self.rx_mempool.recv() => {
                //     println!("Received digest {:?}", digest);
                //     //if self.buffer.len() < 155 {
                //         self.buffer.insert(digest);
                //     //}
                // },
                Some(message) = self.rx_message.recv() => match message {
                    ProposerMessage::Make(round, qc, tc) => self.make_block(round, qc, tc).await,
                    ProposerMessage::Cleanup(digests) => {
                        for x in &digests {
                            self.buffer.remove(x);
                        }
                    }
                }
            }
        }
    }
}

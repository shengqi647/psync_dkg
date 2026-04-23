use crate::block_store::BlockStore;
use crate::config::{Committee, Parameters};
use crate::core::Core;
use crate::helper::Helper;
use crate::leader::LeaderElector;
use std::collections::{HashMap, HashSet};
// use crate::mempool::MempoolDriver;
use crate::messages::{Block, Timeout, Vote, TC};
use crate::proposer::Proposer;
use crate::synchronizer::Synchronizer;
use crypto::{Digest, PublicKey, SignatureService};
use log::info;
// use mempool::ConsensusMempoolMessage;
// use network::{MessageHandler, Receiver as NetworkReceiver, Writer};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use tokio::sync::broadcast;
use tokio::sync::mpsc::{channel, Sender};
use tokio::sync::Mutex;

/// The default channel capacity for each channel of the consensus.
pub const CHANNEL_CAPACITY: usize = 1_000;

/// The consensus round number.
pub type Round = u64;
pub type InputBySender = Arc<Mutex<HashMap<usize, Vec<u32>>>>;
pub type CompletedInputs = Arc<Mutex<HashSet<u32>>>;

use network::message::Id;
use network::network::manager::ManagerHandle;
use network::subscribe_msg;

#[derive(Serialize, Deserialize, Debug)]
pub enum ConsensusMessage {
    Propose(Block),
    Vote(Vote),
    Timeout(Timeout),
    TC(TC),
    SyncRequest(Digest, PublicKey),
}

pub struct Consensus;

impl Consensus {
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        name: PublicKey,
        committee: Committee,
        parameters: Parameters,
        signature_service: SignatureService,
        store: BlockStore,
        // rx_mempool: Receiver<Digest>,
        // tx_mempool: Sender<ConsensusMempoolMessage>,
        tx_commit: Sender<Block>,

        handle: ManagerHandle<usize>,
        handle_id: Id,
        my_id: usize,
        addr2id: HashMap<SocketAddr, usize>,
        tx_termination: broadcast::Sender<i32>,
        input_by_sender: InputBySender,
        completed_inputs: CompletedInputs,
        current_round: Arc<AtomicU64>,
    ) {
        // NOTE: This log entry is used to compute performance.
        parameters.log();

        let (tx_consensus, rx_consensus) = channel(CHANNEL_CAPACITY);
        let (tx_loopback, rx_loopback) = channel(CHANNEL_CAPACITY);
        let (tx_proposer, rx_proposer) = channel(CHANNEL_CAPACITY);
        let (tx_helper, rx_helper) = channel(CHANNEL_CAPACITY);

        let tx_consensus2 = tx_consensus.clone();
        let tx_helper2 = tx_helper.clone();
        // Spawn the network receiver.
        let mut address = committee
            .address(&name)
            .expect("Our public key is not in the committee");
        address.set_ip("0.0.0.0".parse().unwrap());
        // NetworkReceiver::spawn(
        //     address,
        //     /* handler */
        //     ConsensusReceiverHandler {
        //         tx_consensus: tx_consensus1,
        //         tx_helper: tx_helper1,
        //     },
        // );
        info!(
            "Node {} listening to consensus messages on {}",
            name, address
        );

        // Make the leader election module.
        let leader_elector = LeaderElector::new(committee.clone());

        // Make the mempool driver.
        // let mempool_driver = MempoolDriver::new(store.clone(), tx_mempool, tx_loopback.clone());

        // Make the synchronizer.
        let synchronizer = Synchronizer::new(
            name,
            committee.clone(),
            store.clone(),
            tx_loopback.clone(),
            parameters.sync_retry_delay,
            handle.clone(),
            handle_id.clone(),
            my_id,
            addr2id.clone(),
            tx_termination.clone(),
        );

        // Spawn the consensus core.
        Core::spawn(
            name,
            committee.clone(),
            signature_service.clone(),
            store.clone(),
            leader_elector,
            // mempool_driver,
            synchronizer,
            parameters.timeout_delay,
            /* rx_message */ rx_consensus,
            rx_loopback,
            tx_proposer,
            tx_commit,
            handle.clone(),
            handle_id.clone(),
            my_id,
            addr2id.clone(),
            tx_termination.clone(),
            input_by_sender.clone(),
            completed_inputs.clone(),
            current_round,
        );

        // Spawn the block proposer.
        Proposer::spawn(
            name,
            committee.clone(),
            signature_service,
            // rx_mempool,
            /* rx_message */ rx_proposer,
            tx_loopback,
            handle.clone(),
            handle_id.clone(),
            addr2id.clone(),
            my_id,
            tx_termination.clone(),
        );

        // Spawn the helper module.
        Helper::spawn(
            committee,
            store,
            /* rx_requests */ rx_helper,
            handle.clone(),
            handle_id.clone(),
            addr2id.clone(),
            tx_termination.clone(),
        );

        tokio::spawn(Self::run(
            handle,
            handle_id,
            tx_consensus2,
            tx_helper2,
            my_id,
        ));
    }

    pub async fn run(
        handle: ManagerHandle<usize>,
        handle_id: Id,
        tx_consensus: Sender<ConsensusMessage>,
        tx_helper: Sender<(Digest, PublicKey)>,
        _my_id: usize,
    ) {
        log::debug!("network Received Run");
        let mut rx = subscribe_msg!(handle.clone(), &handle_id, ConsensusMessage);
        while let Some(envelope) = rx.recv().await {
            log::debug!("Received One!");
            match envelope.get_content::<ConsensusMessage>() {
                Ok(msg) => {
                    log::debug!("Received One! {:?}", msg);
                    match msg {
                        ConsensusMessage::SyncRequest(missing, origin) => {
                            log::debug!("network Received msg Sync");
                            tx_helper
                                .send((missing, origin))
                                .await
                                .expect("Failed to send consensus message");
                        }
                        ConsensusMessage::Propose(_)
                        | ConsensusMessage::Vote(_)
                        | ConsensusMessage::Timeout(_)
                        | ConsensusMessage::TC(_) => {
                            log::debug!("network Received msg ConsensusMsg");
                            tx_consensus
                                .send(msg)
                                .await
                                .expect("Failed to send consensus message");
                        }
                    }
                }
                Err(e) => log::warn!("decode consensus message failed: {}", e),
            }
        }
        // while let Some(msg) = rx.recv().await {
        //     println!("network Received! {:?}", msg);
        //     match msg.get_content::<ConsensusMessage>() {
        //         Ok(ConsensusMessage::SyncRequest(missing, origin)) => {
        //             println!("network Received msg Sync");
        //             tx_helper.send((missing, origin)).await;
        //         }
        //         Ok(other) => {
        //             println!("network Received msg ConsensusMsg");
        //             tx_consensus.send(other).await;
        //         }
        //         Err(e) => {
        //             println!("network Received msg error");
        //             log::warn!("failed to decode consensus message: {}", e);
        //         }
        //     }
        // }
    }
}

/// Defines how the network receiver handles incoming primary messages.
#[derive(Clone)]
struct ConsensusReceiverHandler {
    tx_consensus: Sender<ConsensusMessage>,
    tx_helper: Sender<(Digest, PublicKey)>,
}

// #[async_trait]
// impl MessageHandler for ConsensusReceiverHandler {
//     async fn dispatch(&self, writer: &mut Writer, serialized: Bytes) -> Result<(), Box<dyn Error>> {
//         // Deserialize and parse the message.
//         match bincode::deserialize(&serialized).map_err(ConsensusError::SerializationError)? {
//             ConsensusMessage::SyncRequest(missing, origin) => self
//                 .tx_helper
//                 .send((missing, origin))
//                 .await
//                 .expect("Failed to send consensus message"),
//             message @ ConsensusMessage::Propose(..) => {
//                 // Reply with an ACK.
//                 let _ = writer.send(Bytes::from("Ack")).await;
//
//                 // Pass the message to the consensus core.
//                 self.tx_consensus
//                     .send(message)
//                     .await
//                     .expect("Failed to consensus message")
//             }
//             message => self
//                 .tx_consensus
//                 .send(message)
//                 .await
//                 .expect("Failed to consensus message"),
//         }
//         Ok(())
//     }
// }

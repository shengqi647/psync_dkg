use std::collections::HashMap;
use std::net::SocketAddr;
use crate::block_store::BlockStore;
use crate::config::Committee;
use crate::consensus::ConsensusMessage;
use crypto::{Digest, PublicKey};
use log::warn;
use tokio::sync::broadcast;
// use network::SimpleSender;
use tokio::sync::mpsc::Receiver;
use network::message::Id;
use network::network::manager::ManagerHandle;

/// A task dedicated to help other authorities by replying to their sync requests.
pub struct Helper {
    /// The committee information.
    committee: Committee,
    /// The persistent storage.
    store: BlockStore,
    /// Input channel to receive sync requests.
    rx_requests: Receiver<(Digest, PublicKey)>,
    /// A network sender to reply to the sync requests.
    // network: SimpleSender,
    pub handle: ManagerHandle<usize>,
    pub id: Id,
    pub addr2id: HashMap<SocketAddr, usize>,
}

impl Helper {
    pub fn spawn(committee: Committee, store: BlockStore, rx_requests: Receiver<(Digest, PublicKey)>, handle: ManagerHandle<usize>, id: Id, addr2id: HashMap<SocketAddr, usize>, _sender: broadcast::Sender<i32>) {
        tokio::spawn(async move {
            Self {
                committee,
                store,
                rx_requests,
                // network: SimpleSender::new(),
                handle,
                id,
                addr2id,
            }
            .run()
            .await;
        });
    }

    async fn run(&mut self) {
        while let Some((digest, origin)) = self.rx_requests.recv().await {
            // TODO [issue #58]: Do some accounting to prevent bad nodes from monopolizing our resources.

            // get the requestors address.
            let address = match self.committee.address(&origin) {
                Some(x) => x,
                None => {
                    warn!("Received sync request from unknown authority: {}", origin);
                    continue;
                }
            };

            // Reply to the request (if we can).
            if let Some(bytes) = self
                .store
                .read(digest.to_vec())
                .await
                .expect("Failed to read from storage")
            {
                let block =
                    bincode::deserialize(&bytes).expect("Failed to deserialize our own block");
                println!("helper send block");
                let msg = ConsensusMessage::Propose(block);
                let target = *self.addr2id.get(&address).unwrap();
                self.handle.send(target, &self.id, &msg).await;

            }
        }
    }
}

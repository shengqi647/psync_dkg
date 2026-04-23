use crate::aggregator::Aggregator;
use crate::block_store::BlockStore;
use crate::config::Committee;
use crate::consensus::{CompletedInputs, ConsensusMessage, InputBySender, Round};
use crate::error::{ConsensusError, ConsensusResult};
use crate::leader::LeaderElector;
// use crate::mempool::MempoolDriver;
use crate::messages::{Block, Timeout, Vote, QC, TC};
use crate::proposer::ProposerMessage;
use crate::synchronizer::Synchronizer;
use crate::timer::Timer;
use async_recursion::async_recursion;
use crypto::Hash as _;
use crypto::{PublicKey, SignatureService};
use log::{debug, error, info, warn};
// use network::SimpleSender;
use std::cmp::max;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::sync::broadcast;
use tokio::sync::mpsc::{Receiver, Sender};
use network::message::Id;
use network::network::manager::ManagerHandle;

pub struct Core {
    name: PublicKey,
    committee: Committee,
    store: BlockStore,
    signature_service: SignatureService,
    leader_elector: LeaderElector,
    // mempool_driver: MempoolDriver,
    synchronizer: Synchronizer,
    rx_message: Receiver<ConsensusMessage>,
    rx_loopback: Receiver<Block>,
    tx_proposer: Sender<ProposerMessage>,
    tx_commit: Sender<Block>,
    round: Round,
    last_voted_round: Round,
    last_committed_round: Round,
    high_qc: QC,
    timer: Timer,
    aggregator: Aggregator,
    // network: SimpleSender,
    handle: ManagerHandle<usize>,
    handle_id: Id,
    addr2id: HashMap<SocketAddr, usize>,
    pub my_id: usize,
    terminated: Arc<AtomicBool>,
    pub tx_termination: broadcast::Sender<i32>,
    input_by_sender: InputBySender,
    completed_inputs: CompletedInputs,
    current_round: Arc<AtomicU64>,
}

impl Core {
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        name: PublicKey,
        committee: Committee,
        signature_service: SignatureService,
        store: BlockStore,
        leader_elector: LeaderElector,
        // mempool_driver: MempoolDriver,
        synchronizer: Synchronizer,
        timeout_delay: u64,
        rx_message: Receiver<ConsensusMessage>,
        rx_loopback: Receiver<Block>,
        tx_proposer: Sender<ProposerMessage>,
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
        tokio::spawn(async move {
            current_round.store(1, Ordering::Relaxed);
            Self {
                name,
                committee: committee.clone(),
                signature_service,
                store,
                leader_elector,
                // mempool_driver,
                synchronizer,
                rx_message,
                rx_loopback,
                tx_proposer,
                tx_commit,
                round: 1,
                last_voted_round: 0,
                last_committed_round: 0,
                high_qc: QC::genesis(),
                timer: Timer::new(timeout_delay),
                aggregator: Aggregator::new(committee),
                // network: SimpleSender::new(),
                handle,
                handle_id,
                my_id,
                addr2id,
                terminated: Arc::new(AtomicBool::new(false)),
                tx_termination,
                input_by_sender,
                completed_inputs,
                current_round,
            }
            .run()
            .await
        });
    }

    async fn store_block(&mut self, block: &Block) {
        let key = block.digest().to_vec();
        let value = bincode::serialize(block).expect("Failed to serialize block");
        self.store.write(key, value).await;
    }

    fn increase_last_voted_round(&mut self, target: Round) {
        self.last_voted_round = max(self.last_voted_round, target);
    }

    async fn leader_input_is_complete(&self, leader_id: usize) -> bool {
        let advertised = {
            let locked = self.input_by_sender.lock().await;
            locked.get(&leader_id).cloned()
        };

        let Some(advertised) = advertised else {
            info!(
                "Voting gated: missing input_by_sender entry for leader {}",
                leader_id
            );
            return false;
        };

        if advertised.is_empty() {
            info!("Voting gated: leader {} advertised an empty input set", leader_id);
            return false;
        }

        let missing = {
            let completed = self.completed_inputs.lock().await;
            advertised
                .iter()
                .copied()
                .filter(|dealer| !completed.contains(dealer))
                .collect::<Vec<_>>()
        };

        if !missing.is_empty() {
            info!(
                "Voting gated: leader {} advertised {:?}, missing local VSS {:?}",
                leader_id, advertised, missing
            );
            return false;
        }

        true
    }

    async fn make_vote(&mut self, block: &Block) -> Option<Vote> {
        debug!("Voting? block.round={} qc.round={} last_voted_round={}", block.round, block.qc.round, self.last_voted_round);
        // Check if we can vote for this block.
        let safety_rule_1 = block.round > self.last_voted_round;
        let mut safety_rule_2 = block.qc.round + 1 == block.round;
        if let Some(ref tc) = block.tc {
            let mut can_extend = tc.round + 1 == block.round;
            can_extend &= block.qc.round >= *tc.high_qc_rounds().iter().max().expect("Empty TC");
            safety_rule_2 |= can_extend;
        }
        if !(safety_rule_1 && safety_rule_2) {
            info!("Voting failed");
            return None;
        }

        let Some(leader_id) = block.proposer_set.first().copied() else {
            info!("Voting gated: block {:?} has no proposer_set entry", block);
            return None;
        };

        if !self.leader_input_is_complete(leader_id).await {
            return None;
        }

        // Ensure we won't vote for contradicting blocks.
        self.increase_last_voted_round(block.round);
        // TODO [issue #15]: Write to storage preferred_round and last_voted_round.
        Some(Vote::new(block, self.name, self.signature_service.clone()).await)
    }

    async fn commit(&mut self, block: Block) -> ConsensusResult<()> {
        if self.last_committed_round >= block.round {
            return Ok(());
        }

        info!("Committed {} -> {:?}", block, block.payload);
        println!("Committed {} -> {:?}", block, block.payload);



        // Ensure we commit the entire chain. This is needed after view-change.
        let mut to_commit = VecDeque::new();
        let mut parent = block.clone();
        while self.last_committed_round + 1 < parent.round {
            let ancestor = self
                .synchronizer
                .get_parent_block(&parent)
                .await?
                .expect("We should have all the ancestors by now");
            to_commit.push_front(ancestor.clone());
            parent = ancestor;
        }
        to_commit.push_front(block.clone());

        // Save the last committed block.
        self.last_committed_round = block.round;

        // Send all the newly committed blocks to the node's application layer.
        while let Some(block) = to_commit.pop_back() {
            if !block.payload.is_empty() {
                info!("Committed {}", block);

                #[cfg(feature = "benchmark")]
                for x in &block.payload {
                    // NOTE: This log entry is used to compute performance.
                    info!("Committed {} -> {:?}", block, x);
                }
            }
            debug!("Committed before call: {:?}", block);
            println!("Committed before call: {} digest {:?}", block, block.payload);

            if let Err(e) = self.tx_commit.send(block.clone()).await {
                warn!("Failed to send block through the commit channel: {}", e);
            }
        }
        Ok(())
    }

    fn update_high_qc(&mut self, qc: &QC) {
        debug!("qc {:?} and high_qc round: {:?}", qc.round, self.high_qc.round);
        if qc.round > self.high_qc.round {
            debug!("High QC round is {}", qc.round);
            self.high_qc = qc.clone();
        }
    }

    async fn local_timeout_round(&mut self) -> ConsensusResult<()> {
        warn!("Timeout reached for round {}", self.round);
        if self.terminated.load(std::sync::atomic::Ordering::SeqCst) {
            println!("terminated = true");
            self.timer.stop();
            return Ok(());
        } else {
            println!("terminated = false");
        }

        // Increase the last voted round.
        self.increase_last_voted_round(self.round);

        // Make a timeout message.
        let timeout = Timeout::new(
            self.high_qc.clone(),
            self.round,
            self.name,
            self.signature_service.clone(),
        )
        .await;
        debug!("Created {:?}", timeout);

        // Reset the timer.
        self.timer.reset();

        // Broadcast the timeout message.
        debug!("Broadcasting {:?}", timeout);
        let addresses: Vec<SocketAddr> = self
            .committee
            .broadcast_addresses(&self.name)
            .into_iter()
            .map(|(_, x)| x)
            .collect();
        for address in addresses {
            let target = *self.addr2id.get(&address).unwrap();
            self.handle.send(target, &self.handle_id, &ConsensusMessage::Timeout(timeout.clone())).await;
        }
        // Process our message.
        self.handle_timeout(&timeout).await
    }

    #[async_recursion]
    async fn handle_vote(&mut self, vote: &Vote) -> ConsensusResult<()> {
        debug!("Processing {:?}", vote);
        if vote.round < self.round {
            return Ok(());
        }

        // Ensure the vote is well formed.
        vote.verify(&self.committee)?;

        // Add the new vote to our aggregator and see if we have a quorum.
        if let Some(qc) = self.aggregator.add_vote(vote.clone())? {
            debug!("Assembled {:?}", qc);

            // Process the QC.
            debug!("handle_vote {:?} processing qc", vote);
            self.process_qc(&qc).await;
            debug!("updated qc round {}", self.high_qc.round);

            // Make a new block if we are the next leader.
            if self.name == self.leader_elector.get_leader(self.round) {
                self.generate_proposal(None).await;
            }
        }
        Ok(())
    }

    async fn handle_timeout(&mut self, timeout: &Timeout) -> ConsensusResult<()> {
        debug!("Processing {:?}", timeout);

        if timeout.round < self.round {
            return Ok(());
        }

        // Ensure the timeout is well formed.
        timeout.verify(&self.committee)?;

        // Process the QC embedded in the timeout.
        debug!("handle_timeout  processing qc");
        self.process_qc(&timeout.high_qc).await;
        debug!("updated qc round {}", self.high_qc.round);

        // Add the new vote to our aggregator and see if we have a quorum.
        if let Some(tc) = self.aggregator.add_timeout(timeout.clone())? {
            debug!("Assembled {:?}", tc);

            // Try to advance the round.
            self.advance_round(tc.round).await;

            // Broadcast the TC.
            debug!("Broadcasting {:?}", tc);
            let addresses: Vec<SocketAddr> = self
                .committee
                .broadcast_addresses(&self.name)
                .into_iter()
                .map(|(_, x)| x)
                .collect();
            for address in addresses {
                let target = *self.addr2id.get(&address).unwrap();
                self.handle.send(target, &self.handle_id, &ConsensusMessage::TC(tc.clone())).await;
            }

            // Make a new block if we are the next leader.
            if self.name == self.leader_elector.get_leader(self.round) {
                self.generate_proposal(Some(tc)).await;
            }
        }
        Ok(())
    }

    #[async_recursion]
    async fn advance_round(&mut self, round: Round) {
        debug!("advance_roudn round {}", round);
        if round < self.round {
            return;
        }
        // Reset the timer and advance round.
        self.timer.reset();
        self.round = round + 1;
        self.current_round.store(self.round, Ordering::Relaxed);
        debug!("Moved to round {}", self.round);

        // Cleanup the vote aggregator.
        self.aggregator.cleanup(&self.round);
    }

    #[async_recursion]
    async fn generate_proposal(&mut self, tc: Option<TC>) {
        if self.terminated.load(std::sync::atomic::Ordering::SeqCst) {
            println!("is_terminated = true");
            return;
        } else {
            println!("is_terminated = false");
        }

        println!("generate_proposal {:?} {:?}", self.round, self.high_qc.round);
        self.tx_proposer
            .send(ProposerMessage::Make(self.round, self.high_qc.clone(), tc))
            .await
            .expect("Failed to send message to proposer");
    }

    async fn cleanup_proposer(&mut self, b0: &Block, b1: &Block, block: &Block) {
        let digests = b0
            .payload
            .iter()
            .cloned()
            .chain(b1.payload.iter().cloned())
            .chain(block.payload.iter().cloned())
            .collect();
        self.tx_proposer
            .send(ProposerMessage::Cleanup(digests))
            .await
            .expect("Failed to send message to proposer");
    }

    async fn process_qc(&mut self, qc: &QC) {
        self.advance_round(qc.round).await;
        self.update_high_qc(qc);
    }

    #[async_recursion]
    async fn process_block(&mut self, block: &Block) -> ConsensusResult<()> {
        debug!("Processing {:?}", block);

        // Let's see if we have the last three ancestors of the block, that is:
        //      b0 <- |qc0; b1| <- |qc1; block|
        // If we don't, the synchronizer asks for them to other nodes. It will
        // then ensure we process both ancestors in the correct order, and
        // finally make us resume processing this block.
        let (b0, b1) = match self.synchronizer.get_ancestors(block).await? {
            Some(ancestors) => ancestors,
            None => {
                debug!("Processing of {} suspended: missing parent", block.digest());
                return Ok(());
            }
        };

        // Store the block only if we have already processed all its ancestors.
        self.store_block(block).await;

        self.cleanup_proposer(&b0, &b1, block).await;

        // Check if we can commit the head of the 2-chain.
        // Note that we commit blocks only if we have all its ancestors.
        if b0.round + 1 == b1.round {
            // self.mempool_driver.cleanup(b0.round).await;
            self.commit(b0).await?;
        }

        // Ensure the block's round is as expected.
        // This check is important: it prevents bad leaders from producing blocks
        // far in the future that may cause overflow on the round number.
        if block.round != self.round {
            return Ok(());
        }

        // See if we can vote for this block.
        if let Some(vote) = self.make_vote(block).await {
            debug!("Created {:?}", vote);
            // Process our own vote immediately and broadcast it to every other replica.
            // This removes the next-leader-only vote collection bottleneck.
            self.handle_vote(&vote).await?;

            for (_, address) in self.committee.broadcast_addresses(&self.name) {
                let id = *self.addr2id.get(&address).unwrap();
                self.handle
                    .send(id, &self.handle_id, &ConsensusMessage::Vote(vote.clone()))
                    .await;
            }
        }
        Ok(())
    }

    async fn handle_proposal(&mut self, block: &Block) -> ConsensusResult<()> {
        let digest = block.digest();

        // Ensure the block proposer is the right leader for the round.
        ensure!(
            block.author == self.leader_elector.get_leader(block.round),
            ConsensusError::WrongLeader {
                digest,
                leader: block.author,
                round: block.round
            }
        );

        // Check the block is correctly formed.
        block.verify(&self.committee)?;

        // Process the QC. This may allow us to advance round.
        debug!("handle_proposal {:?} {}", block, block);
        self.process_qc(&block.qc).await;
        debug!("update_high_qc {:?}", self.high_qc.round);

        // Process the TC (if any). This may also allow us to advance round.
        if let Some(ref tc) = block.tc {
            self.advance_round(tc.round).await;
        }

        // Let's see if we have the block's data. If we don't, the mempool
        // will get it and then make us resume processing this block.
        // if !self.mempool_driver.verify(block.clone()).await? {
        //     println!("mempool verify failed");
        //     debug!("Processing of {} suspended: missing payload", digest);
        //     return Ok(());
        // }

        // All check pass, we can process this block.
        self.process_block(block).await
    }

    async fn handle_tc(&mut self, tc: TC) -> ConsensusResult<()> {
        tc.verify(&self.committee)?;
        if tc.round < self.round {
            return Ok(());
        }
        self.advance_round(tc.round).await;
        if self.name == self.leader_elector.get_leader(self.round) {
            self.generate_proposal(Some(tc)).await;
        }
        Ok(())
    }

    pub async fn run(&mut self) {
        // Upon booting, generate the very first block (if we are the leader).
        // Also, schedule a timer in case we don't hear from the leader.
        self.timer.reset();
        if self.name == self.leader_elector.get_leader(self.round) {
            debug!("Very first block");
            self.generate_proposal(None).await;
        }

        let mut rx = self.tx_termination.subscribe();
        let terminated = self.terminated.clone();

        tokio::spawn(async move {
            if let Ok(val) = rx.recv().await {
                debug!("Termination signal received: {}", val);
                terminated.store(true, Ordering::SeqCst);
            }
        });

        // This is the main loop: it processes incoming blocks and votes,
        // and receive timeout notifications from our Timeout Manager.
        loop {
            let result = tokio::select! {
                Some(message) = self.rx_message.recv() => match message {
                    ConsensusMessage::Propose(block) => self.handle_proposal(&block).await,
                    ConsensusMessage::Vote(vote) => self.handle_vote(&vote).await,
                    ConsensusMessage::Timeout(timeout) => self.handle_timeout(&timeout).await,
                    ConsensusMessage::TC(tc) => self.handle_tc(tc).await,
                    ConsensusMessage::SyncRequest(_, _) => panic!("Unexpected sync request on core channel"),
                },
                Some(block) = self.rx_loopback.recv() => self.process_block(&block).await,
                () = &mut self.timer => self.local_timeout_round().await,
            };
            match result {
                Ok(()) => (),
                Err(ConsensusError::StoreError(e)) => error!("{}", e),
                Err(ConsensusError::SerializationError(e)) => error!("Store corrupted. {}", e),
                Err(e) => warn!("{}", e),
            }

        }
    }
}

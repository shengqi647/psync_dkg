use crypto::LargeField;
use types::Replica;

use crate::{
    context::Context,
    msg::{AskRBCDigestMsg, ProtMsg},
    protocol::ASKSState,
};

impl Context {
    fn note_asks_ready(
        &mut self,
        rbc_msg: &AskRBCDigestMsg,
        ready_sender: Replica,
        reconstruct_to_all: bool,
        instance_id: usize,
    ) -> (bool, bool) {
        if !self.asks_state.contains_key(&instance_id) {
            let asks_state = ASKSState::new(rbc_msg.origin, reconstruct_to_all);
            self.asks_state.insert(instance_id, asks_state);
        }

        let asks_context = self.asks_state.get_mut(&instance_id).unwrap();

        if asks_context.terminated {
            return (false, false);
        }

        let digest = rbc_msg.digest;
        let ready_senders = asks_context.rbc_state.readys.entry(digest).or_default();

        if !ready_senders.insert(ready_sender) {
            return (false, false);
        }

        let ready_count = ready_senders.len();
        let mut should_ready = false;
        let mut should_terminate = false;

        if ready_count > self.num_faults && !asks_context.rbc_state.ready_sent {
            asks_context.rbc_state.ready_sent = true;
            should_ready = true;
        }

        if ready_count >= self.num_nodes - self.num_faults {
            if asks_context.verified_hash == Some(digest) && asks_context.roots.is_some() {
                asks_context.rbc_state.terminated = true;
                asks_context.terminated = true;
                should_terminate = true;
            } else {
                asks_context.rbc_state.ready_threshold_digest = Some(digest);
            }
        }

        (should_ready, should_terminate)
    }

    pub async fn process_asks_ready(
        &mut self,
        rbc_msg: AskRBCDigestMsg,
        ready_sender: Replica,
        reconstruct_to_all: bool,
        instance_id: usize,
    ) {
        log::info!(
            "Processing ASKS READY from {} for instance {}",
            ready_sender,
            instance_id
        );
        let (should_ready, should_terminate) =
            self.note_asks_ready(&rbc_msg, ready_sender, reconstruct_to_all, instance_id);

        if should_ready && ready_sender != self.myid {
            let _ = self.note_asks_ready(&rbc_msg, self.myid, reconstruct_to_all, instance_id);
            self.broadcast(ProtMsg::Ready(rbc_msg, reconstruct_to_all, instance_id))
                .await;
        }

        if should_terminate {
            log::info!(
                "Received n-f READY messages for ASKS Instance ID {}, terminating",
                instance_id
            );
            self.terminate(instance_id, None).await;
        }
    }

    pub async fn terminate(&mut self, instance_id: usize, secrets: Option<Vec<LargeField>>) {
        let instance: usize = instance_id % self.threshold;
        let rep = instance_id / self.threshold;

        if secrets.is_none() {
            // Completed sharing
            let msg = (instance, rep, None);
            let status = self.out_asks_values.send(msg).await;
            log::info!("Sent result back to original channel {:?}", status);
        } else {
            // Completed reconstruction of the secret
            let msg = (instance, rep, Some(secrets.unwrap()));
            let status = self.out_asks_values.send(msg).await;
            log::info!("Sent result back to original channel {:?}", status);
        }
    }
}

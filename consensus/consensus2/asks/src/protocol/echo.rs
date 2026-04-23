use types::Replica;

use crate::{
    context::Context,
    msg::{AskRBCDigestMsg, ProtMsg},
};

use super::ASKSState;

impl Context {
    pub async fn process_asks_echo(
        &mut self,
        rbc_msg: AskRBCDigestMsg,
        echo_sender: Replica,
        reconstruct_to_all: bool,
        instance_id: usize,
    ) {
        log::info!(
            "Processing ASKS ECHO from {} for instance {}",
            echo_sender,
            instance_id
        );
        if !self.asks_state.contains_key(&instance_id) {
            let new_state = ASKSState::new(rbc_msg.origin, reconstruct_to_all);
            self.asks_state.insert(instance_id, new_state);
        }

        let digest = rbc_msg.digest;
        let should_ready = {
            let asks_state = self.asks_state.get_mut(&instance_id).unwrap();

            if asks_state.terminated {
                log::debug!(
                    "ASKS {} already terminated, skipping ECHO processing",
                    instance_id
                );
                return;
            }

            let echo_senders = asks_state.rbc_state.echos.entry(digest).or_default();

            if !echo_senders.insert(echo_sender) {
                return;
            }

            let size = echo_senders.len();
            if size >= self.num_nodes - self.num_faults && !asks_state.rbc_state.ready_sent {
                log::info!(
                    "Received n-f ECHO messages for ASKS Instance ID {}, sending READY message",
                    instance_id
                );
                asks_state.rbc_state.ready_sent = true;
                true
            } else {
                false
            }
        };
        let origin = rbc_msg.origin;

        if should_ready {
            let ready_msg = AskRBCDigestMsg { digest, origin };
            self.process_asks_ready(
                ready_msg.clone(),
                self.myid,
                reconstruct_to_all,
                instance_id,
            )
            .await;
            self.broadcast(ProtMsg::Ready(ready_msg, reconstruct_to_all, instance_id))
                .await;
        }
    }
}

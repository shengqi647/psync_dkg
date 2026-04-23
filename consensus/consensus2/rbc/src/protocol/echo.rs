use types::Replica;

use crate::{Context, ProtMsg, RBCDigestMsg, RBCState};

impl Context {
    pub async fn handle_echo(
        &mut self,
        msg: RBCDigestMsg,
        echo_sender: Replica,
        instance_id: usize,
    ) {
        let expected_origin = self.expected_origin(instance_id);
        if msg.origin != expected_origin {
            log::warn!(
                "Ignoring ECHO for instance {}: expected dealer {}, got {}",
                instance_id,
                expected_origin,
                msg.origin
            );
            return;
        }

        let mut should_ready = false;

        {
            let rbc_context = self
                .rbc_context
                .entry(instance_id)
                .or_insert_with(|| RBCState::new(msg.origin));

            if rbc_context.terminated {
                return;
            }

            let echo_senders = rbc_context.echos.entry(msg.digest).or_default();
            if !echo_senders.insert(echo_sender) {
                return;
            }

            if echo_senders.len() >= self.num_nodes - self.num_faults && !rbc_context.ready_sent {
                rbc_context.ready_sent = true;
                should_ready = true;
            }
        }

        if should_ready {
            self.handle_ready(msg.clone(), self.myid, instance_id).await;
            self.broadcast(ProtMsg::Ready(msg, instance_id)).await;
        }
    }
}

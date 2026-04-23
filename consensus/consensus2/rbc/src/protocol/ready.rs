use types::Replica;

use crate::{Context, ProtMsg, RBCDigestMsg, RBCState};

impl Context {
    fn note_ready(
        &mut self,
        msg: &RBCDigestMsg,
        ready_sender: Replica,
        instance_id: usize,
    ) -> (bool, Option<Vec<u8>>) {
        let rbc_context = self
            .rbc_context
            .entry(instance_id)
            .or_insert_with(|| RBCState::new(msg.origin));

        if rbc_context.terminated {
            return (false, None);
        }

        let ready_senders = rbc_context.readys.entry(msg.digest).or_default();
        if !ready_senders.insert(ready_sender) {
            return (false, None);
        }

        let ready_count = ready_senders.len();
        let mut should_ready = false;
        let mut deliver_data = None;

        if ready_count > self.num_faults && !rbc_context.ready_sent {
            rbc_context.ready_sent = true;
            should_ready = true;
        }

        if ready_count >= self.num_nodes - self.num_faults {
            if rbc_context.message_digest == Some(msg.digest) {
                if let Some(message) = rbc_context.message.clone() {
                    rbc_context.terminated = true;
                    deliver_data = Some(message);
                } else {
                    rbc_context.ready_threshold_digest = Some(msg.digest);
                }
            } else {
                rbc_context.ready_threshold_digest = Some(msg.digest);
            }
        }

        (should_ready, deliver_data)
    }

    pub async fn handle_ready(
        &mut self,
        msg: RBCDigestMsg,
        ready_sender: Replica,
        instance_id: usize,
    ) {
        let expected_origin = self.expected_origin(instance_id);
        if msg.origin != expected_origin {
            log::warn!(
                "Ignoring READY for instance {}: expected dealer {}, got {}",
                instance_id,
                expected_origin,
                msg.origin
            );
            return;
        }

        let (should_ready, mut deliver_data) = self.note_ready(&msg, ready_sender, instance_id);

        if should_ready && ready_sender != self.myid {
            let (_, local_deliver_data) = self.note_ready(&msg, self.myid, instance_id);
            if deliver_data.is_none() {
                deliver_data = local_deliver_data;
            }
            self.broadcast(ProtMsg::Ready(msg, instance_id)).await;
        }

        if let Some(data) = deliver_data {
            self.terminate(instance_id, data).await;
        }
    }
}

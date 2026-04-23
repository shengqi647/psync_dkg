use crypto::hash::do_hash;
use types::Replica;

use crate::{Context, ProtMsg, RBCDigestMsg, RBCInitMsg, RBCState};

impl Context {
    pub async fn start_init(&mut self, msg: Vec<u8>, instance_id: usize) {
        let init_msg = RBCInitMsg {
            data: msg,
            origin: self.myid,
        };
        let replicas: Vec<Replica> = self.sec_key_map.keys().copied().collect();

        for replica in replicas {
            if replica == self.myid {
                self.handle_init(init_msg.clone(), self.myid, instance_id)
                    .await;
            } else {
                self.send(replica, ProtMsg::Init(init_msg.clone(), instance_id))
                    .await;
            }
        }
    }

    pub async fn handle_init(&mut self, msg: RBCInitMsg, sender: Replica, instance_id: usize) {
        let expected_origin = self.expected_origin(instance_id);
        if msg.origin != expected_origin || sender != expected_origin {
            log::warn!(
                "Ignoring INIT for instance {}: expected dealer {}, got msg.origin {} from sender {}",
                instance_id,
                expected_origin,
                msg.origin,
                sender
            );
            return;
        }

        let digest = do_hash(msg.data.as_slice());
        let mut should_echo = false;
        let mut should_deliver = false;

        {
            let rbc_context = self
                .rbc_context
                .entry(instance_id)
                .or_insert_with(|| RBCState::new(msg.origin));

            if rbc_context.terminated {
                return;
            }

            if let Some(existing_digest) = rbc_context.message_digest {
                if existing_digest != digest {
                    log::warn!(
                        "Ignoring conflicting INIT for instance {} from dealer {}",
                        instance_id,
                        msg.origin
                    );
                    return;
                }
            } else {
                rbc_context.message_digest = Some(digest);
                should_echo = true;
            }

            if rbc_context.message.is_none() {
                rbc_context.message = Some(msg.data.clone());
            }

            if rbc_context.ready_threshold_digest == Some(digest) {
                rbc_context.terminated = true;
                should_deliver = true;
            }
        }

        if should_echo {
            let digest_msg = RBCDigestMsg {
                digest,
                origin: msg.origin,
            };
            self.handle_echo(digest_msg.clone(), self.myid, instance_id)
                .await;
            self.broadcast(ProtMsg::Echo(digest_msg, instance_id)).await;
        }

        if should_deliver {
            self.terminate(instance_id, msg.data).await;
        }
    }
}

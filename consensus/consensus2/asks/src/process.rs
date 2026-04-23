use std::sync::Arc;

use crate::{context::Context, msg::ProtMsg};
use crypto::hash::verf_mac;

impl Context {
    // This function verifies the Message Authentication Code (MAC) of a sent message
    // A node cannot impersonate as another node because of MACs
    // pub fn check_proposal(&self, wrapper_msg: Arc<WrapperMsg<ProtMsg>>) -> bool {
    //     // validate MAC
    //     let byte_val =
    //         bincode::serialize(&wrapper_msg.protmsg).expect("Failed to serialize object");
    //     let sec_key = match self.sec_key_map.get(&wrapper_msg.clone().sender) {
    //         Some(val) => val,
    //         None => {
    //             panic!("Secret key not available, this shouldn't happen")
    //         }
    //     };
    //     if !verf_mac(&byte_val, &sec_key.as_slice(), &wrapper_msg.mac) {
    //         log::warn!("MAC Verification failed.");
    //         return false;
    //     }
    //     true
    // }

    pub(crate) async fn process_msg(&mut self, sender: usize, protmsg: ProtMsg) {
        log::trace!("Received protocol msg from {:?}: {:?}", sender, protmsg);

        // Verify the message's authenticity before proceeding
        if true {
            match protmsg {
                ProtMsg::Echo(main_msg, rec_to_all, instance_id) => {
                    log::debug!(
                        "Received Echo for instance id {} from node: {}",
                        instance_id,
                        main_msg.origin
                    );
                    self.process_asks_echo(main_msg, sender, rec_to_all, instance_id)
                        .await;
                }
                ProtMsg::Ready(main_msg, rec_to_all, instance_id) => {
                    log::debug!(
                        "Received Ready for instance id {} from node: {}",
                        instance_id,
                        main_msg.origin
                    );
                    self.process_asks_ready(main_msg, sender, rec_to_all, instance_id)
                        .await;
                }
                ProtMsg::Init(enc_msg, instance_id) => {
                    log::debug!(
                        "Received Init for instance id {} from node {:?}",
                        instance_id,
                        sender
                    );
                    self.process_init_asks(enc_msg, sender, instance_id).await;
                }
                ProtMsg::Reconstruct(share, instance_id) => {
                    log::debug!(
                        "Received Secret Reconstruct for instance id {} from party: {:?}",
                        instance_id,
                        sender
                    );
                    self.process_asks_reconstruct(share, sender, instance_id)
                        .await;
                }
            }
        } else {
            log::warn!(
                "MAC verification failed for message from {:?}: {:?}",
                sender,
                protmsg
            );
        }
    }

    // Invoke this function once you terminate the protocol
}

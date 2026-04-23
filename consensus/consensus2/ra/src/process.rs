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

        match protmsg {
            ProtMsg::Echo(instance_id, value) => {
                log::debug!(
                    "Received Echo for instance id {} from node: {:?}",
                    instance_id,
                    sender
                );
                self.process_echo_ra(instance_id, sender, value).await;
            }
            ProtMsg::Ready(instance_id, value) => {
                log::debug!(
                    "Received Ready for instance id {} from node: {:?}",
                    instance_id,
                    sender
                );
                self.process_ra_ready(instance_id, sender, value).await;
            }
        }
    }
}

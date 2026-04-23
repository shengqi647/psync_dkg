use crate::context::Context;
use crate::ProtMsg;

impl Context {
    pub(crate) async fn process_msg(&mut self, sender: usize, protmsg: ProtMsg) {
        log::trace!("Received RBC msg from {:?}: {:?}", sender, protmsg);

        match protmsg {
            ProtMsg::Echo(msg, instance_id) => {
                log::debug!(
                    "Received ECHO for instance {} from node {}",
                    instance_id,
                    sender
                );
                self.handle_echo(msg, sender, instance_id).await;
            }
            ProtMsg::Ready(msg, instance_id) => {
                log::debug!(
                    "Received READY for instance {} from node {}",
                    instance_id,
                    sender
                );
                self.handle_ready(msg, sender, instance_id).await;
            }
            ProtMsg::Init(msg, instance_id) => {
                log::debug!(
                    "Received INIT for instance {} from dealer {}",
                    instance_id,
                    msg.origin
                );
                self.handle_init(msg, sender, instance_id).await;
            }
        }
    }

    pub async fn terminate(&mut self, instance_id: usize, data: Vec<u8>) {
        let inst_id = instance_id % self.threshold;
        let party = instance_id / self.threshold;
        log::info!(
            "Terminated {}th RBC initiated by instance {}, sending message back to the channel",
            inst_id,
            party
        );

        if let Err(err) = self.out_rbc.send((inst_id, party, data)).await {
            log::error!("Error sending RBC output back to the channel: {}", err);
        }
    }
}

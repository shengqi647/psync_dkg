use std::{
    collections::HashMap,
    net::{SocketAddr, SocketAddrV4},
};

use config::NodeNew;
type Node = NodeNew;

use fnv::FnvHashMap;

use tokio::sync::{
    mpsc::{unbounded_channel, Receiver, Sender, UnboundedReceiver},
    oneshot,
};
// use tokio_util::time::DelayQueue;
use types::Replica;

use crate::{msg::ProtMsg, protocol::RAState};
use crypto::aes_hash::HashState;
use network::message::Id;
use network::message::Message;
use network::network::manager::ManagerHandle;
use network::subscribe_msg;

pub struct Context {
    /// Networking context
    /// Data context
    pub num_nodes: usize,
    pub myid: usize,
    pub num_faults: usize,
    _byz: bool,

    /// Secret Key map
    pub sec_key_map: HashMap<Replica, Vec<u8>>,

    /// Hardware acceleration context
    pub hash_context: HashState,

    /// Cancel Handlers
    exit_rx: oneshot::Receiver<()>,

    // Maximum number of RBCs that can be initiated by a node. Keep this as an identifier for RBC service.
    pub threshold: usize,

    pub max_id: usize,

    /// Constants for PRF seeding
    pub nonce_seed: usize,

    /// State for ACSS
    pub ra_state: HashMap<usize, RAState>,

    /// Input and output request channels
    pub inp_ra_requests: Receiver<(usize, usize, usize)>,
    pub out_ra_values: Sender<(usize, Replica, usize)>,

    pub handle: ManagerHandle<usize>,
    pub id: Id,
}

impl Context {
    pub fn spawn(
        config: Node,
        input_reqs: Receiver<(usize, usize, usize)>,
        output_shares: Sender<(usize, Replica, usize)>,
        byz: bool,
        handle: ManagerHandle<usize>,
        handle_id: Id,
    ) -> anyhow::Result<oneshot::Sender<()>> {
        // Add a separate configuration for RBC service.

        let mut consensus_addrs: FnvHashMap<Replica, SocketAddr> = FnvHashMap::default();
        // for (replica, address) in config.net_map.iter() {
        //     let address: SocketAddr = address.parse().expect("Unable to parse address");
        //     consensus_addrs.insert(*replica, SocketAddr::from(address.clone()));
        // }

        let (exit_tx, exit_rx) = oneshot::channel();

        // Keyed AES ciphers
        let key0 = [5u8; 16];
        let key1 = [29u8; 16];
        let key2 = [23u8; 16];
        let hashstate = HashState::new(key0, key1, key2);

        tokio::spawn(async move {
            let mut c = Context {
                num_faults: config.num_faults,
                num_nodes: config.num_nodes,
                sec_key_map: HashMap::default(),
                hash_context: hashstate,
                myid: config.id,
                _byz: byz,
                exit_rx: exit_rx,

                //avid_context:HashMap::default(),
                threshold: 10000,

                max_id: 0,

                ra_state: HashMap::default(),
                nonce_seed: 1,

                inp_ra_requests: input_reqs,
                out_ra_values: output_shares,
                handle: handle,
                id: handle_id,
            };

            // Populate secret keys from config
            for (id, sk_data) in config.sk_map.clone() {
                c.sec_key_map.insert(id, sk_data.clone());
            }

            // Run the consensus context
            c.run().await;
        });

        Ok(exit_tx)
    }

    pub async fn broadcast(&mut self, protmsg: ProtMsg) {
        let sec_key_map = self.sec_key_map.clone();
        for (replica, sec_key) in sec_key_map.into_iter() {
            // let wrapper_msg = WrapperMsg::new(protmsg.clone(), self.myid, &sec_key.as_slice());
            // // self.handle.send(replica, wrapper_msg).await;
            // self.handle
            //     .send(replica, &self.id, &wrapper_msg)
            //     .await;
            self.handle.send(replica, &self.id, &protmsg).await;
        }
    }
    // pub async fn send(&mut self, replica: Replica, wrapper_msg: WrapperMsg<ProtMsg>) {
    //     self.handle
    //         .send(replica, &self.id, &wrapper_msg)
    //         .await;
    // }

    pub async fn send(&mut self, replica: Replica, prot_msg: ProtMsg) {
        self.handle.send(replica, &self.id, &prot_msg).await;
    }

    pub async fn run(&mut self) {
        // The process starts listening to messages in this process.
        // First, the node sends an alive message
        let mut rx1 = subscribe_msg!(self.handle.clone(), &self.id, ProtMsg);
        loop {
            tokio::select! {
                // Receive exit handlers
                _exit_tx = &mut self.exit_rx => {
                    log::info!("Termination signal received by the server. Exiting.");
                    break
                },
                Some(msg) = rx1.recv() => {
                    let sender = msg.get_sender().clone();

                    if let Ok(protmsg) = msg.get_content::<ProtMsg>() {
                        log::debug!(
                            "RA got a consensus message from {:?}: {:?}",
                            sender,
                            protmsg
                        );
                        self.process_msg(sender, protmsg).await;
                    }
                }
                // msg = self.net_recv.recv() => {
                //     // Received messages are processed here
                //     log::trace!("Got a consensus message from the network: {:?}", msg);
                //     if msg.is_none(){
                //         log::error!("Got none from the consensus layer, most likely it closed");
                //         return;
                //     }
                //     self.process_msg(msg.unwrap()).await;
                // },
                req_msg = self.inp_ra_requests.recv() =>{
                    if req_msg.is_none(){
                        log::error!("Request channel closed");
                        return;
                    }
                    let req_msg = req_msg.unwrap();

                    let representative_replica = req_msg.0;
                    let value = req_msg.1;

                    let instance_id = representative_replica*self.threshold + req_msg.2;
                    log::info!("Instance id {:?}, representative_replica {:?}, value {:?}", instance_id, representative_replica, value);
                    log::info!("Instance id {:?}, representative_replica {:?}, value {:?}", instance_id, representative_replica, value);
                    self.init_ra(instance_id, representative_replica, value).await;
                },
            };
        }
    }
}

pub fn to_socket_address(ip_str: &str, port: u16) -> SocketAddr {
    let addr = SocketAddrV4::new(ip_str.parse().unwrap(), port);
    addr.into()
}

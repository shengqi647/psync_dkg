use std::{
    collections::HashMap,
    net::{SocketAddr, SocketAddrV4},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, Result};
use config::NodeNew;
use network::message::Id;
use network::network::manager::ManagerHandle;
use network::subscribe_msg;
use tokio::sync::{
    mpsc::{Receiver, Sender},
    oneshot,
};
use types::Replica;

use super::{ProtMsg, RBCState};

type Node = NodeNew;

pub struct Context {
    pub num_nodes: usize,
    pub myid: usize,
    pub num_faults: usize,
    _byz: bool,

    pub sec_key_map: HashMap<Replica, Vec<u8>>,

    exit_rx: oneshot::Receiver<()>,

    pub rbc_context: HashMap<usize, RBCState>,

    pub threshold: usize,
    pub max_id: usize,

    pub inp_rbc: Receiver<Vec<u8>>,
    pub out_rbc: Sender<(usize, Replica, Vec<u8>)>,

    pub handle: ManagerHandle<usize>,
    pub id: Id,
}

impl Context {
    pub fn spawn(
        config: Node,
        input_msgs: Receiver<Vec<u8>>,
        output_msgs: Sender<(usize, Replica, Vec<u8>)>,
        byz: bool,
        handle: ManagerHandle<usize>,
        handle_id: Id,
    ) -> anyhow::Result<oneshot::Sender<()>> {
        let (exit_tx, exit_rx) = oneshot::channel();
        let threshold = 10000;
        let rbc_start_id = threshold * config.id + 1;

        tokio::spawn(async move {
            let mut c = Context {
                num_nodes: config.num_nodes,
                sec_key_map: HashMap::default(),
                myid: config.id,
                _byz: byz,
                num_faults: config.num_faults,
                exit_rx,
                rbc_context: HashMap::default(),
                threshold,
                max_id: rbc_start_id,
                inp_rbc: input_msgs,
                out_rbc: output_msgs,
                handle,
                id: handle_id,
            };

            for (id, sk_data) in config.sk_map.clone() {
                c.sec_key_map.insert(id, sk_data);
            }

            if let Err(e) = c.run().await {
                log::error!("RBC error: {}", e);
            }
        });

        Ok(exit_tx)
    }

    pub async fn broadcast(&mut self, protmsg: ProtMsg) {
        let replicas: Vec<Replica> = self.sec_key_map.keys().copied().collect();
        for replica in replicas {
            self.handle.send(replica, &self.id, &protmsg).await;
        }
    }

    pub async fn send(&mut self, replica: Replica, protmsg: ProtMsg) {
        self.handle.send(replica, &self.id, &protmsg).await;
    }

    pub fn expected_origin(&self, instance_id: usize) -> Replica {
        instance_id / self.threshold
    }

    pub async fn run(&mut self) -> Result<()> {
        let mut rx = subscribe_msg!(self.handle.clone(), &self.id, ProtMsg);

        loop {
            tokio::select! {
                exit_val = &mut self.exit_rx => {
                    exit_val.map_err(anyhow::Error::new)?;
                    log::info!("Termination signal received by the RBC service. Exiting.");
                    break;
                },
                Some(msg) = rx.recv() => {
                    let sender = *msg.get_sender();
                    if let Ok(protmsg) = msg.get_content::<ProtMsg>() {
                        self.process_msg(sender, protmsg).await;
                    }
                },
                sync_msg = self.inp_rbc.recv() => {
                    let sync_msg = sync_msg.ok_or_else(|| anyhow!("RBC input channel has closed"))?;
                    log::info!(
                        "Received request to start RBC at {:?}",
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap()
                            .as_millis()
                    );
                    let rbc_inst_id = self.max_id + 1;
                    self.max_id = rbc_inst_id;
                    self.start_init(sync_msg, rbc_inst_id).await;
                },
            }
        }

        Ok(())
    }
}

pub fn to_socket_address(ip_str: &str, port: u16) -> SocketAddr {
    let addr = SocketAddrV4::new(ip_str.parse().unwrap(), port);
    addr.into()
}

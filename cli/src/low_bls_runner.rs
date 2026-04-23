use std::sync::Arc;

use acss::pvss::SharingConfiguration;
use acss::rbc::RBCParams;
use acss::vss::keys::InputSecret;
use acss::vss::low_bls_acss::{
    LowBLSReceiver, LowBLSReceiverParams, LowBLSSender, LowBLSSenderParams,
};
use acss::vss::messages::ACSSDeliver;
use blstrs::G1Projective;
use network::message::Id;
use protocol::{run_protocol, Node, Protocol, ProtocolParams};
use tokio::sync::mpsc::Receiver;

use crate::utils::low_bls_params;

pub fn start_low_bls(
    handle: &mut network::network::manager::ManagerHandle<usize>,
    node: Arc<Node<RBCParams>>,
    bases: [G1Projective; 2],
    sc: SharingConfiguration,
    s: InputSecret,
    sender: usize,
    self_idx: usize,
    id: Id,
) -> Receiver<ACSSDeliver> {
    let (sk, vks) = low_bls_params(&sc, self_idx);
    let dst = format!("DST_{}", self_idx);

    let recv_params = LowBLSReceiverParams::new(bases, vks.clone(), sk, sender, sc.clone());
    let (_, rx) = run_protocol!(
        LowBLSReceiver,
        handle.clone(),
        Arc::clone(&node),
        id.clone(),
        dst.clone(),
        recv_params
    );

    if sender == self_idx {
        let params = LowBLSSenderParams::new(bases, vks, sc, s);
        let _ = run_protocol!(LowBLSSender, handle.clone(), node, id, dst, params);
    }

    handle.handle_stats_start("Node");
    rx
}

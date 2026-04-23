// Minimal example: run 4 RBC nodes, node 0 sends and all receive.
// Run with: cargo run -p acss --example rbc_4

use std::sync::Arc;

use acss::rbc::{
    RBCDeliver, RBCParams, RBCReceiver, RBCReceiverParams, RBCSender, RBCSenderParams,
};
use acss::vss::messages::Shutdown; // Shutdown type expected by RBC
use network::message::Id;
use protocol::tests::generate_nodes;
use protocol::{run_protocol, Protocol, ProtocolParams};
use utils::tokio; // bring `tokio` into scope for the run_protocol! macro and attribute

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    // Configure a 4-node RBC with threshold t=1 (n = 3t + 1)
    let n: usize = 4;
    let t: usize = 1;

    // Pick a small port range on localhost. Adjust if colliding.
    let start_port: u16 = 12000;
    let end_port = start_port + n as u16;

    // RBC params are simple: number of nodes and threshold.
    let pp = RBCParams::new(n, t);

    // Generate nodes and their network manager handles.
    let (nodes, handles) = generate_nodes::<RBCParams>(start_port, end_port, t, pp);
    let n = nodes.len();

    // Define message types for RBC.
    type B = String; // broadcast message
    type P = u64; // per-recipient auxiliary message
    type F = Box<dyn Fn(&B, Option<&P>) -> bool + Send + Sync>;

    // Verification function: accept any message in this demo.
    let verify: Arc<F> = Arc::new(Box::new(|_b, _p| true));

    // Protocol identifiers
    let id = Id::default();
    let dst = "RBC_DEMO".to_string();

    // Start RBC receivers on all nodes (including the sender node).
    let mut rxs = Vec::with_capacity(n);
    let mut txs: Vec<tokio::sync::mpsc::Sender<Shutdown>> = Vec::with_capacity(n);
    for i in 0..n {
        let sender_idx = nodes[0].get_own_idx(); // we will send from node 0
        let add_params = RBCReceiverParams::<B, P, F>::new(sender_idx, verify.clone());
        let (tx, rx) = run_protocol!(
            RBCReceiver<B, P, F>,
            handles[i].clone(),
            nodes[i].clone(),
            id.clone(),
            dst.clone(),
            add_params
        );
        txs.push(tx);
        rxs.push(rx);
    }

    // Give receivers a moment to subscribe before sending.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    // Prepare the broadcast and per-recipient messages.
    let bmsg: B = "hello from node 0".to_string();
    let pmsgs: Vec<P> = (0..n as u64).collect();

    // Start the RBC sender on node 0
    let params = RBCSenderParams::new(bmsg.clone(), Some(pmsgs));
    let (stx, _srx) = run_protocol!(
        RBCSender<B, P>,
        handles[0].clone(),
        nodes[0].clone(),
        id.clone(),
        dst.clone(),
        params
    );

    // Await delivery on all receivers.
    for i in 0..n {
        match rxs[i].recv().await {
            Some(RBCDeliver {
                bmsg: delivered,
                pmsg,
                sender,
            }) => {
                println!(
                    "node {} received from {}: bmsg='{}', pmsg={:?}",
                    i, sender, delivered, pmsg
                );
            }
            None => {
                eprintln!("node {}: receiver channel closed unexpectedly", i);
            }
        }
    }

    // Clean shutdown of protocols and managers.
    utils::shutdown!(stx, Shutdown);
    for tx in txs.iter() {
        utils::shutdown!(tx, Shutdown);
    }
    println!("--------",);
    for handle in handles {
        handle.shutdown().await;
    }
    println!("-----****--",);

    println!("RBC demo complete");
}

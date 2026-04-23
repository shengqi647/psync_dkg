use std::collections::HashMap;
use std::net::SocketAddr;
use std::str::FromStr;

use network::message::Id;
use network::network::manager::ManagerHandle;
use network::subscribe_msg;
use serde::{Deserialize, Serialize};
use tokio::time::{sleep, Duration};

#[derive(Debug, Serialize, Deserialize)]
struct Ping(pub u64);

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    // Two local nodes talk to each other over loopback.
    let ports = [12090u16, 12091u16];
    let mut peers = HashMap::new();
    for (idx, port) in ports.iter().enumerate() {
        peers.insert(
            idx,
            SocketAddr::from_str(&format!("127.0.0.1:{}", port)).unwrap(),
        );
    }

    // Each node owns a manager handle. Clones can be passed into protocols.
    let node0 = ManagerHandle::new(0usize, ports[0], peers.clone(), true);
    let node1 = ManagerHandle::new(1usize, ports[1], peers.clone(), false);

    // Protocol identifier: round 0, empty instance vector.
    let id = Id::new(0, vec![]);

    // Node1 subscribes to Ping messages before we send.
    let mut rx1 = subscribe_msg!(node1.clone(), &id, Ping);

    // Node0 sends a ping.
    node0.send(1usize, &id, &Ping(7)).await;

    // Node1 receives it and replies with pong (Ping carrying incremented value).
    if let Some(msg) = rx1.recv().await {
        let Ping(v) = msg.get_content::<Ping>().expect("unexpected payload");
        println!("node1 received Ping({v})");
        node1.send(0usize, &id, &Ping(v + 1)).await;
    }

    // Allow the reply to reach node0 before it subscribes; demonstrate caching.
    sleep(Duration::from_millis(200)).await;
    let mut rx0 = subscribe_msg!(node0.clone(), &id, Ping);

    if let Some(msg) = rx0.recv().await {
        let Ping(v) = msg.get_content::<Ping>().expect("unexpected payload");
        println!("node0 received Ping({v})");
    }

    // Advance round to clean up old subscriptions and close channels.
    node0.round(1, None).await;
    node1.round(1, None).await;

    // Fetch and print basic send statistics from node0.
    if let Some(stats) = node0.sender_stats().await {
        println!(
            "node0 sent {} bytes across {} messages",
            stats.sent_bytes(),
            stats.sent_count()
        );
    }

    // Shut both managers down cleanly.
    node0.shutdown().await;
    node1.shutdown().await;
}

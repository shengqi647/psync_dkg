use crypto::hash::Hash;
use serde::{Deserialize, Serialize};
use types::Replica;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RBCInitMsg {
    pub data: Vec<u8>,
    pub origin: Replica,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RBCDigestMsg {
    pub digest: Hash,
    pub origin: Replica,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum ProtMsg {
    Init(RBCInitMsg, usize),
    Echo(RBCDigestMsg, usize),
    Ready(RBCDigestMsg, usize),
}

use std::collections::{HashMap, HashSet};

use crypto::hash::Hash;
use types::Replica;

pub struct RBCState {
    pub origin: Replica,
    pub echos: HashMap<Hash, HashSet<Replica>>,
    pub readys: HashMap<Hash, HashSet<Replica>>,
    pub message: Option<Vec<u8>>,
    pub message_digest: Option<Hash>,
    pub ready_threshold_digest: Option<Hash>,
    pub ready_sent: bool,
    pub terminated: bool,
}

impl RBCState {
    pub fn new(origin: Replica) -> RBCState {
        RBCState {
            origin,
            echos: HashMap::default(),
            readys: HashMap::default(),
            message: None,
            message_digest: None,
            ready_threshold_digest: None,
            ready_sent: false,
            terminated: false,
        }
    }
}

use std::collections::{HashMap, HashSet};

use crypto::hash::Hash;
use types::Replica;

pub struct RAState {
    pub origin: Replica,
    pub echos: HashMap<Hash, HashSet<Replica>>,
    pub readys: HashMap<Hash, HashSet<Replica>>,
    pub ready_sent: bool,
    pub terminated: bool,
}

impl RAState {
    pub fn new(origin: Replica) -> RAState {
        RAState {
            origin,
            echos: HashMap::default(),
            readys: HashMap::default(),
            ready_sent: false,
            terminated: false,
        }
    }
}

use std::collections::{HashMap, HashSet};

use crypto::{aes_hash::Proof, hash::Hash, LargeField};
use types::Replica;

pub struct AskRBCState {
    pub origin: Replica,
    pub echos: HashMap<Hash, HashSet<usize>>,
    pub readys: HashMap<Hash, HashSet<usize>>,
    pub ready_threshold_digest: Option<Hash>,
    pub ready_sent: bool,
    pub terminated: bool,
}

impl AskRBCState {
    pub fn new(origin: Replica) -> AskRBCState {
        AskRBCState {
            origin,
            echos: HashMap::default(),
            readys: HashMap::default(),
            ready_threshold_digest: None,
            ready_sent: false,
            terminated: false,
        }
    }
}

pub struct ASKSState {
    pub reconstruct_to_all: bool,
    pub origin: Replica,

    pub shares: Option<Vec<LargeField>>,
    pub nonce_shares: Option<Vec<LargeField>>,
    pub merkle_proofs: Option<Vec<Proof>>,

    pub roots: Option<Vec<Hash>>,

    pub secret_shares: Vec<HashMap<Replica, (LargeField, LargeField)>>,

    pub secret: Option<Vec<LargeField>>,

    pub verified_hash: Option<Hash>,

    pub echo_sent: bool,
    pub ready_sent: bool,
    pub terminated: bool,

    pub rbc_state: AskRBCState,
}

impl ASKSState {
    pub fn new(origin: Replica, reconstruct_to_all: bool) -> ASKSState {
        ASKSState {
            reconstruct_to_all: reconstruct_to_all,
            origin: origin,
            shares: None,
            nonce_shares: None,

            merkle_proofs: None,
            roots: None,

            secret: None,

            secret_shares: Vec::new(),

            verified_hash: None,
            echo_sent: false,
            ready_sent: false,
            terminated: false,

            rbc_state: AskRBCState::new(origin),
        }
    }
}

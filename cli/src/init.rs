use anyhow::{Context, Result};
use blstrs::G1Projective;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::path::Path;

use acss::rbc::RBCParams;
use protocol::Node;
use rand::rngs::StdRng;
use rand::SeedableRng as _;
use consensus3::config::{Committee, Parameters};
use consensus3::consensus::{Consensus, ConsensusMessage, CHANNEL_CAPACITY};
use hs_crypto::{generate_keypair, PublicKey, SecretKey, SignatureService};

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    str::FromStr,
};

#[derive(Serialize, Deserialize)]
pub struct NodeWithGens {
    pub node: Node<RBCParams>,
    pub g: G1Projective,
    pub h: G1Projective,
}

use fnv::FnvHashMap as HashMap;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

use config::NodeNew;
use types::Replica;

use acss::pvss::SharingConfiguration;
use acss::vss::keys::InputSecret;
use network::message::{Id, Instance};
use rand::thread_rng;

pub struct LowBlsParams {
    pub sc: SharingConfiguration,
    pub secret: InputSecret,
    pub bases: [G1Projective; 2],
    pub dst: String,
}

pub fn build_low_bls_params(
    deg: usize,
    n: usize,
    g: G1Projective,
    h: G1Projective,
    self_idx: usize,
) -> LowBlsParams {
    let sc = SharingConfiguration::new(deg + 1, n);

    let secret = {
        let mut rng = thread_rng();
        InputSecret::new_random(&sc, true, &mut rng)
    };

    let dst = format!("DST_{}", self_idx);
    let bases = [g, h];

    LowBlsParams {
        sc,
        secret,
        bases,
        dst,
    }
}

pub fn build_node_new(myid: usize, num_nodes: usize, num_faults: usize) -> NodeNew {
    let mut sk_map: HashMap<Replica, Vec<u8>> = HashMap::default();

    for i in 0..num_nodes {
        let seed = if i < myid {
            i * 10000 + myid
        } else {
            myid * 10000 + i
        };

        let mut rng = ChaCha20Rng::seed_from_u64(seed as u64);

        let mut data = [0u8; 32];
        rng.fill_bytes(&mut data);

        sk_map.insert(i, data.to_vec());
    }

    NodeNew {
        id: myid,
        num_nodes,
        num_faults,
        sk_map,
    }
}

pub fn read_config<P: AsRef<Path>>(path: P) -> Result<NodeWithGens> {
    let path_ref = path.as_ref();

    let file =
        File::open(path_ref).with_context(|| format!("Can't open config file {:?}", path_ref))?;

    let cfg = bincode::deserialize_from(file)
        .with_context(|| format!("Can't deserialize config {:?}", path_ref))?;

    Ok(cfg)
}

pub struct NodeKeys {
    pub name: PublicKey,
    pub secret: SecretKey,
    pub public_keys: Vec<PublicKey>,
    pub pk2id: HashMap<PublicKey, usize>,
}

pub fn generate_node_keys(n: usize, self_id: usize) -> NodeKeys {
    let mut rng = StdRng::from_seed([0; 32]);

    let mut public_keys = Vec::with_capacity(n);
    let mut secret = None;
    let mut name = PublicKey::default();

    for i in 0..n {
        let (pk, sk) = generate_keypair(&mut rng);
        if i == self_id {
            name = pk;
            secret = Some(sk);
        }
        public_keys.push(pk);
    }

    let secret = secret.expect("self secret key not found");

    let pk2id = public_keys
        .iter()
        .enumerate()
        .map(|(i, pk)| (*pk, i))
        .collect();

    NodeKeys {
        name,
        secret,
        public_keys,
        pk2id,
    }
}

pub fn make_committee(peers: &[SocketAddr], public_keys: &[PublicKey]) -> Committee {
    Committee::new(
        public_keys
            .iter()
            .enumerate()
            .map(|(i, pk)| (*pk, 1, peers[i]))
            .collect(),
        100,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_read_config_node_0() {
        let path = Path::new("../tmpconfig/node_0.cfg");

        assert!(
            path.exists(),
            "Test config file {:?} does not exist. \
             Make sure ./tmpconfig/node_0.cfg is generated before running tests.",
            path
        );

        let cfg = read_config(path).expect("read_config failed on ./tmpconfig/node_0.cfg");

        let node = &cfg.node;
        let n = node.get_num_nodes();
        let self_idx = node.get_own_idx();

        println!("{:?} {} {}", node, n, self_idx);
    }

    #[test]
    fn test_generate_node_keys_print() {
        let n = 4;
        let self_id = 2;

        let keys = generate_node_keys(n, self_id);

        println!("=== generate_node_keys output ===");
        println!("n = {}, self_id = {}", n, self_id);

        println!("name (public key of self): {:?}", keys.name);
        // println!("secret (self): {:?}", keys.secret);

        println!("public_keys:");
        for (i, pk) in keys.public_keys.iter().enumerate() {
            println!("  [{}] {:?}", i, pk);
        }

        println!("pk2id:");
        for (pk, id) in keys.pk2id.iter() {
            println!("  {:?} -> {}", pk, id);
        }

        println!("=================================");
    }

    #[test]
    fn test_make_committee_print() {
        let peers: Vec<SocketAddr> = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10001),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10002),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10003),
        ];

        let n = peers.len();

        let keys = generate_node_keys(n, 0);
        let public_keys = &keys.public_keys;

        let committee = make_committee(&peers, public_keys);

        println!("=== make_committee output ===");
        println!("committee size = {}", committee.size());

        for (i, pk) in public_keys.iter().enumerate() {
            let stake = committee.stake(pk);
            let addr = committee.address(pk);

            println!("node {}:", i);
            println!("  public key = {:?}", pk);
            println!("  stake      = {:?}", stake);
            println!("  address    = {:?}", addr);
        }

        println!("=============================");
    }

    #[test]
    fn test_build_node_new_print() {
        let myid = 1;
        let num_nodes = 4;
        let num_faults = 1;

        let config = build_node_new(myid, num_nodes, num_faults);

        println!("=== build_node_new output ===");
        println!("myid        = {}", config.id);
        println!("num_nodes   = {}", config.num_nodes);
        println!("num_faults  = {}", config.num_faults);

        println!("sk_map:");
        for i in 0..num_nodes {
            match config.sk_map.get(&i) {
                Some(sk) => {
                    println!("  sk[{}] (len={}): {:02x?}", i, sk.len(), sk);
                }
                None => {
                    println!("  sk[{}] = <missing>", i);
                }
            }
        }

        println!("=============================");
    }

    #[test]
    fn test_build_low_bls_params_node_0() {
        let path = Path::new("../tmpconfig/node_0.cfg");

        assert!(
            path.exists(),
            "Test config file {:?} does not exist. \
         Make sure ./tmpconfig/node_0.cfg is generated before running tests.",
            path
        );

        let cfg = read_config(path).expect("read_config failed on ./tmpconfig/node_0.cfg");

        let node = &cfg.node;
        let g = cfg.g;
        let h = cfg.h;

        let n = node.get_num_nodes();
        let self_idx = node.get_own_idx();

        let deg = 1;
        let params = build_low_bls_params(deg, n, g, h, self_idx);

        println!("=== test_build_low_bls_params_node_0 ===");
        println!("node      = {:?}", node);
        println!("n         = {}", n);
        println!("self_idx  = {}", self_idx);
        println!("deg       = {}", deg);
        println!("dst       = {}", params.dst);
        println!("sc        = {:?}", params.sc);
        println!("secret    = {:?}", params.secret);
        println!("bases     = {:?}", params.bases);
    }

    #[test]
    fn test_conf16_configs_consistent_and_authority_pks_unique() {
        use std::collections::{HashMap as StdHashMap, HashSet};
        use std::fs;

        let base = Path::new("../tmpconfig/conf_16");
        assert!(base.exists(), "missing directory {:?}", base);
        assert!(base.is_dir(), "{:?} is not a directory", base);

        let mut files: Vec<PathBuf> = fs::read_dir(base)
            .expect("read_dir failed")
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .filter(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.starts_with("node_") && s.ends_with(".cfg"))
                    .unwrap_or(false)
            })
            .collect();

        files.sort();

        assert!(
            files.len() >= 16,
            "expected at least 16 node_*.cfg files in {:?}, found {}: {:?}",
            base,
            files.len(),
            files
        );

        let mut n_set = HashSet::new();
        let mut idx_seen = HashSet::new();
        let mut idx_to_paths: StdHashMap<usize, Vec<PathBuf>> = StdHashMap::new();

        let mut pk_seen = HashSet::new();
        let mut pk_to_idxs: StdHashMap<PublicKey, Vec<usize>> = StdHashMap::new();

        for path in &files {
            let cfg = read_config(path)
                .unwrap_or_else(|e| panic!("read_config failed for {:?}: {:?}", path, e));

            let n = cfg.node.get_num_nodes();
            let own = cfg.node.get_own_idx();

            n_set.insert(n);
            idx_to_paths.entry(own).or_default().push(path.clone());

            if !idx_seen.insert(own) {
                let paths = idx_to_paths.get(&own).cloned().unwrap_or_default();
                panic!(
                    "DUP own_idx detected: own_idx={} appears in multiple configs: {:?}",
                    own, paths
                );
            }

            let keys = generate_node_keys(n, own);
            let pk = keys.name;

            pk_to_idxs.entry(pk).or_default().push(own);
            if !pk_seen.insert(pk) {
                let idxs = pk_to_idxs.get(&pk).cloned().unwrap_or_default();
                panic!(
                    "DUP authority PublicKey detected: pk={:?} produced by own_idx list {:?}",
                    pk, idxs
                );
            }

            println!(
                "OK {:?}: n={}, own_idx={}, authority_pk={:?}",
                path.file_name().unwrap_or_default(),
                n,
                own,
                pk
            );
        }

        assert_eq!(
            n_set.len(),
            1,
            "inconsistent num_nodes across configs: {:?}",
            n_set
        );
        let n = *n_set.iter().next().unwrap();
        assert_eq!(n, 16, "expected num_nodes=16, got {}", n);

        for i in 0..16 {
            assert!(
                idx_to_paths.contains_key(&i),
                "missing own_idx={} in configs under {:?}",
                i,
                base
            );
        }

        assert_eq!(pk_seen.len(), 16, "unique authority pk count != 16");
        println!(
            "conf_16 configs are consistent; own_idx values are unique and complete; authority PKs are unique."
        );
    }
}

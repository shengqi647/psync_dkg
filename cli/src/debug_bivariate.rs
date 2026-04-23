use std::collections::HashMap;
use std::ops::Mul;
use std::sync::Arc;
use std::time::{Duration, Instant};

use acss::{hash_to_scalar, random_scalar};
use acss::evaluation_domain::BatchEvaluationDomain;
use acss::lagrange::lagrange_coefficients_at_zero;
use acss::rbc::RBCParams;
use acss::vss::common::Share;
use acss::DST_PVSS_PUBLIC_PARAMS_GENERATION;
use blstrs::{G1Projective, Scalar};
use group::{ff::Field, Group};
use merlin::Transcript;
use network::message::Id;
use network::network::manager::ManagerHandle;
use network::subscribe_msg;
use protocol::Node;
use rand::thread_rng;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::{Deserialize, Serialize};

const DEBUG_BIVARIATE_RESHARE: bool = true;
const DEBUG_BIVARIATE_RECONSTRUCT_F00: bool = false;
const DEBUG_BIVARIATE_VERIFY_RECEIVED_FIY: bool = true;
const DEBUG_BIVARIATE_SEND_FINAL_EXP_WITH_PROOF: bool = true;
const DEBUG_BIVARIATE_ID_CH: usize = 5002;
const DEBUG_BIVARIATE_F00_ID_CH: usize = 5003;
const DEBUG_BIVARIATE_FINAL_EXP_ID_CH: usize = 5004;
const DEBUG_BIVARIATE_FINAL_G_DST: &[u8] = b"cli-debug-bivariate-final-g-dst";
const DEBUG_BIVARIATE_FINAL_G_SEED: &[u8] = b"cli-debug-bivariate-final-g-seed";

#[derive(Clone, Debug)]
pub struct DeliveredBatchData {
    pub ys: Vec<Share>,
    pub coms: Vec<Vec<G1Projective>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DebugBivariateShareMsg {
    publisher: usize,
    agreed_set: Vec<usize>,
    share: Share,
    fx0_coms: Vec<G1Projective>,
    fiy_coms: Vec<G1Projective>,
}

impl DebugBivariateShareMsg {
    fn new(
        publisher: usize,
        agreed_set: Vec<usize>,
        share: Share,
        fx0_coms: Vec<G1Projective>,
        fiy_coms: Vec<G1Projective>,
    ) -> Self {
        Self {
            publisher,
            agreed_set,
            share,
            fx0_coms,
            fiy_coms,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DebugBivariateF00Msg {
    publisher: usize,
    agreed_set: Vec<usize>,
    share: Share,
}

impl DebugBivariateF00Msg {
    fn new(publisher: usize, agreed_set: Vec<usize>, share: Share) -> Self {
        Self {
            publisher,
            agreed_set,
            share,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DebugBivariateFinalExpProof {
    first_move_final: G1Projective,
    first_move_pedersen: G1Projective,
    z_secret: Scalar,
    z_randomness: Scalar,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DebugBivariateFinalExpMsg {
    publisher: usize,
    agreed_set: Vec<usize>,
    value: G1Projective,
    proof: DebugBivariateFinalExpProof,
}

impl DebugBivariateFinalExpMsg {
    fn new(
        publisher: usize,
        agreed_set: Vec<usize>,
        value: G1Projective,
        proof: DebugBivariateFinalExpProof,
    ) -> Self {
        Self {
            publisher,
            agreed_set,
            value,
            proof,
        }
    }
}

#[derive(Default)]
struct DebugBivariateTiming {
    split_local_batch_data: Duration,
    matrix_and_coeff_setup: Duration,
    fx0_commitments_cpu: Duration,
    fiy_commitments_cpu: Duration,
    local_commitment_setup: Duration,
    subscriptions: Duration,
    share_send: Duration,
    share_wait_wall: Duration,
    share_validation_cpu: Duration,
    scalar_interpolation_cpu: Duration,
    f00_send: Duration,
    f00_wait_wall: Duration,
    f00_interpolation_cpu: Duration,
    local_commit_check_cpu: Duration,
    final_exp_prove_cpu: Duration,
    final_exp_send: Duration,
    final_exp_wait_wall: Duration,
    final_exp_verify_cpu: Duration,
    final_exp_recover_cpu: Duration,
    final_exp_interpolate_cpu: Duration,
    commitment_consistency_cpu: Duration,
    commitment_interpolate_cpu: Duration,
}

struct DebugBivariateProfiler {
    node_id: usize,
    start: Instant,
    timing: DebugBivariateTiming,
    needed: usize,
    received_debug_shares: usize,
    validated_debug_shares: usize,
    received_final_exp: usize,
    verified_final_exp: usize,
}

impl DebugBivariateProfiler {
    fn new(node_id: usize, needed: usize) -> Self {
        Self {
            node_id,
            start: Instant::now(),
            timing: DebugBivariateTiming::default(),
            needed,
            received_debug_shares: 0,
            validated_debug_shares: 0,
            received_final_exp: 0,
            verified_final_exp: 0,
        }
    }
}

impl Drop for DebugBivariateProfiler {
    fn drop(&mut self) {
        let t = &self.timing;
        println!(
            "[DEBUG BIVARIATE TIMING] node={} total={} ms needed_points={} received_debug_shares={} validated_debug_shares={} received_final_exp={} verified_final_exp={}",
            self.node_id,
            self.start.elapsed().as_millis(),
            self.needed,
            self.received_debug_shares,
            self.validated_debug_shares,
            self.received_final_exp,
            self.verified_final_exp
        );
        println!(
            "[DEBUG BIVARIATE COMPUTE] node={} commitments_F_x_0_cpu={} ms commitments_F_i_y_cpu={} ms verify_g_F_j_0_cpu={} ms recover_g_F_j_0_cpu={} ms",
            self.node_id,
            t.fx0_commitments_cpu.as_millis(),
            t.fiy_commitments_cpu.as_millis(),
            t.final_exp_verify_cpu.as_millis(),
            t.final_exp_recover_cpu.as_millis()
        );
        println!(
            "[DEBUG BIVARIATE TIMING] node={} split_local_batch_data={} ms matrix_and_coeff_setup={} ms local_commitment_setup={} ms subscriptions={} ms share_send={} ms",
            self.node_id,
            t.split_local_batch_data.as_millis(),
            t.matrix_and_coeff_setup.as_millis(),
            t.local_commitment_setup.as_millis(),
            t.subscriptions.as_millis(),
            t.share_send.as_millis()
        );
        println!(
            "[DEBUG BIVARIATE TIMING] node={} share_wait_wall={} ms share_validation_cpu={} ms scalar_interpolation_cpu={} ms f00_send={} ms f00_wait_wall={} ms f00_interpolation_cpu={} ms",
            self.node_id,
            t.share_wait_wall.as_millis(),
            t.share_validation_cpu.as_millis(),
            t.scalar_interpolation_cpu.as_millis(),
            t.f00_send.as_millis(),
            t.f00_wait_wall.as_millis(),
            t.f00_interpolation_cpu.as_millis()
        );
        println!(
            "[DEBUG BIVARIATE TIMING] node={} local_commit_check_cpu={} ms final_exp_prove_cpu={} ms final_exp_send={} ms final_exp_wait_wall={} ms final_exp_verify_cpu={} ms",
            self.node_id,
            t.local_commit_check_cpu.as_millis(),
            t.final_exp_prove_cpu.as_millis(),
            t.final_exp_send.as_millis(),
            t.final_exp_wait_wall.as_millis(),
            t.final_exp_verify_cpu.as_millis()
        );
        println!(
            "[DEBUG BIVARIATE TIMING] node={} final_exp_recover_cpu={} ms final_exp_interpolate_cpu={} ms commitment_consistency_cpu={} ms commitment_interpolate_cpu={} ms",
            self.node_id,
            t.final_exp_recover_cpu.as_millis(),
            t.final_exp_interpolate_cpu.as_millis(),
            t.commitment_consistency_cpu.as_millis(),
            t.commitment_interpolate_cpu.as_millis()
        );
    }
}

pub async fn run_debug_bivariate_reshare(
    handle: ManagerHandle<usize>,
    node: Arc<Node<RBCParams>>,
    self_idx: usize,
    agreed_set: &[usize],
    bases: [G1Projective; 2],
    local_batches_by_dealer: &HashMap<usize, DeliveredBatchData>,
) {
    if !DEBUG_BIVARIATE_RESHARE {
        return;
    }

    let mut agreed_sorted = agreed_set.to_vec();
    agreed_sorted.sort_unstable();

    let n = node.get_num_nodes();
    let f = node.get_threshold();
    let m = agreed_sorted.len();
    let needed = n - f;
    let mut profiler = DebugBivariateProfiler::new(self_idx, needed);

    if m == 0 {
        println!("[DEBUG BIVARIATE] empty agreed set");
        return;
    }

    if m < f + 1 {
        println!(
            "[DEBUG BIVARIATE] skip: agreed set too small for M1, m={}, f={}",
            m, f
        );
        return;
    }

    let (
        first_shares,
        first_randomness,
        second_shares,
        second_randomness,
        first_coms,
        second_coms,
    ) = {
        let stage_start = Instant::now();
        let result = split_local_batch_data(&agreed_sorted, local_batches_by_dealer);
        profiler.timing.split_local_batch_data += stage_start.elapsed();
        match result {
            Some(v) => v,
            None => {
                println!("[DEBUG BIVARIATE] skip: missing local batch shares/commitments");
                return;
            }
        }
    };

    let (m1, m2, coeff_shares, coeff_randomness) = {
        let stage_start = Instant::now();
        let m1 = vandermonde_hyperinvertible(f + 1, m, 1);
        let m2 = vandermonde_hyperinvertible(f, m, m + 1);

        let mut coeff_shares = multiply_matrix_vector(&m1, &first_shares);
        coeff_shares.extend(multiply_matrix_vector(&m2, &second_shares));

        let mut coeff_randomness = multiply_matrix_vector(&m1, &first_randomness);
        coeff_randomness.extend(multiply_matrix_vector(&m2, &second_randomness));
        profiler.timing.matrix_and_coeff_setup += stage_start.elapsed();
        (m1, m2, coeff_shares, coeff_randomness)
    };

    if coeff_shares.len() != 2 * f + 1 || coeff_randomness.len() != 2 * f + 1 {
        println!(
            "[DEBUG BIVARIATE] skip: coefficient count mismatch shares={} randomness={} expected={}",
            coeff_shares.len(),
            coeff_randomness.len(),
            2 * f + 1
        );
        return;
    }

    println!(
        "[DEBUG BIVARIATE] agreed_set={:?} m={} f={} coeff_count={}",
        agreed_sorted,
        m,
        f,
        coeff_shares.len()
    );

    let (my_value, my_fx0_coms, my_fiy_coms) = {
        let stage_start = Instant::now();
        let my_x = scalar_from_index(self_idx + 1);
        let my_value = Share::new(
            eval_poly_at(&coeff_shares, my_x),
            eval_poly_at(&coeff_randomness, my_x),
        );
        let fx0_start = Instant::now();
        let my_fx0_coms = extract_fx0_commitments(&m1, &m2, &first_coms, &second_coms, n);
        profiler.timing.fx0_commitments_cpu += fx0_start.elapsed();
        let fiy_start = Instant::now();
        let my_fiy_coms =
            extract_fiy_commitments(self_idx, &m1, &m2, &first_coms, &second_coms, n);
        profiler.timing.fiy_commitments_cpu += fiy_start.elapsed();
        profiler.timing.local_commitment_setup += stage_start.elapsed();
        (my_value, my_fx0_coms, my_fiy_coms)
    };

    let (debug_id, mut rx_debug, f00_id, mut rx_f00, final_exp_id, mut rx_final_exp) = {
        let stage_start = Instant::now();
        let debug_id = Id::new(0usize, vec![DEBUG_BIVARIATE_ID_CH]);
        let rx_debug = subscribe_msg!(handle, &debug_id, DebugBivariateShareMsg);
        let f00_id = Id::new(0usize, vec![DEBUG_BIVARIATE_F00_ID_CH]);
        let rx_f00 = subscribe_msg!(handle, &f00_id, DebugBivariateF00Msg);
        let final_exp_id = Id::new(0usize, vec![DEBUG_BIVARIATE_FINAL_EXP_ID_CH]);
        let rx_final_exp = subscribe_msg!(handle, &final_exp_id, DebugBivariateFinalExpMsg);
        profiler.timing.subscriptions += stage_start.elapsed();
        (debug_id, rx_debug, f00_id, rx_f00, final_exp_id, rx_final_exp)
    };

    {
        let stage_start = Instant::now();
        for peer in 0..n {
            if peer == self_idx {
                continue;
            }
            let x = scalar_from_index(peer + 1);
            let share = Share::new(
                eval_poly_at(&coeff_shares, x),
                eval_poly_at(&coeff_randomness, x),
            );
            let msg = DebugBivariateShareMsg::new(
                self_idx,
                agreed_sorted.clone(),
                share,
                my_fx0_coms.clone(),
                my_fiy_coms.clone(),
            );
            handle.send(peer, &debug_id, &msg).await;
        }
        profiler.timing.share_send += stage_start.elapsed();
    }

    let mut received: HashMap<usize, DebugBivariateShareMsg> = HashMap::new();
    received.insert(
        self_idx,
        DebugBivariateShareMsg::new(
            self_idx,
            agreed_sorted.clone(),
            my_value,
            my_fx0_coms.clone(),
            my_fiy_coms.clone(),
        ),
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);

    loop {
        if received.len() >= needed {
            break;
        }

        if tokio::time::Instant::now() >= deadline {
            println!(
                "[DEBUG BIVARIATE] timeout: received={}/{}",
                received.len(),
                needed
            );
            break;
        }

        let wait_start = Instant::now();
        tokio::select! {
            maybe_msg = rx_debug.recv() => {
                profiler.timing.share_wait_wall += wait_start.elapsed();
                match maybe_msg {
                    Some(msg) => {
                        if let Ok(debug_msg) = msg.get_content::<DebugBivariateShareMsg>() {
                            profiler.received_debug_shares += 1;
                            let mut incoming = debug_msg.agreed_set.clone();
                            incoming.sort_unstable();
                            if incoming != agreed_sorted {
                                continue;
                            }

                            if DEBUG_BIVARIATE_VERIFY_RECEIVED_FIY {
                                let expected_commit = my_fiy_coms[debug_msg.publisher];
                                let validation_start = Instant::now();
                                let is_valid = share_matches_commitment(
                                    expected_commit,
                                    debug_msg.share,
                                    bases,
                                );
                                profiler.timing.share_validation_cpu += validation_start.elapsed();

                                if is_valid {
                                    profiler.validated_debug_shares += 1;
                                    println!(
                                        "[DEBUG BIVARIATE] node={} verified received F(i,j): i={} j={} commitment_matches=true",
                                        self_idx,
                                        self_idx,
                                        debug_msg.publisher
                                    );
                                } else {
                                    println!(
                                        "[DEBUG BIVARIATE] node={} rejected received F(i,j): i={} j={} commitment_matches=false expected_commit={}",
                                        self_idx,
                                        self_idx,
                                        debug_msg.publisher,
                                        hex::encode(expected_commit.to_compressed())
                                    );
                                    continue;
                                }
                            }

                            received.insert(debug_msg.publisher, debug_msg);
                        }
                    }
                    None => break,
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                profiler.timing.share_wait_wall += wait_start.elapsed();
            }
        }
    }

    if received.len() < needed {
        println!(
            "[DEBUG BIVARIATE] insufficient points for interpolation: received={}/{}",
            received.len(),
            needed
        );
        return;
    }

    let (publishers, final_secret, final_randomness) = {
        let stage_start = Instant::now();
        let mut publishers = received.keys().copied().collect::<Vec<_>>();
        publishers.sort_unstable();
        publishers.truncate(needed);

        let ys_secret = publishers
            .iter()
            .map(|publisher| received[publisher].share.get()[0])
            .collect::<Vec<_>>();
        let ys_randomness = publishers
            .iter()
            .map(|publisher| received[publisher].share.get()[1])
            .collect::<Vec<_>>();

        let final_secret = interpolate_at_zero_on_pvss_domain(n, &publishers, &ys_secret);
        let final_randomness = interpolate_at_zero_on_pvss_domain(n, &publishers, &ys_randomness);
        profiler.timing.scalar_interpolation_cpu += stage_start.elapsed();
        (publishers, final_secret, final_randomness)
    };

    println!(
        "[DEBUG BIVARIATE] node={} publishers={:?} final_share={:?} final_randomness={:?}",
        self_idx, publishers, final_secret, final_randomness
    );

    let mut reconstructed_f00_share = None;

    if DEBUG_BIVARIATE_RECONSTRUCT_F00 {
        let my_f00_share = Share::new(final_secret, final_randomness);
        {
            let stage_start = Instant::now();
            for peer in 0..n {
                if peer == self_idx {
                    continue;
                }
                let msg = DebugBivariateF00Msg::new(self_idx, agreed_sorted.clone(), my_f00_share);
                handle.send(peer, &f00_id, &msg).await;
            }
            profiler.timing.f00_send += stage_start.elapsed();
        }

        let mut received_f00: HashMap<usize, Share> = HashMap::new();
        received_f00.insert(self_idx, my_f00_share);

        let f00_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            if received_f00.len() >= needed {
                break;
            }

            if tokio::time::Instant::now() >= f00_deadline {
                println!(
                    "[DEBUG BIVARIATE] f00 timeout: received={}/{}",
                    received_f00.len(),
                    needed
                );
                break;
            }

            let wait_start = Instant::now();
            tokio::select! {
                maybe_msg = rx_f00.recv() => {
                    profiler.timing.f00_wait_wall += wait_start.elapsed();
                    match maybe_msg {
                        Some(msg) => {
                            if let Ok(f00_msg) = msg.get_content::<DebugBivariateF00Msg>() {
                                let mut incoming = f00_msg.agreed_set.clone();
                                incoming.sort_unstable();
                                if incoming != agreed_sorted {
                                    continue;
                                }
                                received_f00.insert(f00_msg.publisher, f00_msg.share);
                            }
                        }
                        None => break,
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(100)) => {
                    profiler.timing.f00_wait_wall += wait_start.elapsed();
                }
            }
        }

        if received_f00.len() < needed {
            println!(
                "[DEBUG BIVARIATE] insufficient F(j,0) shares for reconstruction: received={}/{}",
                received_f00.len(),
                needed
            );
            return;
        }

        let (f00_publishers, reconstructed_f00, reconstructed_r00) = {
            let stage_start = Instant::now();
            let mut f00_publishers = received_f00.keys().copied().collect::<Vec<_>>();
            f00_publishers.sort_unstable();
            f00_publishers.truncate(needed);

            let f00_xs = f00_publishers
                .iter()
                .map(|publisher| scalar_from_index(*publisher + 1))
                .collect::<Vec<_>>();
            let f00_secret_ys = f00_publishers
                .iter()
                .map(|publisher| received_f00[publisher].get()[0])
                .collect::<Vec<_>>();
            let f00_randomness_ys = f00_publishers
                .iter()
                .map(|publisher| received_f00[publisher].get()[1])
                .collect::<Vec<_>>();

            let reconstructed_f00 = interpolate_at_zero(&f00_xs, &f00_secret_ys);
            let reconstructed_r00 = interpolate_at_zero(&f00_xs, &f00_randomness_ys);
            profiler.timing.f00_interpolation_cpu += stage_start.elapsed();
            (f00_publishers, reconstructed_f00, reconstructed_r00)
        };

        println!(
            "[DEBUG BIVARIATE] node={} f00_publishers={:?} f_00={:?} r_00={:?}",
            self_idx, f00_publishers, reconstructed_f00, reconstructed_r00
        );

        reconstructed_f00_share = Some(Share::new(reconstructed_f00, reconstructed_r00));
    }

    let (expected_local_commit, local_commit) = {
        let stage_start = Instant::now();
        let expected_local_commit = pedersen_commit(bases, final_secret, final_randomness);
        let local_commit = my_fx0_coms[self_idx];
        profiler.timing.local_commit_check_cpu += stage_start.elapsed();
        (expected_local_commit, local_commit)
    };
    println!(
        "[DEBUG BIVARIATE] node={} fx0_len={} fiy_len={} local_fx0_commit={} expected_local_commit={} local_commit_matches={}",
        self_idx,
        my_fx0_coms.len(),
        my_fiy_coms.len(),
        hex::encode(local_commit.to_compressed()),
        hex::encode(expected_local_commit.to_compressed()),
        local_commit == expected_local_commit
    );

    if DEBUG_BIVARIATE_SEND_FINAL_EXP_WITH_PROOF {
        let (final_g, my_final_exp, my_final_exp_proof) = {
            let stage_start = Instant::now();
            let final_g = final_generator();
            let my_final_exp = final_g.mul(final_secret);
            let my_final_exp_proof = prove_final_exp_link(
                final_g,
                bases,
                final_secret,
                final_randomness,
                local_commit,
                my_final_exp,
            );
            profiler.timing.final_exp_prove_cpu += stage_start.elapsed();
            (final_g, my_final_exp, my_final_exp_proof)
        };

        {
            let stage_start = Instant::now();
            for peer in 0..n {
                if peer == self_idx {
                    continue;
                }
                let msg = DebugBivariateFinalExpMsg::new(
                    self_idx,
                    agreed_sorted.clone(),
                    my_final_exp,
                    my_final_exp_proof.clone(),
                );
                handle.send(peer, &final_exp_id, &msg).await;
            }
            profiler.timing.final_exp_send += stage_start.elapsed();
        }

        let mut received_final_exp: HashMap<usize, G1Projective> = HashMap::new();
        received_final_exp.insert(self_idx, my_final_exp);
        let mut rejected_final_exp = Vec::new();

        let final_exp_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            if received_final_exp.len() >= needed {
                break;
            }

            if tokio::time::Instant::now() >= final_exp_deadline {
                println!(
                    "[DEBUG BIVARIATE] final-exp timeout: received={}/{}",
                    received_final_exp.len(),
                    needed
                );
                break;
            }

            let wait_start = Instant::now();
            tokio::select! {
                maybe_msg = rx_final_exp.recv() => {
                    profiler.timing.final_exp_wait_wall += wait_start.elapsed();
                    match maybe_msg {
                        Some(msg) => {
                            if let Ok(final_exp_msg) = msg.get_content::<DebugBivariateFinalExpMsg>() {
                                profiler.received_final_exp += 1;
                                let mut incoming = final_exp_msg.agreed_set.clone();
                                incoming.sort_unstable();
                                if incoming != agreed_sorted {
                                    continue;
                                }

                                let expected_commit = my_fx0_coms[final_exp_msg.publisher];
                                let verify_start = Instant::now();
                                let is_valid = verify_final_exp_link(
                                    final_g,
                                    bases,
                                    expected_commit,
                                    final_exp_msg.value,
                                    &final_exp_msg.proof,
                                );
                                profiler.timing.final_exp_verify_cpu += verify_start.elapsed();

                                if is_valid {
                                    profiler.verified_final_exp += 1;
                                    println!(
                                        "[DEBUG BIVARIATE] node={} verified g^F(j,0): j={} proof_matches_commitment=true",
                                        self_idx,
                                        final_exp_msg.publisher
                                    );
                                    received_final_exp.insert(final_exp_msg.publisher, final_exp_msg.value);
                                } else {
                                    println!(
                                        "[DEBUG BIVARIATE] node={} rejected g^F(j,0): j={} proof_matches_commitment=false expected_commit={}",
                                        self_idx,
                                        final_exp_msg.publisher,
                                        hex::encode(expected_commit.to_compressed())
                                    );
                                    rejected_final_exp.push(final_exp_msg.publisher);
                                }
                            }
                        }
                        None => break,
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(100)) => {
                    profiler.timing.final_exp_wait_wall += wait_start.elapsed();
                }
            }
        }

        if received_final_exp.len() >= needed {
            let valid_publishers = received_final_exp.keys().copied().collect::<Vec<_>>();
            let valid_xs = valid_publishers
                .iter()
                .map(|publisher| scalar_from_index(*publisher + 1))
                .collect::<Vec<_>>();
            let valid_ys = valid_publishers
                .iter()
                .map(|publisher| received_final_exp[publisher])
                .collect::<Vec<_>>();

            {
                let stage_start = Instant::now();
                for publisher in 0..n {
                    if received_final_exp.contains_key(&publisher) {
                        continue;
                    }

                    let target_x = scalar_from_index(publisher + 1);
                    let recovered = interpolate_group_at(&valid_xs, &valid_ys, target_x);
                    received_final_exp.insert(publisher, recovered);
                    println!(
                        "[DEBUG BIVARIATE] node={} recovered g^F(j,0) by interpolation: j={} recovered_from_valid_points={}",
                        self_idx,
                        publisher,
                        valid_publishers.len()
                    );
                }
                profiler.timing.final_exp_recover_cpu += stage_start.elapsed();
            }

            if !rejected_final_exp.is_empty() {
                rejected_final_exp.sort_unstable();
                rejected_final_exp.dedup();
                println!(
                    "[DEBUG BIVARIATE] node={} recovered rejected g^F(j,0) publishers={:?}",
                    self_idx,
                    rejected_final_exp
                );
            }

            let (final_exp_publishers, reconstructed_final_exp) = {
                let stage_start = Instant::now();
                let mut final_exp_publishers = received_final_exp.keys().copied().collect::<Vec<_>>();
                final_exp_publishers.sort_unstable();
                final_exp_publishers.truncate(needed);

                let final_exp_xs = final_exp_publishers
                    .iter()
                    .map(|publisher| scalar_from_index(*publisher + 1))
                    .collect::<Vec<_>>();
                let final_exp_ys = final_exp_publishers
                    .iter()
                    .map(|publisher| received_final_exp[publisher])
                    .collect::<Vec<_>>();
                let reconstructed_final_exp = interpolate_group_at_zero(&final_exp_xs, &final_exp_ys);
                profiler.timing.final_exp_interpolate_cpu += stage_start.elapsed();
                (final_exp_publishers, reconstructed_final_exp)
            };

            if let Some(f00_share) = reconstructed_f00_share {
                let expected_final_exp = final_g.mul(f00_share.get()[0]);
                println!(
                    "[DEBUG BIVARIATE] node={} final_exp_publishers={:?} g_f00={} expected_g_f00={} g_f00_matches={}",
                    self_idx,
                    final_exp_publishers,
                    hex::encode(reconstructed_final_exp.to_compressed()),
                    hex::encode(expected_final_exp.to_compressed()),
                    reconstructed_final_exp == expected_final_exp
                );
            } else {
                println!(
                    "[DEBUG BIVARIATE] node={} final_exp_publishers={:?} g_f00={}",
                    self_idx,
                    final_exp_publishers,
                    hex::encode(reconstructed_final_exp.to_compressed())
                );
            }
        } else {
            println!(
                "[DEBUG BIVARIATE] insufficient final exponents for interpolation: received={}/{}",
                received_final_exp.len(),
                needed
            );
        }
    }

    let fx0_consistent = {
        let stage_start = Instant::now();
        let fx0_consistent = publishers.iter().all(|publisher| {
            received[publisher].fx0_coms.len() == my_fx0_coms.len()
                && received[publisher].fx0_coms == my_fx0_coms
        });
        profiler.timing.commitment_consistency_cpu += stage_start.elapsed();
        fx0_consistent
    };
    println!(
        "[DEBUG BIVARIATE] node={} fx0_commitments_consistent_among_publishers={}",
        self_idx, fx0_consistent
    );

    let (commit_publishers, interpolated_commit_hex, interpolated_commit) = {
        let stage_start = Instant::now();
        let commit_publishers = publishers.clone();
        let commit_xs = commit_publishers
            .iter()
            .map(|publisher| scalar_from_index(*publisher + 1))
            .collect::<Vec<_>>();
        let commit_ys = commit_publishers
            .iter()
            .map(|publisher| my_fx0_coms[*publisher])
            .collect::<Vec<_>>();
        let interpolated_commit = interpolate_group_at_zero(&commit_xs, &commit_ys);
        let interpolated_commit_hex = hex::encode(interpolated_commit.to_compressed());
        profiler.timing.commitment_interpolate_cpu += stage_start.elapsed();
        (commit_publishers, interpolated_commit_hex, interpolated_commit)
    };

    if let Some(f00_share) = reconstructed_f00_share {
        let expected_commit = pedersen_commit(bases, f00_share.get()[0], f00_share.get()[1]);
        let expected_commit_hex = hex::encode(expected_commit.to_compressed());

        println!(
            "[DEBUG BIVARIATE] node={} commit_publishers={:?} pedersen_f_x0[self]={} pedersen_f_00={} expected_pedersen_f_00={} f_00_matches={}",
            self_idx,
            commit_publishers,
            hex::encode(local_commit.to_compressed()),
            interpolated_commit_hex,
            expected_commit_hex,
            interpolated_commit == expected_commit
        );
    } else {
        println!(
            "[DEBUG BIVARIATE] node={} commit_publishers={:?} pedersen_f_x0[self]={} pedersen_f_00={}",
            self_idx,
            commit_publishers,
            hex::encode(local_commit.to_compressed()),
            interpolated_commit_hex
        );
    }
}

type SplitBatchData = (
    Vec<Scalar>,
    Vec<Scalar>,
    Vec<Scalar>,
    Vec<Scalar>,
    Vec<Vec<G1Projective>>,
    Vec<Vec<G1Projective>>,
);

fn split_local_batch_data(
    agreed_sorted: &[usize],
    local_batches_by_dealer: &HashMap<usize, DeliveredBatchData>,
) -> Option<SplitBatchData> {
    let mut first_shares = Vec::with_capacity(agreed_sorted.len());
    let mut first_randomness = Vec::with_capacity(agreed_sorted.len());
    let mut second_shares = Vec::with_capacity(agreed_sorted.len());
    let mut second_randomness = Vec::with_capacity(agreed_sorted.len());
    let mut first_coms = Vec::with_capacity(agreed_sorted.len());
    let mut second_coms = Vec::with_capacity(agreed_sorted.len());

    for dealer in agreed_sorted {
        let batch = local_batches_by_dealer.get(dealer)?;
        if batch.ys.len() < 2 || batch.coms.len() < 2 {
            return None;
        }

        first_shares.push(batch.ys[0].get()[0]);
        first_randomness.push(batch.ys[0].get()[1]);
        second_shares.push(batch.ys[1].get()[0]);
        second_randomness.push(batch.ys[1].get()[1]);
        first_coms.push(batch.coms[0].clone());
        second_coms.push(batch.coms[1].clone());
    }

    Some((
        first_shares,
        first_randomness,
        second_shares,
        second_randomness,
        first_coms,
        second_coms,
    ))
}

fn scalar_from_index(x: usize) -> Scalar {
    Scalar::from(x as u64)
}

fn vandermonde_hyperinvertible(rows: usize, cols: usize, offset: usize) -> Vec<Vec<Scalar>> {
    let xs = (0..cols)
        .map(|idx| scalar_from_index(offset + idx))
        .collect::<Vec<_>>();

    (0..rows)
        .map(|row| xs.iter().map(|x| scalar_pow(*x, row)).collect::<Vec<_>>())
        .collect()
}

fn scalar_pow(base: Scalar, exp: usize) -> Scalar {
    if exp == 0 {
        return Scalar::one();
    }

    let mut acc = Scalar::one();
    for _ in 0..exp {
        acc *= base;
    }
    acc
}

fn multiply_matrix_vector(matrix: &[Vec<Scalar>], vector: &[Scalar]) -> Vec<Scalar> {
    matrix
        .iter()
        .map(|row| {
            row.iter()
                .zip(vector.iter())
                .fold(Scalar::zero(), |acc, (a, b)| acc + (*a * *b))
        })
        .collect()
}

fn eval_poly_at(coeffs: &[Scalar], x: Scalar) -> Scalar {
    coeffs
        .iter()
        .rev()
        .fold(Scalar::zero(), |acc, coeff| acc * x + coeff)
}

fn pedersen_commit(bases: [G1Projective; 2], secret: Scalar, randomness: Scalar) -> G1Projective {
    G1Projective::multi_exp(&bases, &[secret, randomness])
}

fn final_generator() -> G1Projective {
    G1Projective::hash_to_curve(
        DEBUG_BIVARIATE_FINAL_G_SEED,
        DEBUG_BIVARIATE_FINAL_G_DST,
        b"final-generator",
    )
}

fn final_exp_link_challenge(
    final_g: G1Projective,
    bases: [G1Projective; 2],
    value: G1Projective,
    commitment: G1Projective,
    first_move_final: G1Projective,
    first_move_pedersen: G1Projective,
) -> Scalar {
    let mut transcript = Transcript::new(b"debug-bivariate-final-exp-link");
    transcript.append_message(b"final_g", final_g.to_compressed().as_slice());
    transcript.append_message(b"g0", bases[0].to_compressed().as_slice());
    transcript.append_message(b"h", bases[1].to_compressed().as_slice());
    transcript.append_message(b"value", value.to_compressed().as_slice());
    transcript.append_message(b"commitment", commitment.to_compressed().as_slice());
    transcript.append_message(b"t1", first_move_final.to_compressed().as_slice());
    transcript.append_message(b"t2", first_move_pedersen.to_compressed().as_slice());

    let mut buf = [0u8; 64];
    transcript.challenge_bytes(b"challenge", &mut buf);
    hash_to_scalar(&buf, b"debug-bivariate-final-exp-link-scalar")
}

fn prove_final_exp_link(
    final_g: G1Projective,
    bases: [G1Projective; 2],
    secret: Scalar,
    randomness: Scalar,
    commitment: G1Projective,
    value: G1Projective,
) -> DebugBivariateFinalExpProof {
    let mut rng = thread_rng();
    let blind_secret = random_scalar(&mut rng);
    let blind_randomness = random_scalar(&mut rng);

    let first_move_final = final_g.mul(blind_secret);
    let first_move_pedersen = pedersen_commit(bases, blind_secret, blind_randomness);
    let challenge = final_exp_link_challenge(
        final_g,
        bases,
        value,
        commitment,
        first_move_final,
        first_move_pedersen,
    );

    DebugBivariateFinalExpProof {
        first_move_final,
        first_move_pedersen,
        z_secret: blind_secret + challenge * secret,
        z_randomness: blind_randomness + challenge * randomness,
    }
}

fn verify_final_exp_link(
    final_g: G1Projective,
    bases: [G1Projective; 2],
    commitment: G1Projective,
    value: G1Projective,
    proof: &DebugBivariateFinalExpProof,
) -> bool {
    let challenge = final_exp_link_challenge(
        final_g,
        bases,
        value,
        commitment,
        proof.first_move_final,
        proof.first_move_pedersen,
    );

    let lhs_final = final_g.mul(proof.z_secret);
    let rhs_final = proof.first_move_final + value.mul(challenge);
    if lhs_final != rhs_final {
        return false;
    }

    let lhs_pedersen = pedersen_commit(bases, proof.z_secret, proof.z_randomness);
    let rhs_pedersen = proof.first_move_pedersen + commitment.mul(challenge);
    lhs_pedersen == rhs_pedersen
}

fn share_matches_commitment(
    commitment: G1Projective,
    share: Share,
    bases: [G1Projective; 2],
) -> bool {
    pedersen_commit(bases, share.get()[0], share.get()[1]) == commitment
}

fn column_commitments(column: usize, dealer_coms: &[Vec<G1Projective>]) -> Vec<G1Projective> {
    dealer_coms.iter().map(|coms| coms[column]).collect()
}

fn combine_commitments_rowwise(
    matrix: &[Vec<Scalar>],
    commitments: &[G1Projective],
) -> Vec<G1Projective> {
    matrix
        .iter()
        .map(|row| G1Projective::multi_exp(commitments, row))
        .collect()
}

fn powers(x: Scalar, count: usize, start: usize) -> Vec<Scalar> {
    (start..start + count)
        .map(|exp| scalar_pow(x, exp))
        .collect()
}

fn extract_fx0_commitments(
    m1: &[Vec<Scalar>],
    m2: &[Vec<Scalar>],
    first_coms: &[Vec<G1Projective>],
    second_coms: &[Vec<G1Projective>],
    n: usize,
) -> Vec<G1Projective> {
    let pvss_players = (0..n).collect::<Vec<_>>();
    let first_anchor_column = first_coms
        .iter()
        .map(|dealer_coms| interpolate_group_at_zero_on_pvss_domain(n, &pvss_players, dealer_coms))
        .collect::<Vec<_>>();
    let second_anchor_column = second_coms
        .iter()
        .map(|dealer_coms| interpolate_group_at_zero_on_pvss_domain(n, &pvss_players, dealer_coms))
        .collect::<Vec<_>>();

    let mut coeff_coms = combine_commitments_rowwise(m1, &first_anchor_column);
    coeff_coms.extend(combine_commitments_rowwise(m2, &second_anchor_column));

    (0..n)
        .map(|idx| {
            let x = scalar_from_index(idx + 1);
            let xpows = powers(x, coeff_coms.len(), 0);
            G1Projective::multi_exp(&coeff_coms, &xpows)
        })
        .collect()
}

fn extract_fiy_commitments(
    self_idx: usize,
    m1: &[Vec<Scalar>],
    m2: &[Vec<Scalar>],
    first_coms: &[Vec<G1Projective>],
    second_coms: &[Vec<G1Projective>],
    n: usize,
) -> Vec<G1Projective> {
    let x = scalar_from_index(self_idx + 1);
    let lambda0 = multiply_row_matrix(&powers(x, m1.len(), 0), m1);
    let lambda1 = multiply_row_matrix(&powers(x, m2.len(), m1.len()), m2);

    (0..n)
        .map(|column| {
            let first_column = column_commitments(column, first_coms);
            let second_column = column_commitments(column, second_coms);
            let c0 = G1Projective::multi_exp(&first_column, &lambda0);
            let c1 = G1Projective::multi_exp(&second_column, &lambda1);
            c0 + c1
        })
        .collect()
}

fn multiply_row_matrix(row: &[Scalar], matrix: &[Vec<Scalar>]) -> Vec<Scalar> {
    if matrix.is_empty() {
        return Vec::new();
    }

    assert_eq!(row.len(), matrix.len());
    let cols = matrix[0].len();
    let mut out = vec![Scalar::zero(); cols];

    for (weight, mat_row) in row.iter().zip(matrix.iter()) {
        assert_eq!(mat_row.len(), cols);
        for (idx, value) in mat_row.iter().enumerate() {
            out[idx] += *weight * *value;
        }
    }

    out
}

fn lagrange_coeffs_at_zero(xs: &[Scalar]) -> Vec<Scalar> {
    let mut coeffs = Vec::with_capacity(xs.len());

    for i in 0..xs.len() {
        let mut numerator = Scalar::one();
        let mut denominator = Scalar::one();

        for j in 0..xs.len() {
            if i == j {
                continue;
            }
            numerator *= -xs[j];
            denominator *= xs[i] - xs[j];
        }

        coeffs.push(numerator * denominator.invert().unwrap());
    }

    coeffs
}

fn interpolate_at_zero(xs: &[Scalar], ys: &[Scalar]) -> Scalar {
    assert_eq!(xs.len(), ys.len());

    lagrange_coeffs_at_zero(xs)
        .iter()
        .zip(ys.iter())
        .fold(Scalar::zero(), |acc, (lambda, y)| acc + (*lambda * *y))
}

fn interpolate_at_zero_on_pvss_domain(n: usize, players: &[usize], ys: &[Scalar]) -> Scalar {
    assert_eq!(players.len(), ys.len());

    let batch_dom = BatchEvaluationDomain::new(n);
    let lagrange = lagrange_coefficients_at_zero(&batch_dom, players);

    lagrange
        .iter()
        .zip(ys.iter())
        .fold(Scalar::zero(), |acc, (lambda, y)| acc + lambda.mul(*y))
}

fn interpolate_group_at_zero(xs: &[Scalar], ys: &[G1Projective]) -> G1Projective {
    assert_eq!(xs.len(), ys.len());

    lagrange_coeffs_at_zero(xs)
        .iter()
        .zip(ys.iter())
        .fold(G1Projective::identity(), |acc, (lambda, y)| {
            acc + y.mul(*lambda)
        })
}

fn lagrange_coeffs_at_target(xs: &[Scalar], target: Scalar) -> Vec<Scalar> {
    let mut coeffs = Vec::with_capacity(xs.len());

    for i in 0..xs.len() {
        let mut numerator = Scalar::one();
        let mut denominator = Scalar::one();

        for j in 0..xs.len() {
            if i == j {
                continue;
            }
            numerator *= target - xs[j];
            denominator *= xs[i] - xs[j];
        }

        coeffs.push(numerator * denominator.invert().unwrap());
    }

    coeffs
}

fn interpolate_group_at(xs: &[Scalar], ys: &[G1Projective], target: Scalar) -> G1Projective {
    assert_eq!(xs.len(), ys.len());

    lagrange_coeffs_at_target(xs, target)
        .iter()
        .zip(ys.iter())
        .fold(G1Projective::identity(), |acc, (lambda, y)| {
            acc + y.mul(*lambda)
        })
}

fn interpolate_group_at_zero_on_pvss_domain(
    n: usize,
    players: &[usize],
    ys: &[G1Projective],
) -> G1Projective {
    assert_eq!(players.len(), ys.len());

    let batch_dom = BatchEvaluationDomain::new(n);
    let lagrange = lagrange_coefficients_at_zero(&batch_dom, players);

    lagrange
        .iter()
        .zip(ys.iter())
        .fold(G1Projective::identity(), |acc, (lambda, y)| {
            acc + y.mul(*lambda)
        })
}

#[derive(Clone, Debug)]
pub struct DebugBivariateComputeBenchmarkRow {
    pub n: usize,
    pub f: usize,
    pub needed: usize,
    pub iterations: usize,
    pub commitments_f_x_0_avg_ms: f64,
    pub commitments_f_i_y_avg_ms: f64,
    pub verify_g_f_j_0_avg_ms: f64,
    pub recover_g_f_j_0_avg_ms: f64,
}

struct DebugBivariateComputeBenchmarkCase {
    n: usize,
    f: usize,
    needed: usize,
    self_idx: usize,
    bases: [G1Projective; 2],
    m1: Vec<Vec<Scalar>>,
    m2: Vec<Vec<Scalar>>,
    first_coms: Vec<Vec<G1Projective>>,
    second_coms: Vec<Vec<G1Projective>>,
    final_g: G1Projective,
    expected_commitments: Vec<G1Projective>,
    final_exp_msgs: Vec<(usize, G1Projective, DebugBivariateFinalExpProof)>,
    valid_xs: Vec<Scalar>,
    valid_ys: Vec<G1Projective>,
    missing_publishers: Vec<usize>,
}

fn benchmark_bases() -> [G1Projective; 2] {
    let g = G1Projective::generator();
    let h = G1Projective::hash_to_curve(
        b"debug-bivariate-compute-bench-bases",
        DST_PVSS_PUBLIC_PARAMS_GENERATION.as_slice(),
        b"h",
    );
    [g, h]
}

fn benchmark_random_g1(rng: &mut ChaCha20Rng) -> G1Projective {
    G1Projective::generator().mul(random_scalar(rng))
}

fn build_debug_bivariate_compute_benchmark_case(n: usize) -> DebugBivariateComputeBenchmarkCase {
    assert!(n >= 4, "n must be at least 4");

    let f = (n - 1) / 3;
    let needed = n - f;
    let self_idx = 0;
    let m = n;
    let bases = benchmark_bases();
    let m1 = vandermonde_hyperinvertible(f + 1, m, 1);
    let m2 = vandermonde_hyperinvertible(f, m, m + 1);

    let mut rng = ChaCha20Rng::from_seed([n as u8; 32]);

    let first_coms = (0..m)
        .map(|_| (0..n).map(|_| benchmark_random_g1(&mut rng)).collect::<Vec<_>>())
        .collect::<Vec<_>>();
    let second_coms = (0..m)
        .map(|_| (0..n).map(|_| benchmark_random_g1(&mut rng)).collect::<Vec<_>>())
        .collect::<Vec<_>>();

    let final_g = final_generator();
    let poly_coeffs = (0..needed)
        .map(|_| random_scalar(&mut rng))
        .collect::<Vec<_>>();

    let mut expected_commitments = Vec::with_capacity(n);
    let mut final_values = Vec::with_capacity(n);
    let mut final_exp_msgs = Vec::with_capacity(n.saturating_sub(1));

    for publisher in 0..n {
        let x = scalar_from_index(publisher + 1);
        let secret = eval_poly_at(&poly_coeffs, x);
        let randomness = random_scalar(&mut rng);
        let commitment = pedersen_commit(bases, secret, randomness);
        let value = final_g.mul(secret);
        let proof = prove_final_exp_link(final_g, bases, secret, randomness, commitment, value);

        expected_commitments.push(commitment);
        final_values.push(value);

        if publisher != self_idx {
            final_exp_msgs.push((publisher, value, proof));
        }
    }

    let valid_publishers = (0..needed).collect::<Vec<_>>();
    let valid_xs = valid_publishers
        .iter()
        .map(|publisher| scalar_from_index(*publisher + 1))
        .collect::<Vec<_>>();
    let valid_ys = valid_publishers
        .iter()
        .map(|publisher| final_values[*publisher])
        .collect::<Vec<_>>();
    let missing_publishers = (needed..n).collect::<Vec<_>>();

    DebugBivariateComputeBenchmarkCase {
        n,
        f,
        needed,
        self_idx,
        bases,
        m1,
        m2,
        first_coms,
        second_coms,
        final_g,
        expected_commitments,
        final_exp_msgs,
        valid_xs,
        valid_ys,
        missing_publishers,
    }
}

fn duration_per_iter_ms(total: Duration, iterations: usize) -> f64 {
    total.as_secs_f64() * 1_000.0 / iterations as f64
}

fn measure_iterations<F>(iterations: usize, mut f: F) -> Duration
where
    F: FnMut(),
{
    let start = Instant::now();
    for _ in 0..iterations {
        f();
    }
    start.elapsed()
}

pub fn run_debug_bivariate_compute_benchmark(
    ns: &[usize],
    iterations: usize,
) -> Vec<DebugBivariateComputeBenchmarkRow> {
    assert!(iterations > 0, "iterations must be positive");

    ns.iter()
        .copied()
        .map(|n| {
            let case = build_debug_bivariate_compute_benchmark_case(n);

            let fx0_total = measure_iterations(iterations, || {
                std::hint::black_box(extract_fx0_commitments(
                    &case.m1,
                    &case.m2,
                    &case.first_coms,
                    &case.second_coms,
                    case.n,
                ));
            });

            let fiy_total = measure_iterations(iterations, || {
                std::hint::black_box(extract_fiy_commitments(
                    case.self_idx,
                    &case.m1,
                    &case.m2,
                    &case.first_coms,
                    &case.second_coms,
                    case.n,
                ));
            });

            let verify_total = measure_iterations(iterations, || {
                let mut verified = 0usize;
                for (publisher, value, proof) in &case.final_exp_msgs {
                    let ok = verify_final_exp_link(
                        case.final_g,
                        case.bases,
                        case.expected_commitments[*publisher],
                        *value,
                        proof,
                    );
                    verified += usize::from(ok);
                }
                std::hint::black_box(verified);
            });

            let recover_total = measure_iterations(iterations, || {
                let mut recovered_count = 0usize;
                for publisher in &case.missing_publishers {
                    let target_x = scalar_from_index(*publisher + 1);
                    let recovered = interpolate_group_at(&case.valid_xs, &case.valid_ys, target_x);
                    std::hint::black_box(recovered);
                    recovered_count += 1;
                }
                std::hint::black_box(recovered_count);
            });

            DebugBivariateComputeBenchmarkRow {
                n: case.n,
                f: case.f,
                needed: case.needed,
                iterations,
                commitments_f_x_0_avg_ms: duration_per_iter_ms(fx0_total, iterations),
                commitments_f_i_y_avg_ms: duration_per_iter_ms(fiy_total, iterations),
                verify_g_f_j_0_avg_ms: duration_per_iter_ms(verify_total, iterations),
                recover_g_f_j_0_avg_ms: duration_per_iter_ms(recover_total, iterations),
            }
        })
        .collect()
}

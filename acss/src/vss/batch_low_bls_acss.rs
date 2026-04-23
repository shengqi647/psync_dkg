extern crate core;

use std::sync::Arc;
use std::thread;

use aptos_crypto::Signature;
use aptos_crypto::{
    bls12381,
    bls12381::{PrivateKey, PublicKey},
    SigningKey,
};
use blstrs::{G1Projective, Scalar};
use ff::Field;
use network::subscribe_msg;
use protocol::{run_protocol, Protocol, ProtocolParams};
use rand::thread_rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utils::tokio;
use utils::{close_and_drain, shutdown_done};

use tokio::select;
use tokio::sync::oneshot;

use crate::pvss::SharingConfiguration;
use crate::rbc::{
    RBCDeliver, RBCParams, RBCReceiver, RBCReceiverParams, RBCSender, RBCSenderParams,
};
use crate::vss::common::{gen_coms_shares, random_scalars_range, share_verify, Share};
use crate::vss::keys::InputSecret;
use crate::vss::low_bls_acss::{aggregate_sig, AckMsg};
use crate::vss::messages::Shutdown;
use crate::vss::sigs::AggregateSignature;

#[derive(Clone)]
pub struct BatchLowBLSSenderParams {
    pub bases: [G1Projective; 2],
    pub vks: Vec<PublicKey>,
    pub sc: SharingConfiguration,
    pub secrets: Vec<InputSecret>,
}

impl BatchLowBLSSenderParams {
    pub fn new(
        bases: [G1Projective; 2],
        vks: Vec<PublicKey>,
        sc: SharingConfiguration,
        secrets: Vec<InputSecret>,
    ) -> Self {
        Self {
            bases,
            vks,
            sc,
            secrets,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct BatchTranscriptBLS {
    pub shares: Vec<Option<Vec<Scalar>>>,
    pub randomness: Vec<Option<Vec<Scalar>>>,
    pub agg_sig: AggregateSignature,
}

impl BatchTranscriptBLS {
    pub fn new(
        shares: Vec<Option<Vec<Scalar>>>,
        randomness: Vec<Option<Vec<Scalar>>>,
        agg_sig: AggregateSignature,
    ) -> Self {
        Self {
            shares,
            randomness,
            agg_sig,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct BatchShareMsg {
    pub coms: Vec<Vec<G1Projective>>,
    pub shares: Vec<Share>,
}

impl BatchShareMsg {
    pub fn new(coms: Vec<Vec<G1Projective>>, shares: Vec<Share>) -> Self {
        Self { coms, shares }
    }
}

#[derive(Debug)]
pub struct BatchACSSDeliver {
    pub ys: Vec<Share>,
    pub coms: Vec<Vec<G1Projective>>,
    pub sender: usize,
}

impl BatchACSSDeliver {
    pub fn new(ys: Vec<Share>, coms: Vec<Vec<G1Projective>>, sender: usize) -> Self {
        Self { ys, coms, sender }
    }
}

type B = BatchTranscriptBLS;
type P = Vec<Share>;
type F = Box<dyn Fn(&B, Option<&P>) -> bool + Send + Sync>;

fn gen_batch_coms_shares(
    sc: &SharingConfiguration,
    secrets: &[InputSecret],
    bases: &[G1Projective; 2],
) -> (Vec<Vec<G1Projective>>, Vec<Vec<Share>>) {
    let mut batch_coms = Vec::with_capacity(secrets.len());
    let mut batch_shares = Vec::with_capacity(secrets.len());

    for secret in secrets {
        let (coms, shares) = gen_coms_shares(sc, secret, bases);
        batch_coms.push(coms);
        batch_shares.push(shares);
    }

    (batch_coms, batch_shares)
}

fn shares_by_recipient(batch_shares: &[Vec<Share>], n: usize) -> Vec<Vec<Share>> {
    let mut recipients = vec![Vec::with_capacity(batch_shares.len()); n];

    for shares in batch_shares {
        assert_eq!(shares.len(), n);
        for (replica, share) in shares.iter().enumerate() {
            recipients[replica].push(*share);
        }
    }

    recipients
}

fn digest_batch(batch_coms: &Vec<Vec<G1Projective>>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bcs::to_bytes(batch_coms).unwrap());
    hasher.finalize().into()
}

pub fn get_batch_transcript(
    shares: &[Vec<Share>],
    signers: &[bool],
    sigs: Vec<bls12381::Signature>,
) -> BatchTranscriptBLS {
    let agg_sig = aggregate_sig(signers.to_vec(), sigs);
    let mut batch_missing_shares = Vec::with_capacity(shares.len());
    let mut batch_missing_randomness = Vec::with_capacity(shares.len());

    for secret_shares in shares {
        if agg_sig.get_num_voters() == secret_shares.len() {
            batch_missing_shares.push(None);
            batch_missing_randomness.push(None);
            continue;
        }

        let missing_count = secret_shares.len() - agg_sig.get_num_voters();
        let mut missing_shares = Vec::with_capacity(missing_count);
        let mut missing_randomness = Vec::with_capacity(missing_count);

        for (idx, signed) in signers.iter().enumerate() {
            if !signed {
                missing_shares.push(secret_shares[idx].share[0]);
                missing_randomness.push(secret_shares[idx].share[1]);
            }
        }

        batch_missing_shares.push(Some(missing_shares));
        batch_missing_randomness.push(Some(missing_randomness));
    }

    BatchTranscriptBLS::new(batch_missing_shares, batch_missing_randomness, agg_sig)
}

pub fn verify_batch_transcript(
    coms: &Vec<Vec<G1Projective>>,
    transcript: &BatchTranscriptBLS,
    sc: &SharingConfiguration,
    bases: &[G1Projective; 2],
    pks: &Vec<PublicKey>,
) -> bool {
    if coms.len() != transcript.shares.len() || coms.len() != transcript.randomness.len() {
        return false;
    }

    let batch_root = digest_batch(coms);
    let mpk = pks.iter().collect::<Vec<&PublicKey>>();
    if !transcript.agg_sig.verify(batch_root.as_slice(), &mpk) {
        return false;
    }

    let missing_count = sc.n - transcript.agg_sig.get_num_voters();
    let signer_bitvec = transcript.agg_sig.get_signers_bitvec();

    for secret_idx in 0..coms.len() {
        let secret_coms = &coms[secret_idx];
        let shares = &transcript.shares[secret_idx];
        let randomness = &transcript.randomness[secret_idx];

        if missing_count == 0 {
            if shares.is_some() || randomness.is_some() {
                return false;
            }
            continue;
        }

        let (Some(shares), Some(randomness)) = (shares, randomness) else {
            return false;
        };
        if shares.len() != missing_count || randomness.len() != missing_count {
            return false;
        }

        let lambdas = {
            let mut rng = thread_rng();
            random_scalars_range(&mut rng, u64::MAX, missing_count)
        };

        let mut s = Scalar::zero();
        let mut r = Scalar::zero();
        for (lambda, (share, rand)) in lambdas.iter().zip(shares.iter().zip(randomness.iter())) {
            s += lambda * share;
            r += lambda * rand;
        }

        let mut missing_coms = Vec::with_capacity(missing_count);
        for pos in 0..sc.n {
            if !signer_bitvec.is_set(pos as u16) {
                missing_coms.push(secret_coms[pos]);
            }
        }

        let com_pos = G1Projective::multi_exp(bases, [s, r].as_slice());
        let com = G1Projective::multi_exp(&missing_coms, &lambdas);
        if com_pos != com {
            return false;
        }
    }

    true
}

fn verify_batch_share(
    idx: usize,
    coms: &Vec<Vec<G1Projective>>,
    shares: &Vec<Share>,
    bases: &[G1Projective; 2],
    sc: &SharingConfiguration,
) -> bool {
    if coms.len() != shares.len() {
        return false;
    }

    coms.iter()
        .zip(shares.iter())
        .all(|(secret_coms, secret_share)| share_verify(idx, secret_coms, secret_share, bases, sc))
}

pub struct BatchLowBLSSender {
    params: ProtocolParams<RBCParams, Shutdown, ()>,
    additional_params: Option<BatchLowBLSSenderParams>,
}

impl Protocol<RBCParams, BatchLowBLSSenderParams, Shutdown, ()> for BatchLowBLSSender {
    fn new(params: ProtocolParams<RBCParams, Shutdown, ()>) -> Self {
        Self {
            params,
            additional_params: None,
        }
    }

    fn additional_params(&mut self, params: BatchLowBLSSenderParams) {
        self.additional_params = Some(params);
    }
}

impl BatchLowBLSSender {
    pub async fn run(&mut self) {
        self.params.handle.handle_stats_start("Batch ACSS Sender");
        let mut rx_ack = subscribe_msg!(self.params.handle, &self.params.id, AckMsg);

        let BatchLowBLSSenderParams {
            sc,
            secrets,
            bases,
            vks,
        } = self
            .additional_params
            .take()
            .expect("No additional params given!");

        assert!(
            !secrets.is_empty(),
            "BatchLowBLSSender requires at least one secret"
        );

        let node = self.params.node.clone();
        let (batch_coms, batch_shares) = gen_batch_coms_shares(&sc, &secrets, &bases);
        let recipient_shares = shares_by_recipient(&batch_shares, sc.n);

        let (tx_one, rx_one) = oneshot::channel();
        let coms_clone = batch_coms.clone();
        let shares_clone = recipient_shares.clone();
        let _ = thread::spawn(move || {
            let _ = tx_one.send((coms_clone, shares_clone));
        });

        select! {
            Ok((bmsg, pmsg)) = rx_one => {
                for (replica, shares) in pmsg.iter().enumerate() {
                    let send_msg = BatchShareMsg::new(bmsg.clone(), shares.clone());
                    self.params.handle.send(replica, &self.params.id, &send_msg).await;
                }
                self.params.handle.handle_stats_end().await;
            },
            Some(Shutdown(tx_shutdown)) = self.params.rx.recv() => {
                self.params.handle.unsubscribe::<AckMsg>(&self.params.id).await;
                close_and_drain!(rx_ack);
                close_and_drain!(self.params.rx);
                self.params.handle.handle_stats_end().await;
                shutdown_done!(tx_shutdown);
            }
        }

        let mut signers = vec![false; sc.n];
        let mut sigs = Vec::with_capacity(sc.t);
        let root = digest_batch(&batch_coms);

        loop {
            select! {
                Some(msg) = rx_ack.recv() => {
                    let sender = *msg.get_sender();
                    if signers[sender] {
                        continue;
                    }

                    if let Ok(ack_msg) = msg.get_content::<AckMsg>() {
                        if ack_msg.sig.verify_arbitrary_msg(root.as_slice(), &vks[sender]).is_ok() {
                            signers[sender] = true;
                            sigs.push(ack_msg.sig);

                            if sigs.len() >= sc.t {
                                self.params.handle.unsubscribe::<AckMsg>(&self.params.id).await;
                                close_and_drain!(rx_ack);
                                self.params.handle.handle_stats_event("Enough batch sigs collected");
                                break;
                            }
                        }
                    }
                },
                Some(Shutdown(tx_shutdown)) = self.params.rx.recv() => {
                    self.params.handle.unsubscribe::<AckMsg>(&self.params.id).await;
                    close_and_drain!(rx_ack);
                    close_and_drain!(self.params.rx);
                    self.params.handle.handle_stats_end().await;
                    shutdown_done!(tx_shutdown);
                }
            }
        }

        let (tx_one, rx_one) = oneshot::channel();
        let _ = thread::spawn(move || {
            let _ = tx_one.send(get_batch_transcript(&batch_shares, &signers, sigs));
        });

        select! {
            Ok(transcript) = rx_one => {
                let params = RBCSenderParams::new(transcript, None);
                let _ = run_protocol!(
                    RBCSender<B, P>,
                    self.params.handle.clone(),
                    node,
                    self.params.id.clone(),
                    self.params.dst.clone(),
                    params
                );
            }
        }
    }
}

#[derive(Clone)]
pub struct BatchLowBLSReceiverParams {
    pub bases: [G1Projective; 2],
    pub mpk: Vec<PublicKey>,
    pub sk: PrivateKey,
    pub sender: usize,
    pub sc: SharingConfiguration,
}

impl BatchLowBLSReceiverParams {
    pub fn new(
        bases: [G1Projective; 2],
        mpk: Vec<PublicKey>,
        sk: PrivateKey,
        sender: usize,
        sc: SharingConfiguration,
    ) -> Self {
        Self {
            bases,
            mpk,
            sk,
            sender,
            sc,
        }
    }
}

pub struct BatchLowBLSReceiver {
    params: ProtocolParams<RBCParams, Shutdown, BatchACSSDeliver>,
    additional_params: Option<BatchLowBLSReceiverParams>,
}

impl Protocol<RBCParams, BatchLowBLSReceiverParams, Shutdown, BatchACSSDeliver>
    for BatchLowBLSReceiver
{
    fn new(params: ProtocolParams<RBCParams, Shutdown, BatchACSSDeliver>) -> Self {
        Self {
            params,
            additional_params: None,
        }
    }

    fn additional_params(&mut self, params: BatchLowBLSReceiverParams) {
        self.additional_params = Some(params);
    }
}

impl BatchLowBLSReceiver {
    pub async fn run(&mut self) {
        let BatchLowBLSReceiverParams {
            bases,
            mpk,
            sk,
            sender,
            sc,
        } = self
            .additional_params
            .take()
            .expect("No additional params!");
        self.params
            .handle
            .handle_stats_start(format!("Batch ACSS Receiver {}", sender));

        let verify: Arc<
            Box<
                dyn for<'a, 'b> Fn(&'a BatchTranscriptBLS, Option<&'b Vec<Share>>) -> bool
                    + Send
                    + Sync,
            >,
        > = Arc::new(Box::new(move |_, _| true));
        let add_params = RBCReceiverParams::new(sender, verify);
        let (_, mut rx) = run_protocol!(
            RBCReceiver<B, P, F>,
            self.params.handle.clone(),
            self.params.node.clone(),
            self.params.id.clone(),
            self.params.dst.clone(),
            add_params
        );

        let mut rx_share = subscribe_msg!(self.params.handle, &self.params.id, BatchShareMsg);

        let mut maybe_coms = None;
        let mut maybe_shares = None;
        let mut maybe_bmsg = None;
        let mut interval = tokio::time::interval(tokio::time::Duration::from_millis(10));

        loop {
            select! {
                Some(msg) = rx_share.recv() => {
                    if msg.get_sender() == &sender {
                        if let Ok(share_msg) = msg.get_content::<BatchShareMsg>() {
                            self.params.handle.handle_stats_event("Before batch_share_msg.is_correct");
                            if verify_batch_share(
                                self.params.node.get_own_idx(),
                                &share_msg.coms,
                                &share_msg.shares,
                                &bases,
                                &sc,
                            ) {
                                self.params.handle.handle_stats_event("After batch_share_msg.is_correct");

                                let root = digest_batch(&share_msg.coms);
                                let sig = sk.sign_arbitrary_message(root.as_slice());
                                let ack = AckMsg::new(sig);
                                self.params.handle.send(sender, &self.params.id, &ack).await;

                                maybe_coms = Some(share_msg.coms);
                                maybe_shares = Some(share_msg.shares);

                                self.params.handle.unsubscribe::<BatchShareMsg>(&self.params.id).await;
                                close_and_drain!(rx_share);
                                self.params.handle.handle_stats_event("After sending batch ack");
                            }
                        }
                    }
                }
                Some(RBCDeliver { bmsg, .. }) = rx.recv() => {
                    maybe_bmsg = Some(bmsg);
                }
                _ = interval.tick() => {
                    if let (Some(coms), Some(shares), Some(bmsg)) = (&maybe_coms, &maybe_shares, &maybe_bmsg) {
                        if verify_batch_transcript(coms, bmsg, &sc, &bases, &mpk) {
                            let deliver = BatchACSSDeliver::new(shares.clone(), coms.clone(), sender);
                            self.params.tx.send(deliver).await.expect("Send to parent failed!");

                            self.params.handle.unsubscribe::<BatchShareMsg>(&self.params.id).await;
                            close_and_drain!(rx_share);
                            close_and_drain!(self.params.rx);
                            self.params.handle.handle_stats_end().await;
                            return;
                        }
                    }
                }
                Some(Shutdown(tx_shutdown)) = self.params.rx.recv() => {
                    self.params.handle.unsubscribe::<BatchShareMsg>(&self.params.id).await;
                    close_and_drain!(rx_share);
                    close_and_drain!(self.params.rx);
                    self.params.handle.handle_stats_end().await;
                    shutdown_done!(tx_shutdown);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::thread;
    use std::time::Duration;

    use group::Group;
    use network::message::Id;
    use protocol::run_protocol;
    use protocol::tests::generate_nodes;
    use rand::seq::IteratorRandom;
    use rand::thread_rng;
    use utils::{shutdown, tokio};

    use crate::pvss::SharingConfiguration;
    use crate::rbc::RBCParams;
    use crate::vss::common::{generate_bls_sig_keys, low_deg_test};
    use crate::vss::recon::reconstruct;
    use crate::DST_PVSS_PUBLIC_PARAMS_GENERATION;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_batch_low_bls_acss() {
        let mut rng = thread_rng();
        let seed = b"hello";

        let th: usize = 4;
        let deg = 2 * th;
        let n = 3 * th + 1;
        let start: u16 = 10198;
        let end = start + n as u16;
        let pp = RBCParams::new(n, th);

        let g = G1Projective::generator();
        let h =
            G1Projective::hash_to_curve(seed, DST_PVSS_PUBLIC_PARAMS_GENERATION.as_slice(), b"h");
        let bases = [g, h];

        let (nodes, handles) = generate_nodes::<RBCParams>(start, end, th, pp);

        let sc = SharingConfiguration::new(deg + 1, n);
        let batch_size = 3;
        let secrets = (0..batch_size)
            .map(|_| InputSecret::new_random(&sc, true, &mut rng))
            .collect::<Vec<_>>();
        let expected = secrets
            .iter()
            .map(|secret| (secret.get_secret_a(), secret.get_secret_r0()))
            .collect::<Vec<_>>();

        let keys = generate_bls_sig_keys(n);
        let vkeys = keys
            .iter()
            .map(|x| x.public_key.clone())
            .collect::<Vec<PublicKey>>();

        let id = Id::default();
        let dst = "DST".to_string();

        let mut txs = Vec::new();
        let mut rxs = Vec::new();
        for i in 0..n {
            let sk = &keys[i].private_key;
            let add_params = BatchLowBLSReceiverParams::new(
                bases,
                vkeys.clone(),
                sk.clone(),
                nodes[0].get_own_idx(),
                sc.clone(),
            );
            let (tx, rx) = run_protocol!(
                BatchLowBLSReceiver,
                handles[i].clone(),
                nodes[i].clone(),
                id.clone(),
                dst.clone(),
                add_params
            );
            txs.push(tx);
            rxs.push(rx);
        }

        thread::sleep(Duration::from_millis(500));

        let params = BatchLowBLSSenderParams::new(bases, vkeys, sc.clone(), secrets);
        let (stx, _) = run_protocol!(
            BatchLowBLSSender,
            handles[0].clone(),
            nodes[0].clone(),
            id.clone(),
            dst.clone(),
            params
        );

        let mut all_receiver_shares = Vec::with_capacity(n);
        for (i, rx) in rxs.iter_mut().enumerate() {
            match rx.recv().await {
                Some(BatchACSSDeliver { ys, coms, .. }) => {
                    assert_eq!(ys.len(), batch_size);
                    assert_eq!(coms.len(), batch_size);

                    for secret_idx in 0..batch_size {
                        assert_eq!(coms[secret_idx].len(), n);
                        let com = coms[secret_idx][nodes[i].get_own_idx()];
                        let e_com = G1Projective::multi_exp(&bases, &ys[secret_idx].share);
                        assert!(com.eq(&e_com));
                        assert!(low_deg_test(&coms[secret_idx], &sc));
                    }

                    all_receiver_shares.push(ys);
                }
                None => assert!(false),
            }
        }

        let mut players: Vec<usize> = (0..n)
            .choose_multiple(&mut rng, deg + 1)
            .into_iter()
            .collect();
        players.sort();

        for secret_idx in 0..batch_size {
            let mut shares = Vec::with_capacity(deg + 1);
            for player in players.iter().take(deg + 1) {
                shares.push(all_receiver_shares[*player][secret_idx]);
            }

            let (recon_s, recon_r) = reconstruct(&shares, &players, n);
            assert_eq!(expected[secret_idx].0, recon_s);
            assert_eq!(expected[secret_idx].1, recon_r);
        }

        shutdown!(stx, Shutdown);
        for tx in txs.iter() {
            shutdown!(tx, Shutdown);
        }
        for handle in handles {
            handle.shutdown().await;
        }
    }
}

use crypto::{
    aes_hash::{MerkleTree, Proof},
    decrypt, encrypt,
    hash::{do_hash, Hash},
    rand_field_element, LargeField,
};
use types::Replica;

use crate::{
    context::Context,
    msg::{AskRBCDigestMsg, ProtMsg, WSSMsg, WSSMsgSer},
};

use super::state::ASKSState;

impl Context {
    pub async fn init_asks(
        &mut self,
        instance_id: usize,
        num_secrets: usize,
        reconstruct_to_all: bool,
        secret_vec: Option<Vec<LargeField>>,
    ) {
        log::info!("Got request to initialize ASKS instance {} with {} secrets, reconstruct_all_to_all: {}", instance_id,num_secrets, reconstruct_to_all);
        // Sample secret polynomial first
        let mut shares_vec = Vec::new();
        let mut nonce_shares_vec = Vec::new();
        let mut merkle_roots = Vec::new();
        let mut merkle_proofs_vec = Vec::new();

        for _ in 0..self.num_nodes {
            shares_vec.push(Vec::new());
            nonce_shares_vec.push(Vec::new());
            merkle_proofs_vec.push(Vec::new());
        }

        for index in 0..num_secrets {
            let mut coefficients;
            if secret_vec.is_some() {
                coefficients = vec![secret_vec.as_ref().unwrap()[index].clone()];
            } else {
                coefficients = vec![rand_field_element()];
            }
            let sampled_coeffs: Vec<LargeField> = (1..self.num_faults + 1)
                .into_iter()
                .map(|_| rand_field_element())
                .collect();
            coefficients.extend(sampled_coeffs);

            let nonce_coefficients: Vec<LargeField> = (0..self.num_faults + 1)
                .into_iter()
                .map(|_| rand_field_element())
                .collect();

            let shares: Vec<LargeField> = (1..self.num_nodes + 1)
                .into_iter()
                .map(|point| {
                    self.large_field_uv_sss
                        .mod_evaluate_at(&coefficients, point)
                })
                .collect();

            let nonce_shares: Vec<LargeField> = (1..self.num_nodes + 1)
                .into_iter()
                .map(|point| {
                    self.large_field_uv_sss
                        .mod_evaluate_at(&nonce_coefficients, point)
                })
                .collect();

            let commitments: Vec<Hash> = shares
                .clone()
                .into_iter()
                .zip(nonce_shares.clone().into_iter())
                .map(|(share, nonce)| {
                    let mut appended_vec = Vec::new();
                    appended_vec.extend(share.to_bytes_be());
                    appended_vec.extend(nonce.to_bytes_be());
                    return do_hash(appended_vec.as_slice());
                })
                .collect();

            let merkle_tree = MerkleTree::new(commitments, &self.hash_context);
            merkle_roots.push(merkle_tree.root());

            let merkle_proofs: Vec<Proof> = (0..self.num_nodes)
                .into_iter()
                .map(|i| merkle_tree.gen_proof(i))
                .collect();
            // Add shares, nonce_shares, merkle proofs to the respective vectors
            for (((index, share), nonce), proof) in
                (shares.into_iter().enumerate().zip(nonce_shares.into_iter()))
                    .zip(merkle_proofs.into_iter())
            {
                shares_vec[index].push(share);
                nonce_shares_vec[index].push(nonce);
                merkle_proofs_vec[index].push(proof);
            }
        }

        let mut share_message_vec = Vec::new();
        for ((shares, nonce_shares), proofs) in
            (shares_vec.into_iter().zip(nonce_shares_vec.into_iter()))
                .zip(merkle_proofs_vec.into_iter())
        {
            let wss_shares_msg = WSSMsg {
                shares: shares,
                nonce_shares: nonce_shares,
                merkle_proofs: proofs,
                reconstruct_to_all: reconstruct_to_all,
                origin: self.myid,
            };
            share_message_vec.push(wss_shares_msg);
        }

        for (rep, share_msg) in (0..self.num_nodes)
            .into_iter()
            .zip(share_message_vec.into_iter())
        {
            let secret_key = self.sec_key_map.get(&rep).clone().unwrap();
            let wss_sermsg = WSSMsgSer::from_unser(&share_msg);
            let encrypted_share = encrypt(&secret_key, bincode::serialize(&wss_sermsg).unwrap());

            let prot_msg_init = ProtMsg::Init(encrypted_share, instance_id);
            // let wrapper_msg = WrapperMsg::new(prot_msg_init, self.myid, &secret_key);
            // let cancel_handler = self.net_send.send(rep, wrapper_msg).await;
            // self.add_cancel_handler(cancel_handler);
            self.send(rep, prot_msg_init).await;
        }
    }

    pub async fn process_init_asks(
        &mut self,
        enc_shares: Vec<u8>,
        sender: Replica,
        instance_id: usize,
    ) {
        // Decrypt message
        log::info!(
            "Processing Init ASKS message from party {} in instance id {}",
            sender,
            instance_id
        );
        let secret_key_sender = self.sec_key_map.get(&sender).unwrap();
        let dec_msg = decrypt(&secret_key_sender, enc_shares);
        let deser_msg: WSSMsgSer = bincode::deserialize(dec_msg.as_slice()).unwrap();

        // Verify commitment
        let share_comm = deser_msg.compute_commitments();
        let share_msg = deser_msg.to_unser();
        let mut bool_flag = true;
        for (proof, item) in share_msg.merkle_proofs.iter().zip(share_comm.iter()) {
            bool_flag &= proof.validate(&self.hash_context) && (proof.item() == *item);
        }
        if bool_flag == false {
            log::error!("Merkle Proof validation failed for ASKS instance instantiated by party {} in instance id {}", sender, instance_id);
            return;
        }

        let roots: Vec<Hash> = share_msg.merkle_proofs.iter().map(|x| x.root()).collect();

        if !self.asks_state.contains_key(&instance_id) {
            let new_state = ASKSState::new(sender, deser_msg.reconstruct_to_all);
            self.asks_state.insert(instance_id, new_state);
        }

        let comm_ser = bincode::serialize(&roots).unwrap();
        let digest = do_hash(comm_ser.as_slice());

        let (should_echo, should_terminate) = {
            let new_asks_state = self.asks_state.get_mut(&instance_id).unwrap();

            new_asks_state.shares = Some(share_msg.shares);
            new_asks_state.nonce_shares = Some(share_msg.nonce_shares);
            new_asks_state.merkle_proofs = Some(share_msg.merkle_proofs);
            new_asks_state.verified_hash = Some(digest);
            if new_asks_state.roots.is_none() {
                new_asks_state.roots = Some(roots);
            }

            let mut should_echo = false;
            let mut should_terminate = false;
            if !new_asks_state.echo_sent {
                new_asks_state.echo_sent = true;
                should_echo = true;
            }
            if new_asks_state.rbc_state.ready_threshold_digest == Some(digest)
                && !new_asks_state.terminated
            {
                new_asks_state.rbc_state.terminated = true;
                new_asks_state.terminated = true;
                should_terminate = true;
            }
            (should_echo, should_terminate)
        };
        let reconstruct_to_all = deser_msg.reconstruct_to_all;
        let origin = sender;

        if should_echo {
            let rbc_msg = AskRBCDigestMsg { digest, origin };
            self.process_asks_echo(rbc_msg.clone(), self.myid, reconstruct_to_all, instance_id)
                .await;
            self.broadcast(ProtMsg::Echo(rbc_msg, reconstruct_to_all, instance_id))
                .await;
        }

        if should_terminate {
            self.terminate(instance_id, None).await;
        }
    }
}

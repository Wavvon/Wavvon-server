//! Properties over whole input domains, next to the fixed vectors in
//! wire_vectors.rs: a vector proves one input encodes as specified, these
//! prove the round trips hold for any input and that tampering is refused.

use proptest::prelude::*;
use wavvon_identity::dm::{
    device_dh_public, dm_v3_body_open, dm_v3_body_seal, dm_v3_slot_open, dm_v3_slot_seal,
};
use wavvon_identity::{
    auth_challenge_signing_bytes, dm_v3_signing_bytes, unwrap_blob_key, voice_key_unwrap,
    voice_key_wrap_with_nonce, voice_packet_open, voice_packet_seal, wrap_blob_key,
    DeviceIdlePolicy, DeviceKeyRecord, DeviceKeyRetirement, DeviceSubkey, DmSlot, Identity,
    MasterIdentity, SubkeyCert,
};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// The 24 words carry the whole identity: the phrase of any entropy gives
    /// back the same device key and the same master.
    #[test]
    fn a_recovery_phrase_restores_the_identity(entropy in any::<[u8; 32]>()) {
        let phrase = bip39::Mnemonic::from_entropy(&entropy).unwrap().to_string();
        let restored = Identity::from_recovery_phrase(&phrase).unwrap();
        let device = DeviceSubkey::subkey_zero_from_entropy(&entropy, "d".into());
        prop_assert_eq!(restored.public_key_hex(), device.public_key_hex());
        let again = restored.recovery_phrase();
        prop_assert_eq!(again.as_str(), phrase.as_str());
        prop_assert_eq!(
            MasterIdentity::derive_from_phrase(&phrase).unwrap().public_key_hex(),
            MasterIdentity::derive_from_entropy(&entropy).unwrap().public_key_hex()
        );
    }

    /// Pairing's ECIES wrap opens only for the device it was wrapped for.
    #[test]
    fn an_ecies_wrap_opens_for_its_recipient_only(
        secret in any::<[u8; 32]>(),
        recipient in any::<[u8; 32]>(),
        other in any::<[u8; 32]>(),
    ) {
        prop_assume!(recipient != other);
        let pubkey = DeviceSubkey::from_secret_bytes(&recipient, "r".into()).public_key_hex();
        let wrapped = wrap_blob_key(&secret, &pubkey).unwrap();
        prop_assert_eq!(unwrap_blob_key(&wrapped, &recipient).unwrap(), secret);
        prop_assert!(unwrap_blob_key(&wrapped, &other).is_err());
    }

    /// A voice packet opens to exactly what was sealed, and any flipped bit
    /// makes it unreadable rather than wrong.
    #[test]
    fn a_voice_packet_round_trips_and_refuses_tampering(
        key in any::<[u8; 32]>(),
        salt in any::<[u8; 4]>(),
        key_id in any::<u32>(),
        ctr in any::<u64>(),
        ts in any::<u32>(),
        opus in proptest::collection::vec(any::<u8>(), 0..1500),
        flip in any::<prop::sample::Index>(),
        bit in 0u8..8,
    ) {
        let packet = voice_packet_seal(&key, &salt, key_id, ctr, ts, &opus);
        let (k, c, t, body) = voice_packet_open(&key, &salt, &packet).unwrap();
        prop_assert_eq!((k, c, t), (key_id, ctr, ts));
        prop_assert_eq!(body, opus);

        let mut tampered = packet.clone();
        let i = flip.index(tampered.len());
        tampered[i] ^= 1 << bit;
        prop_assert!(voice_packet_open(&key, &salt, &tampered).is_err());
    }

    /// A voice sender key wrapped for one recipient unwraps there, for that
    /// channel only.
    #[test]
    fn a_voice_key_wrap_round_trips_for_its_channel(
        sender in any::<[u8; 32]>(),
        recipient in any::<[u8; 32]>(),
        sender_key in any::<[u8; 32]>(),
        salt in any::<[u8; 4]>(),
        key_id in any::<u32>(),
        nonce in any::<[u8; 12]>(),
        channel in "[a-z0-9-]{1,40}",
    ) {
        let wrapped = voice_key_wrap_with_nonce(
            &sender, &device_dh_public(&recipient), &channel, &sender_key, &salt, key_id, &nonce,
        ).unwrap();
        let (k, s, id) =
            voice_key_unwrap(&recipient, &device_dh_public(&sender), &channel, &wrapped, &nonce).unwrap();
        prop_assert_eq!((k, s, id), (sender_key, salt, key_id));
        let elsewhere = format!("{channel}-other");
        prop_assert!(
            voice_key_unwrap(&recipient, &device_dh_public(&sender), &elsewhere, &wrapped, &nonce).is_err()
        );
    }

    /// Only a 32-byte challenge is ever signed.
    #[test]
    fn only_32_byte_challenges_are_signed(challenge in proptest::collection::vec(any::<u8>(), 0..80)) {
        prop_assert_eq!(auth_challenge_signing_bytes(&challenge).is_ok(), challenge.len() == 32);
    }

    /// A body opens to what was sealed, for its own conversation and message
    /// only, and any flipped bit makes it unreadable rather than wrong.
    #[test]
    fn a_v3_body_round_trips_and_is_bound_to_its_message(
        key in any::<[u8; 32]>(),
        nonce in any::<[u8; 12]>(),
        conv in "[a-z0-9-]{1,40}",
        mid in "[a-f0-9-]{36}",
        body in proptest::collection::vec(any::<u8>(), 0..512),
        flip in any::<prop::sample::Index>(),
        bit in 0u8..8,
    ) {
        let ct = dm_v3_body_seal(&key, &nonce, &conv, &mid, &body).unwrap();
        prop_assert_eq!(dm_v3_body_open(&key, &nonce, &conv, &mid, &ct).unwrap(), body);
        let other_mid = format!("{mid}x");
        prop_assert!(dm_v3_body_open(&key, &nonce, &conv, &other_mid, &ct).is_err());
        let mut tampered = ct.clone();
        let i = flip.index(tampered.len());
        tampered[i] ^= 1 << bit;
        prop_assert!(dm_v3_body_open(&key, &nonce, &conv, &mid, &tampered).is_err());
    }

    /// A slot opens to K under its own message key and under no other.
    #[test]
    fn a_v3_slot_opens_only_under_its_message_key(
        mk in any::<[u8; 32]>(),
        other in any::<[u8; 32]>(),
        k in any::<[u8; 32]>(),
    ) {
        prop_assume!(mk != other);
        let ct = dm_v3_slot_seal(&mk, &k).unwrap();
        prop_assert_eq!(ct.len(), 48);
        prop_assert_eq!(dm_v3_slot_open(&mk, &ct).unwrap(), k);
        prop_assert!(dm_v3_slot_open(&other, &ct).is_err());
    }

    /// The order slots arrive in never changes what the sender signed; the
    /// set does.
    #[test]
    fn v3_signing_bytes_depend_on_the_slot_set_not_its_order(
        ids in proptest::collection::btree_set("[a-f0-9]{32}", 2..6),
        rot in any::<prop::sample::Index>(),
    ) {
        let slots: Vec<DmSlot> = ids.iter().enumerate().map(|(i, id)| DmSlot {
            device_id: id.clone(),
            dh_pubkey_hex: "ab".repeat(32),
            message_index: i as u32,
            prev_count: 0,
            key_ct_hex: "cd".repeat(48),
        }).collect();
        let mut shuffled = slots.clone();
        shuffled.rotate_left(rot.index(slots.len()));
        let sb = |s: &[DmSlot]| dm_v3_signing_bytes("c", "m", "d", "00", "11", s);
        prop_assert_eq!(sb(&slots), sb(&shuffled));
        prop_assert_ne!(sb(&slots), sb(&slots[1..]));
    }

    /// A device record verifies through its chain; changing any signed field
    /// or the chain's master breaks it. A retirement and an idle policy
    /// verify for the master and for the record's signer, and for no one else.
    #[test]
    fn device_records_verify_through_their_chain(
        entropy in any::<[u8; 32]>(),
        sub_secret in any::<[u8; 32]>(),
        stranger_secret in any::<[u8; 32]>(),
        dh_secret in any::<[u8; 32]>(),
        device_id in "[a-f0-9]{32}",
        at in any::<u32>(),
        days in any::<u32>(),
    ) {
        prop_assume!(sub_secret != stranger_secret);
        let master = MasterIdentity::derive_from_entropy(&entropy).unwrap();
        let master_pub = master.public_key_hex();
        let subkey = DeviceSubkey::from_secret_bytes(&sub_secret, "d".into());
        let stranger = DeviceSubkey::from_secret_bytes(&stranger_secret, "s".into());
        let sub_pub = subkey.public_key_hex();
        let at = at as u64;

        let cert_sb = SubkeyCert::signing_bytes(&master_pub, &sub_pub, "d", at, None, &[]);
        let cert = SubkeyCert {
            master_pubkey: master_pub.clone(),
            subkey_pubkey: sub_pub.clone(),
            device_label: "d".into(),
            issued_at: at,
            not_after: None,
            fallback_hubs: vec![],
            signature: hex::encode(master.sign(&cert_sb).to_bytes()),
        };
        let dh_pub = hex::encode(device_dh_public(&dh_secret));
        let sb = DeviceKeyRecord::signing_bytes(&master_pub, &device_id, &sub_pub, &dh_pub, "d", at);
        let record = DeviceKeyRecord {
            master_pubkey: master_pub.clone(),
            device_id: device_id.clone(),
            signer_pubkey: sub_pub.clone(),
            dh_pubkey_hex: dh_pub.clone(),
            label: "d".into(),
            issued_at: at,
            signer_cert: cert,
            signature: hex::encode(subkey.sign(&sb).to_bytes()),
        };
        prop_assert!(record.verify().is_ok());
        let mut moved = record.clone();
        moved.issued_at += 1;
        prop_assert!(moved.verify().is_err());

        let retire_sb = DeviceKeyRetirement::signing_bytes(&master_pub, &device_id, at);
        let mut retire = DeviceKeyRetirement {
            master_pubkey: master_pub.clone(),
            device_id: device_id.clone(),
            retired_at: at,
            signer_pubkey: master_pub.clone(),
            signature: hex::encode(master.sign(&retire_sb).to_bytes()),
        };
        prop_assert!(retire.verify(None).is_ok());
        retire.signer_pubkey = sub_pub.clone();
        retire.signature = hex::encode(subkey.sign(&retire_sb).to_bytes());
        prop_assert!(retire.verify(Some(&record)).is_ok());
        retire.signer_pubkey = stranger.public_key_hex();
        retire.signature = hex::encode(stranger.sign(&retire_sb).to_bytes());
        prop_assert!(retire.verify(Some(&record)).is_err());

        let idle_sb = DeviceIdlePolicy::signing_bytes(&master_pub, &device_id, days, 1, at);
        let idle = DeviceIdlePolicy {
            master_pubkey: master_pub,
            device_id,
            max_idle_days: days,
            sequence: 1,
            issued_at: at,
            signer_pubkey: sub_pub,
            signature: hex::encode(subkey.sign(&idle_sb).to_bytes()),
        };
        prop_assert!(idle.verify(Some(&record)).is_ok());
        prop_assert!(idle.verify(None).is_err());
    }
}

//! Plan 03 (W6) Task 1: Conformance and security vectors for `labyrinth-protocol`.

use ed25519_dalek::Signer as _;
use labyrinth_protocol::{
    ProtocolError,
    epoch_chain::{
        EpochPublicHeader, MemberBinding, compute_epoch_head, compute_members_hash,
        verify_epoch_public_chain,
    },
    limits::HAWK_ENC_PUBKEY_LEN,
    receipt::{
        SequencerReceiptPayload, compute_archive_commitment, receipt_key_generation,
        sign_sequencer_receipt, verify_archived_item_commitment, verify_sequencer_receipt,
    },
    transcripts::{EPOCH_ATTEST_PREFIX, EPOCH_PREV_SIG_PREFIX, EPOCH_SELF_SIG_PREFIX},
    xeddsa::{xeddsa_public_from_secret, xeddsa_sign_with_z},
};
use p256::ecdsa::SigningKey;

#[test]
fn archive_commitment_is_blinded_hmac_sha256_and_detects_tampering() {
    let nonce_a = [0x42u8; 32];
    let nonce_b = [0x43u8; 32];
    let payload_ok = br#"{"$type":"blue.catbird.chat.message","text":"ok"}"#;
    let payload_no = br#"{"$type":"blue.catbird.chat.message","text":"no"}"#;

    let c1 = compute_archive_commitment(&nonce_a, payload_ok);
    let c2 = compute_archive_commitment(&nonce_a, payload_ok);
    assert_eq!(c1, c2);
    assert_ne!(c1, compute_archive_commitment(&nonce_b, payload_ok));
    assert_ne!(c1, compute_archive_commitment(&nonce_a, payload_no));

    let sk = SigningKey::from_slice(&[0x11u8; 32]).expect("valid P-256 scalar");
    let receipt = sign_sequencer_receipt(
        &sk,
        "did:web:ds.catbird.blue#mls-receipt-1",
        &SequencerReceiptPayload {
            sequencer_did: "did:web:ds.catbird.blue".to_string(),
            conversation_id: "11111111-1111-4111-8111-111111111111".to_string(),
            group_id: vec![0xaa; 32],
            epoch: 3,
            sender_device_did_url:
                "did:plc:ewvi7nxzyoun6zhxrhs64oiz#22222222-2222-4222-8222-222222222222".to_string(),
            entry_id: "33333333-3333-4333-8333-333333333333".to_string(),
            archive_commitment: c1,
            seq: 42,
            issued_at_ms: 1_793_462_400_000,
        },
    )
    .expect("receipt signs");

    verify_sequencer_receipt(sk.verifying_key(), "did:web:ds.catbird.blue", &receipt)
        .expect("did:web receipt verifies");
    verify_archived_item_commitment(&receipt, &nonce_a, payload_ok)
        .expect("matching nonce + payload verifies");

    // Gate 1 substitution attack: mutated payload or mutated nonce must fail with ReceiptCommitmentMismatch.
    assert_eq!(
        verify_archived_item_commitment(&receipt, &nonce_a, payload_no),
        Err(ProtocolError::ReceiptCommitmentMismatch)
    );
    assert_eq!(
        verify_archived_item_commitment(&receipt, &nonce_b, payload_ok),
        Err(ProtocolError::ReceiptCommitmentMismatch)
    );
}

#[test]
fn sequencer_receipt_supports_versioned_did_methods_and_rejects_wrong_authority_or_kid() {
    let sk = SigningKey::from_slice(&[0x22u8; 32]).expect("valid P-256 scalar");
    let other_sk = SigningKey::from_slice(&[0x33u8; 32]).expect("valid P-256 scalar");
    let commitment = compute_archive_commitment(&[0x99u8; 32], b"hello");

    let payload = SequencerReceiptPayload {
        sequencer_did: "did:plc:z72i7hdynmk6r22z27h6tvur".to_string(),
        conversation_id: "11111111-1111-4111-8111-111111111111".to_string(),
        group_id: vec![0xbb; 32],
        epoch: 7,
        sender_device_did_url:
            "did:plc:ewvi7nxzyoun6zhxrhs64oiz#22222222-2222-4222-8222-222222222222".to_string(),
        entry_id: "44444444-4444-4444-8444-444444444444".to_string(),
        archive_commitment: commitment,
        seq: 1,
        issued_at_ms: 1_793_462_401_234,
    };

    // Wrong kid fragment rejected on sign
    assert!(
        sign_sequencer_receipt(&sk, "did:plc:z72i7hdynmk6r22z27h6tvur#atproto", &payload).is_err()
    );

    let receipt = sign_sequencer_receipt(
        &sk,
        "did:plc:z72i7hdynmk6r22z27h6tvur#mls-receipt-1",
        &payload,
    )
    .expect("did:plc receipt signs");

    verify_sequencer_receipt(
        sk.verifying_key(),
        "did:plc:z72i7hdynmk6r22z27h6tvur",
        &receipt,
    )
    .expect("did:plc receipt verifies");

    let rotated = sign_sequencer_receipt(
        &other_sk,
        "did:plc:z72i7hdynmk6r22z27h6tvur#mls-receipt-2",
        &payload,
    )
    .expect("rotated receipt signs with its exact method");
    verify_sequencer_receipt(
        other_sk.verifying_key(),
        "did:plc:z72i7hdynmk6r22z27h6tvur",
        &rotated,
    )
    .expect("rotated receipt verifies");
    for invalid in [
        "did:plc:z72i7hdynmk6r22z27h6tvur#mls-receipt-0",
        "did:plc:z72i7hdynmk6r22z27h6tvur#mls-receipt-02",
        "did:web:evil.example#mls-receipt-2",
    ] {
        assert!(receipt_key_generation(&payload.sequencer_did, invalid).is_err());
    }

    // Wrong expected sequencer DID
    assert!(
        verify_sequencer_receipt(sk.verifying_key(), "did:web:evil.example", &receipt).is_err()
    );
    // Wrong key
    assert!(
        verify_sequencer_receipt(
            other_sk.verifying_key(),
            "did:plc:z72i7hdynmk6r22z27h6tvur",
            &receipt
        )
        .is_err()
    );
    // Tampered seq
    let mut tampered = receipt.clone();
    tampered.payload.seq = 2;
    assert!(
        verify_sequencer_receipt(
            sk.verifying_key(),
            "did:plc:z72i7hdynmk6r22z27h6tvur",
            &tampered
        )
        .is_err()
    );
}

#[test]
fn epoch_public_chain_verifies_members_hash_links_and_floor_seq() {
    let did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
    let transport_sk = ed25519_dalek::SigningKey::from_bytes(&[0x55u8; 32]);
    let transport_pk = transport_sk.verifying_key().to_bytes();

    let m0 = vec![MemberBinding {
        device_key_pub: [0x01; 32],
        epoch_storage_key_pub: vec![0xaa; HAWK_ENC_PUBKEY_LEN],
        is_virtual: false,
    }];
    let mh0 = compute_members_hash(&m0).expect("valid members_hash 0");

    let sig_sk0 = [0x10u8; 32];
    let sig_pk0 = xeddsa_public_from_secret(&sig_sk0);
    let auth_pk0 = [0x20u8; 32];
    let enc_pk0 = vec![0x30u8; HAWK_ENC_PUBKEY_LEN];
    let head0 = compute_epoch_head(0, &auth_pk0, &enc_pk0, &sig_pk0, &mh0, None, did);
    let self_sig0 = xeddsa_sign_with_z(
        &sig_sk0,
        &[EPOCH_SELF_SIG_PREFIX, head0.as_slice()].concat(),
        &[0x01u8; 64],
    );
    let attest_msg0 = [
        format!("{EPOCH_ATTEST_PREFIX}{did}:").as_bytes(),
        head0.as_slice(),
    ]
    .concat();
    let h0 = EpochPublicHeader {
        seq: 0,
        auth_pubkey: auth_pk0,
        encryption_pubkey: enc_pk0,
        signing_pubkey: sig_pk0,
        members_hash: mh0,
        prev_head: None,
        head: head0,
        self_sig: self_sig0,
        prev_sig: None,
        attestation_pubkey: transport_pk,
        attestation_sig: transport_sk.sign(&attest_msg0).to_bytes(),
    };

    let m1 = vec![
        MemberBinding {
            device_key_pub: [0x02; 32],
            epoch_storage_key_pub: vec![0xbb; HAWK_ENC_PUBKEY_LEN],
            is_virtual: true,
        },
        m0[0].clone(),
    ];
    let mh1 = compute_members_hash(&m1).expect("valid members_hash 1");
    // Order-independent canonical sorting
    let mh1_reversed =
        compute_members_hash(&[m1[1].clone(), m1[0].clone()]).expect("valid members_hash 1 rev");
    assert_eq!(mh1, mh1_reversed);

    let sig_sk1 = [0x11u8; 32];
    let sig_pk1 = xeddsa_public_from_secret(&sig_sk1);
    let auth_pk1 = [0x21u8; 32];
    let enc_pk1 = vec![0x31u8; HAWK_ENC_PUBKEY_LEN];
    let head1 = compute_epoch_head(1, &auth_pk1, &enc_pk1, &sig_pk1, &mh1, Some(&head0), did);
    let self_sig1 = xeddsa_sign_with_z(
        &sig_sk1,
        &[EPOCH_SELF_SIG_PREFIX, head1.as_slice()].concat(),
        &[0x02u8; 64],
    );
    let prev_sig1 = xeddsa_sign_with_z(
        &sig_sk0,
        &[EPOCH_PREV_SIG_PREFIX, head1.as_slice()].concat(),
        &[0x03u8; 64],
    );
    let attest_msg1 = [
        format!("{EPOCH_ATTEST_PREFIX}{did}:").as_bytes(),
        head1.as_slice(),
    ]
    .concat();
    let h1 = EpochPublicHeader {
        seq: 1,
        auth_pubkey: auth_pk1,
        encryption_pubkey: enc_pk1,
        signing_pubkey: sig_pk1,
        members_hash: mh1,
        prev_head: Some(head0),
        head: head1,
        self_sig: self_sig1,
        prev_sig: Some(prev_sig1),
        attestation_pubkey: transport_pk,
        attestation_sig: transport_sk.sign(&attest_msg1).to_bytes(),
    };

    let verified =
        verify_epoch_public_chain(did, &[h0.clone(), h1.clone()], 1).expect("chain verifies");
    assert_eq!(verified.latest.seq, 1);
    assert_eq!(verified.latest.members_hash, mh1);

    // L-F01 rollback check: floor_seq = 2 must reject a chain ending at seq = 1
    assert_eq!(
        verify_epoch_public_chain(did, &[h0.clone(), h1.clone()], 2),
        Err(ProtocolError::EpochRollback {
            latest_seq: 1,
            floor_seq: 2
        })
    );

    // Tampered members_hash must fail head verification
    let mut bad_mh = h1.clone();
    bad_mh.members_hash[0] ^= 0xff;
    assert!(verify_epoch_public_chain(did, &[h0.clone(), bad_mh], 1).is_err());

    // Virtual flag flip changes members_hash (Gate 2)
    let mut m1_flipped = m1.clone();
    m1_flipped[0].is_virtual = false;
    assert_ne!(compute_members_hash(&m1_flipped).unwrap(), mh1);

    // Post-purge restarted genesis at seq = 2 (no prev_head, no prev_sig) verifies
    // standalone and chains forward to seq = 3, while failing to link onto seq = 1.
    let sig_sk2 = [0x12u8; 32];
    let sig_pk2 = xeddsa_public_from_secret(&sig_sk2);
    let auth_pk2 = [0x22u8; 32];
    let enc_pk2 = vec![0x32u8; HAWK_ENC_PUBKEY_LEN];
    let head2 = compute_epoch_head(2, &auth_pk2, &enc_pk2, &sig_pk2, &mh0, None, did);
    let self_sig2 = xeddsa_sign_with_z(
        &sig_sk2,
        &[EPOCH_SELF_SIG_PREFIX, head2.as_slice()].concat(),
        &[0x04u8; 64],
    );
    let attest_msg2 = [
        format!("{EPOCH_ATTEST_PREFIX}{did}:").as_bytes(),
        head2.as_slice(),
    ]
    .concat();
    let h2 = EpochPublicHeader {
        seq: 2,
        auth_pubkey: auth_pk2,
        encryption_pubkey: enc_pk2,
        signing_pubkey: sig_pk2,
        members_hash: mh0,
        prev_head: None,
        head: head2,
        self_sig: self_sig2,
        prev_sig: None,
        attestation_pubkey: transport_pk,
        attestation_sig: transport_sk.sign(&attest_msg2).to_bytes(),
    };
    assert!(h2.is_genesis());
    let restarted = verify_epoch_public_chain(did, std::slice::from_ref(&h2), 2)
        .expect("restarted genesis verifies at floor_seq = 2");
    assert_eq!(restarted.first_seq, 2);
    assert_eq!(restarted.latest.seq, 2);
    // An unchained restarted genesis cannot appear as a successor in a chain.
    assert!(verify_epoch_public_chain(did, &[h0.clone(), h1.clone(), h2.clone()], 2).is_err());
    // Half-linked header (prev_head without prev_sig) is always rejected.
    let mut half_linked = h1.clone();
    half_linked.prev_sig = None;
    assert!(half_linked.verify(did, None).is_err());
}

#[test]
fn es256_comb_verifier_matches_reference_and_survives_cache_eviction() {
    use labyrinth_protocol::receipt::verify_sequencer_receipt_sec1;
    use p256::ecdsa::signature::Verifier as _;

    // Exercise >8 distinct P-256 keys to cover P256TableCache ring-buffer eviction,
    // both compressed (33B) and uncompressed (65B) SEC1 encodings, and adversarial mutations.
    for k in 1..=12u8 {
        let sk = SigningKey::from_slice(&[k; 32]).expect("valid P-256 scalar");
        let vk = sk.verifying_key();
        let sec1_comp = vk.to_sec1_point(true);
        let sec1_uncomp = vk.to_sec1_point(false);

        let payload = SequencerReceiptPayload {
            sequencer_did: "did:web:mls.catbird.blue".to_string(),
            conversation_id: "11111111-2222-4333-8444-555555555555".to_string(),
            group_id: vec![k; 32],
            epoch: u64::from(k),
            sender_device_did_url:
                "did:plc:ewvi7nxzyoun6zhxrhs64oiz#22222222-2222-4222-8222-222222222222".to_string(),
            entry_id: format!("00000000-0000-4000-8000-{k:012x}"),
            archive_commitment: [k.wrapping_mul(7); 32],
            seq: u64::from(k),
            issued_at_ms: 1_793_462_400_000 + i64::from(k),
        };
        let kid = format!("did:web:mls.catbird.blue#mls-receipt-{k}");
        let signed = sign_sequencer_receipt(&sk, &kid, &payload).expect("sign");

        // Reference p256::ecdsa::VerifyingKey::verify must agree with both entrypoints.
        let ref_sig = p256::ecdsa::Signature::from_slice(&signed.signature).unwrap();
        vk.verify(&payload.canonical_signing_bytes(&kid), &ref_sig)
            .expect("reference verifies");
        verify_sequencer_receipt(vk, "did:web:mls.catbird.blue", &signed)
            .expect("comb verify_sequencer_receipt");
        verify_sequencer_receipt_sec1(sec1_comp.as_bytes(), "did:web:mls.catbird.blue", &signed)
            .expect("comb compressed sec1");
        verify_sequencer_receipt_sec1(sec1_uncomp.as_bytes(), "did:web:mls.catbird.blue", &signed)
            .expect("comb uncompressed sec1");

        // Bit flips across r and s must fail identically.
        for pos in [0usize, 15, 31, 32, 47, 63] {
            let mut tampered = signed.clone();
            tampered.signature[pos] ^= 0x01;
            assert_eq!(
                verify_sequencer_receipt(vk, "did:web:mls.catbird.blue", &tampered),
                Err(ProtocolError::BadReceiptSignature),
                "key {k} byte {pos}"
            );
        }
        let mut zero_sig = signed.clone();
        zero_sig.signature = [0u8; 64];
        assert_eq!(
            verify_sequencer_receipt(vk, "did:web:mls.catbird.blue", &zero_sig),
            Err(ProtocolError::BadReceiptSignature)
        );
    }
}

#[test]
fn witness_epoch_signing_bytes_compatibility_fixture() {
    use labyrinth_protocol::{WITNESS_EPOCH_DOMAIN_V1, witness_epoch_signing_bytes};
    use sha2::{Digest as _, Sha256};

    assert_eq!(
        WITNESS_EPOCH_DOMAIN_V1,
        b"CATBIRD-LABYRINTH-WITNESS-EPOCH-V1\0"
    );

    let witness_did = "did:web:witness.catbird.blue";
    let account_did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
    let witness_sk = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);

    let cases = [
        (
            "genesis",
            EpochPublicHeader {
                seq: 0,
                auth_pubkey: [0x11u8; 32],
                encryption_pubkey: vec![0x22u8; HAWK_ENC_PUBKEY_LEN],
                signing_pubkey: [0x33u8; 32],
                members_hash: [0x44u8; 32],
                prev_head: None,
                head: [0x66u8; 32],
                self_sig: [0x77u8; 64],
                prev_sig: None,
                attestation_pubkey: [0x99u8; 32],
                attestation_sig: [0xaau8; 64],
            },
            1625usize,
            "936abe67626a68b70aa87394d856a5d3cc3d17efb0bf805b85473fae5a8cc50a",
        ),
        (
            "chained",
            EpochPublicHeader {
                seq: 7,
                auth_pubkey: [0x11u8; 32],
                encryption_pubkey: vec![0x22u8; HAWK_ENC_PUBKEY_LEN],
                signing_pubkey: [0x33u8; 32],
                members_hash: [0x44u8; 32],
                prev_head: Some([0x55u8; 32]),
                head: [0x66u8; 32],
                self_sig: [0x77u8; 64],
                prev_sig: Some([0x88u8; 64]),
                attestation_pubkey: [0x99u8; 32],
                attestation_sig: [0xaau8; 64],
            },
            1721usize,
            "d6a8a2f6a53103192200b81b6c25b72f105bb6d34ce994854bbd5158ed68fc33",
        ),
    ];

    for (label, header, expected_len, expected_sha256_hex) in cases {
        let actual = witness_epoch_signing_bytes(witness_did, account_did, &header);

        // Byte-for-byte reference construction matching pre-consolidation
        // `catbird-mls::labyrinth::decoupled` and `labyrinth-witness`.
        let canonical = header.canonical_bytes();
        let mut expected = Vec::new();
        expected.extend_from_slice(b"CATBIRD-LABYRINTH-WITNESS-EPOCH-V1\0");
        expected.extend_from_slice(&(witness_did.len() as u32).to_be_bytes());
        expected.extend_from_slice(witness_did.as_bytes());
        expected.extend_from_slice(&(account_did.len() as u32).to_be_bytes());
        expected.extend_from_slice(account_did.as_bytes());
        expected.extend_from_slice(&(canonical.len() as u32).to_be_bytes());
        expected.extend_from_slice(&canonical);

        assert_eq!(actual, expected, "{label} transcript bytes drifted");
        assert_eq!(
            actual.len(),
            expected_len,
            "{label} transcript length drifted"
        );

        let digest_hex = hex::encode(Sha256::digest(&actual));
        assert_eq!(
            digest_hex, expected_sha256_hex,
            "{label} transcript sha256 drifted"
        );

        let sig = witness_sk.sign(&actual);
        witness_sk
            .verifying_key()
            .verify_strict(&expected, &sig)
            .expect("witness Ed25519 signature must verify over legacy bytes");
    }
}

#[test]
fn witness_custodian_signing_bytes_compatibility_fixture() {
    use labyrinth_protocol::{
        RecoveryCustodianBinding, WITNESS_CUSTODIAN_DOMAIN_V1, witness_custodian_signing_bytes,
    };
    use sha2::{Digest as _, Sha256};

    assert_eq!(
        WITNESS_CUSTODIAN_DOMAIN_V1,
        b"CATBIRD-LABYRINTH-WITNESS-CUSTODIAN-V1\0"
    );

    let witness_did = "did:web:witness.catbird.blue";
    let witness_sk = ed25519_dalek::SigningKey::from_bytes(&[0x43u8; 32]);

    let cases = [
        (
            "initial",
            RecoveryCustodianBinding {
                account_did: "did:plc:ewvi7nxzyoun6zhxrhs64oiz".to_string(),
                custodian_did: "did:web:recovery.catbird.blue".to_string(),
                share_generation: 1,
                prev_custodian_did: None,
                epoch_number: 0,
                signer_device_id: "device-alpha".to_string(),
                signature: vec![0x33u8; 64],
            },
            284usize,
            "8ca8ee80d23f3b794faaeb2664daf438d0d0c0032dd9889897abac7e6d80bda0",
        ),
        (
            "rotated",
            RecoveryCustodianBinding {
                account_did: "did:plc:ewvi7nxzyoun6zhxrhs64oiz".to_string(),
                custodian_did: "did:web:recovery-v2.catbird.blue".to_string(),
                share_generation: 2,
                prev_custodian_did: Some("did:web:recovery.catbird.blue".to_string()),
                epoch_number: 4,
                signer_device_id: "device-beta".to_string(),
                signature: vec![0x44u8; 64],
            },
            319usize,
            "64a49475bc7adf5be2e77703e8b1587c22aa68e84d39bd3c2ade05723bf0e475",
        ),
    ];

    for (label, binding, expected_len, expected_sha256_hex) in cases {
        let actual = witness_custodian_signing_bytes(witness_did, &binding);

        // Byte-for-byte reference construction matching pre-consolidation
        // `catbird-mls::labyrinth::recovery_shares` and `labyrinth-witness`.
        let canonical = binding.canonical_signable_bytes();
        let mut expected = Vec::new();
        expected.extend_from_slice(b"CATBIRD-LABYRINTH-WITNESS-CUSTODIAN-V1\0");
        expected.extend_from_slice(&(witness_did.len() as u32).to_be_bytes());
        expected.extend_from_slice(witness_did.as_bytes());
        expected.extend_from_slice(&(canonical.len() as u32).to_be_bytes());
        expected.extend_from_slice(&canonical);
        expected.extend_from_slice(&(binding.signature.len() as u32).to_be_bytes());
        expected.extend_from_slice(&binding.signature);

        assert_eq!(actual, expected, "{label} transcript bytes drifted");
        assert_eq!(
            actual.len(),
            expected_len,
            "{label} transcript length drifted"
        );

        let digest_hex = hex::encode(Sha256::digest(&actual));
        assert_eq!(
            digest_hex, expected_sha256_hex,
            "{label} transcript sha256 drifted"
        );

        let sig = witness_sk.sign(&actual);
        witness_sk
            .verifying_key()
            .verify_strict(&expected, &sig)
            .expect("witness Ed25519 signature must verify over legacy bytes");
    }
}

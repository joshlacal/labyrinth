//! Phase-1 compatibility tests for the staged v1.0 crypto, legacy owner-message,
//! `LBYS` v4 client-state, and `space` feature-alias retirement plan (SPEC §3.1,
//! §7.1, §9.3).
//!
//! These tests lock down every reader, exported variant, and compatibility
//! boundary that remains active in Phase 1 so that Phase-2 runtime removals can
//! be evaluated and executed independently against the consumer matrix.

use labyrinth::aead::{self, Suite, gcm_extended};
use labyrinth::epoch::EpochSecret;
use labyrinth::mek::Mek;
use labyrinth::message::{
    OWNER_VERSION, OwnerContent, OwnerMessage, open_owner, open_owner_content, open_sender,
    owner_message_key, owner_message_key_versioned, seal_owner, seal_sender,
};
use labyrinth::otc::{Initiator, OneTimeCode, PAYLOAD_AAD, Responder};
use labyrinth::padding::pad;
use labyrinth::recovery_code::RecoveryCode;
use labyrinth::sign::{Ed25519Transport, TransportSigner as _};
use labyrinth::virtual_device::otc_payload::OtcPayload;
use labyrinth::virtual_device::passkey::{self, WRAP_AAD, WRAP_INFO};
use labyrinth::{Error, encoding};

/// Exported `Suite::GcmExtended` (`0x01`), `aead::gcm_extended`, and unpinned
/// `aead::decrypt` remain available in Phase 1 and interoperate with `0x02`.
#[test]
fn exported_v10_aead_variant_and_readers_remain_compatible() {
    assert_eq!(Suite::GcmExtended as u8, 0x01);
    assert_eq!(Suite::DndkGcm as u8, 0x02);
    assert_eq!(Suite::from_byte(0x01).unwrap(), Suite::GcmExtended);
    assert_eq!(Suite::from_byte(0x02).unwrap(), Suite::DndkGcm);
    assert_eq!(
        Suite::from_byte(0x00).unwrap_err(),
        Error::Unsupported(0x00)
    );
    assert_eq!(
        Suite::from_byte(0x03).unwrap_err(),
        Error::Unsupported(0x03)
    );

    let key = [0x42u8; 32];
    let aad = b"compat-aad";
    let pt = b"legacy-v10-payload";

    // High-level Suite::GcmExtended encrypt/decrypt + unpinned aead::decrypt.
    let v10_ct = aead::encrypt(Suite::GcmExtended, &key, aad, pt).unwrap();
    assert_eq!(v10_ct[0], 0x01);
    assert_eq!(aead::decrypt(&key, aad, &v10_ct).unwrap(), pt);
    assert_eq!(
        aead::decrypt_suite(Suite::GcmExtended, &key, aad, &v10_ct).unwrap(),
        pt
    );

    // Direct aead::gcm_extended primitive matches the framed 0x01 ciphertext.
    let nonce: [u8; gcm_extended::NONCE_LEN] =
        v10_ct[1..1 + gcm_extended::NONCE_LEN].try_into().unwrap();
    let raw_ct = &v10_ct[1 + gcm_extended::NONCE_LEN..];
    assert_eq!(
        gcm_extended::decrypt_with_nonce(&key, &nonce, aad, raw_ct).unwrap(),
        pt
    );

    // Pinned v1.1 reader rejects both a genuine v1.0 ciphertext and an
    // altered-header DNDK-GCM ciphertext with Error::Unsupported(0x01).
    assert_eq!(
        aead::decrypt_suite(Suite::DndkGcm, &key, aad, &v10_ct),
        Err(Error::Unsupported(0x01))
    );

    let mut altered_v11_ct = aead::encrypt(Suite::DndkGcm, &key, aad, pt).unwrap();
    assert_eq!(altered_v11_ct[0], 0x02);
    altered_v11_ct[0] = 0x01;
    assert_eq!(
        aead::decrypt_suite(Suite::DndkGcm, &key, aad, &altered_v11_ct),
        Err(Error::Unsupported(0x01))
    );
}

/// Prior stored owner messages (versions 0, 2, 3, 4) sealed under either
/// `Suite::GcmExtended` (`0x01`) or `Suite::DndkGcm` (`0x02`) remain readable
/// in Phase 1, while `OWNER_VERSION = 5` pins `Suite::DndkGcm`.
#[test]
fn legacy_owner_message_readers_and_v5_suite_pin_coexist() {
    let root = [0x11u8; 32];
    let thread_id = "thread-compat-01";
    let legacy_aad = format!("message_thread_{thread_id}");

    // v3 helper remains exported and agrees with versioned KDF.
    assert_eq!(
        *owner_message_key(&root, 7, thread_id),
        *owner_message_key_versioned(3, &root, 7, thread_id).unwrap()
    );

    for invalid_version in [1u8, 6, 255] {
        assert_eq!(
            owner_message_key_versioned(invalid_version, &root, 7, thread_id).unwrap_err(),
            Error::Unsupported(invalid_version)
        );
    }

    for version in [0u8, 2, 3, 4] {
        let key = owner_message_key_versioned(version, &root, 7, thread_id).unwrap();
        for suite in [Suite::GcmExtended, Suite::DndkGcm] {
            let ct =
                aead::encrypt(suite, &key, legacy_aad.as_bytes(), &pad(b"prior-record")).unwrap();
            let msg = OwnerMessage {
                thread_id: thread_id.to_owned(),
                message_id: format!("m-{version}-{}", suite as u8),
                seq: None,
                timestamp: 1_700_000_000_000,
                epoch_seq: 7,
                version,
                encrypted: ct,
                sequencer_receipt: None,
            };
            assert_eq!(open_owner(&root, &msg).unwrap(), b"prior-record");
            assert_eq!(
                open_owner_content(&root, &msg).unwrap(),
                OwnerContent::Frame(b"prior-record".to_vec())
            );
        }
    }

    // Current writer emits version 5 under Suite::DndkGcm (0x02).
    let v5 = seal_owner(&root, 7, thread_id, "m-v5", 1_700_000_000_001, b"current").unwrap();
    assert_eq!(v5.version, OWNER_VERSION);
    assert_eq!(v5.encrypted[0], Suite::DndkGcm as u8);
    assert_eq!(open_owner(&root, &v5).unwrap(), b"current");

    // v5 rejects altered-header 0x01 ciphertexts before decryption.
    let mut v5_altered = v5.clone();
    v5_altered.encrypted[0] = Suite::GcmExtended as u8;
    assert_eq!(
        open_owner(&root, &v5_altered),
        Err(Error::Unsupported(0x01))
    );
}

/// Public v1.1-pinned readers (sender messages, OTC payloads, and passkey
/// wraps) reject genuine `Suite::GcmExtended` (`0x01`) payloads with
/// `Error::Unsupported(0x01)` even when sealed under the exact right key/AAD.
#[test]
fn v11_pinned_public_readers_reject_genuine_v10_payloads() {
    // 1. Sender message (open_sender)
    let transport = Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[0x99u8; 32]));
    let mek = Mek::generate(&[[0x22; 32]]).unwrap();
    let sealed = seal_sender(&mek, "t-pin", "m-pin", 42, b"hello", &transport).unwrap();
    assert_eq!(open_sender(&sealed, "t-pin", &mek).unwrap(), b"hello");

    let mut altered_ct = sealed.signed_enc_message[64..].to_vec();
    altered_ct[0] = Suite::GcmExtended as u8;
    let sig = transport.sign_transport(
        &[
            b"minos.unstructured_signature.message:".as_slice(),
            &altered_ct,
        ]
        .concat(),
    );
    let mut sender_downgraded = sealed.clone();
    sender_downgraded.signed_enc_message = [sig.as_slice(), &altered_ct].concat();
    assert_eq!(
        open_sender(&sender_downgraded, "t-pin", &mek),
        Err(Error::Unsupported(0x01))
    );

    // 2. OTC payload (OtcPayload::open) with a genuine 0x01 ciphertext
    let epoch = EpochSecret::from_parts(3, "000000000003", [0x33u8; 32]);
    let payload = OtcPayload::create(&epoch);
    let otc = OneTimeCode::parse("112233").unwrap();
    let (init, msg) = Initiator::start(&otc, "did:plc:compat").unwrap();
    let mut resp = Responder::new(otc, "did:plc:compat");
    let (rmsg, session_key) = resp.respond(&msg).unwrap();
    assert_eq!(init.finish(&rmsg).unwrap(), session_key);
    let genuine_v10_otc = aead::encrypt(
        Suite::GcmExtended,
        session_key.as_bytes(),
        PAYLOAD_AAD,
        &payload.to_bytes().unwrap(),
    )
    .unwrap();
    assert_eq!(
        OtcPayload::open(&session_key, &genuine_v10_otc).err(),
        Some(Error::Unsupported(0x01))
    );

    // 3. Passkey PRF wrap (passkey::unwrap_code) with a genuine 0x01 ciphertext
    let prf = [0x55u8; 32];
    let code = RecoveryCode::generate().unwrap();
    let wrap_key = encoding::kdf32(&prf, Some(&encoding::minos_salt()), WRAP_INFO);
    let genuine_v10_wrap = aead::encrypt(
        Suite::GcmExtended,
        &wrap_key,
        WRAP_AAD,
        code.as_str().as_bytes(),
    )
    .unwrap();
    assert_eq!(
        passkey::unwrap_code(&prf, &genuine_v10_wrap),
        Err(Error::Unsupported(0x01))
    );
}

/// The `space` Cargo feature alias remains enabled by default in Phase 1 so
/// downstream wrappers (such as `catbird-mls-web`) continue building unchanged
/// until Phase 2 removes the alias.
#[cfg(feature = "space")]
#[test]
fn space_feature_alias_compiles_in_phase_one() {
    const {
        assert!(cfg!(feature = "space"));
    }
}

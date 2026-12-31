//! Every record the crate emits validates against its lexicon JSON and
//! round-trips losslessly to the protocol structs (SPEC §9).

#[path = "support/lexicon.rs"]
mod lexicon;

use std::path::Path;

use labyrinth::device::DeviceSecrets;
use labyrinth::epoch::{EpochKeys, open_genesis, open_next, space_epoch_id};
use labyrinth::mailbox::EpochPublic;
use labyrinth::mek::{self, Mek};
use labyrinth::message::{seal_owner, seal_sender};
use labyrinth::records::mailbox::PasskeyWrap;
use labyrinth::records::{
    AuthorRedaction, Batch, ChannelKeyringRecord, CircleOwnerStateRecord, Device, Epoch,
    EpochMember, EraLinkRecord, MailboxKeysRecord, MekDistribution, OwnerBatch, ReadStateRecord,
    VirtualDevice, datetime_from_ms, nsid,
};
use labyrinth::recovery_code::{CodeVersion, RecoveryCode};
use labyrinth::recovery_share::RecoveryShare;
use labyrinth::sign::Ed25519Transport;
use labyrinth::virtual_device::{self, Mechanism, passkey};
use lexicon::Lexicons;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const DID: &str = "did:plc:recordtest";
const THREAD: &str = "conv-3f2a";

fn lexicons() -> Lexicons {
    Lexicons::load_partridge()
}

fn transport(n: u8) -> Ed25519Transport {
    Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[n; 32]))
}

/// Serialize, validate against the lexicon, and parse back unchanged.
fn check<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(
    lex: &Lexicons,
    collection: &str,
    rec: &T,
) -> Value {
    let v = serde_json::to_value(rec).unwrap();
    lex.validate_record(collection, &v)
        .unwrap_or_else(|e| panic!("{collection}: {e}\n{v:#}"));
    let back: T = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(&back, rec, "{collection} JSON round trip");
    v
}

#[test]
fn lexicons_are_well_formed() {
    let lex = lexicons();
    let count = lex.docs().count();
    assert!(
        matches!(count, 31 | 35),
        "expected 31 (v1 pinned) or 35 (Wave 0 v2) Partridge lexicons, got {count}"
    );
    for (id, doc) in lex.docs() {
        let main = &doc["defs"]["main"];
        if let Some(t @ ("query" | "procedure")) = main["type"].as_str() {
            assert!(
                main["description"].as_str().is_some_and(|d| !d.is_empty())
                    || doc["description"].as_str().is_some_and(|d| !d.is_empty()),
                "{id}"
            );
            assert!(main["output"]["encoding"].is_string(), "{id} output");
            if t == "procedure" {
                assert_eq!(main["input"]["encoding"], json!("application/json"), "{id}");
            }
        }
    }
    fn walk(v: &Value, cur: &str, ids: &[String]) {
        match v {
            Value::Object(o) => {
                if let Some(d) = o.get("description") {
                    assert!(
                        !d.as_str().unwrap().is_empty(),
                        "empty description in {cur}"
                    );
                }
                if let Some(Value::String(r)) = o.get("ref") {
                    let (n, _) = Lexicons::resolve(cur, r);
                    assert!(ids.contains(&n), "dangling ref {r} in {cur}");
                }
                o.values().for_each(|x| walk(x, cur, ids));
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, cur, ids)),
            _ => {}
        }
    }
    let ids: Vec<String> = lex.docs().map(|(k, _)| k.clone()).collect();
    for (id, doc) in lex.docs() {
        walk(doc, id, &ids);
    }
}

#[test]
fn mailbox_records_round_trip() {
    let lex = lexicons();
    let t = transport(1);
    let a = DeviceSecrets::generate().unwrap();
    let b = DeviceSecrets::generate().unwrap();
    let ts = datetime_from_ms(1_791_181_727_123);

    // Devices, physical and (below) virtual, incl. revokedAt.
    let mut dev = Device::from_public(a.public(), ts.clone());
    check(&lex, nsid::DEVICE, &dev);
    assert_eq!(&dev.to_public().unwrap(), a.public());
    dev.revoked_at = Some(ts.clone());
    check(&lex, nsid::DEVICE, &dev);

    // Epoch 0 and epoch 1 with entropy-bearing members.
    let (p0, n0) = open_genesis(DID, &a, &t).unwrap();
    let e0 = p0.assign_id(space_epoch_id(0));
    let ep0 = Epoch::from_record(&n0.record, ts.clone());
    check(&lex, nsid::EPOCH, &ep0);
    assert_eq!(ep0.to_record().unwrap(), n0.record);
    let mut members0 = n0.members.clone();
    members0.push(labyrinth::epoch::add_device_mac(&e0, b.public()).unwrap());
    let (_, n1) = open_next(
        DID,
        &e0,
        &n0.record.public,
        &members0,
        &[b.public().clone()],
        &a,
        &t,
    )
    .unwrap();
    let ep1 = Epoch::from_record(&n1.record, ts.clone());
    check(&lex, nsid::EPOCH, &ep1);
    assert_eq!(ep1.to_record().unwrap(), n1.record);
    for m in members0.iter().chain(&n1.members) {
        let r = EpochMember::from_record(m, ts.clone());
        check(&lex, nsid::EPOCH_MEMBER, &r);
        assert_eq!(&r.to_record().unwrap(), m);
    }
    assert!(n1.members.iter().all(|m| m.encrypted_entropy.is_some()));

    // Virtual devices (V3 erasable recovery share), with and without passkey wrap + rpId.
    let code = RecoveryCode::generate().unwrap();
    assert_eq!(code.version(), CodeVersion::V3);
    let share = RecoveryShare::generate().unwrap();
    let (vrec_plain, _) = virtual_device::create_with_share(
        DID,
        &code,
        Some(&share),
        &a,
        &e0,
        Mechanism::Code,
        Some(&ts),
        None,
    )
    .unwrap();
    let r_plain = VirtualDevice::from_bundle(&vrec_plain, None, ts.clone());
    check(&lex, nsid::VIRTUAL_DEVICE, &r_plain);
    assert_eq!(
        r_plain.format_version,
        virtual_device::RECORD_FORMAT_VERSION
    );
    let (back_plain, back_plain_pk) = r_plain.to_bundle().unwrap();
    assert_eq!(back_plain, vrec_plain);
    assert!(back_plain_pk.is_none());
    assert_eq!(r_plain.rkey(), hex::encode(vrec_plain.vdevice_id));

    let (vrec, _) = virtual_device::create_with_share(
        DID,
        &code,
        Some(&share),
        &a,
        &e0,
        Mechanism::Passkey,
        Some(&ts),
        Some("passkey.catbird.blue"),
    )
    .unwrap();
    let wrap = PasskeyWrap {
        wrapped_code: passkey::wrap_code(&[4u8; 32], &code).unwrap(),
        credential_id: vec![7u8; 64],
        rp_id: Some("passkey.catbird.blue".into()),
    };
    let r = VirtualDevice::from_bundle(&vrec, Some(&wrap), ts.clone());
    let v_json = check(&lex, nsid::VIRTUAL_DEVICE, &r);
    assert_eq!(v_json["rpId"], json!("passkey.catbird.blue"));
    assert_eq!(r.format_version, virtual_device::RECORD_FORMAT_VERSION);
    let (back, back_pk) = r.to_bundle().unwrap();
    assert_eq!(back, vrec);
    assert_eq!(back_pk.as_ref(), Some(&wrap));
    assert_eq!(r.rkey(), hex::encode(vrec.vdevice_id));
    let mut old_format = VirtualDevice::from_bundle(&vrec, Some(&wrap), ts.clone());
    old_format.format_version = 1;
    assert_eq!(
        old_format.to_bundle().unwrap_err(),
        labyrinth::Error::Unsupported(1)
    );
    let vdev = Device::from_public(&vrec.public, ts.clone());
    check(&lex, nsid::DEVICE, &vdev);
    assert_eq!(vdev.to_public().unwrap(), vrec.public);

    // Hybrid PQ OTC session record (`I16`, Gate 3).
    let otc = labyrinth::records::OtcSession {
        type_: nsid::OTC_SESSION.to_owned(),
        session_id: "otc-test-1".to_owned(),
        initiator_device_key_pubkey: labyrinth::records::Bytes::from_slice(&[0x11; 32]),
        ya: labyrinth::records::Bytes::from_slice(&[0x22; 32]),
        ek_otc: labyrinth::records::Bytes(vec![0x33; 1184]),
        yb: Some(labyrinth::records::Bytes::from_slice(&[0x44; 32])),
        kem_ct: Some(labyrinth::records::Bytes(vec![0x55; 1088])),
        sealed_payload: Some(labyrinth::records::Bytes(vec![0x66; 128])),
        expires_at: ts.clone(),
        created_at: ts.clone(),
    };
    check(&lex, nsid::OTC_SESSION, &otc);

    // Ciphertext-only Space attachment manifest (`Gate 5`).
    let meta = labyrinth::attachment::AttachmentCiphertextMeta::from_ciphertext(
        b"encrypted-blob-bytes",
        Some("image/png".into()),
    )
    .unwrap();
    let manifest =
        labyrinth::records::AttachmentManifest::from_meta("bafkreitestcid", &meta, ts.clone());
    check(&lex, nsid::ATTACHMENT_MANIFEST, &manifest);

    // Owner batch of 256 messages.
    let msgs: Vec<_> = (0..256u64)
        .map(|i| seal_owner(e0.root(), 0, THREAD, &format!("m{i}"), i, b"frame").unwrap())
        .collect();
    let ob = OwnerBatch::from_messages(&msgs, ts.clone()).unwrap();
    check(&lex, nsid::OWNER_BATCH, &ob);
    assert_eq!(ob.to_messages().unwrap(), msgs);

    // Public mailbox keys.
    let mk = MailboxKeysRecord::from_public(&n1.record.public, Some("space"), ts);
    check(&lex, nsid::MAILBOX_KEYS, &mk);
    assert_eq!(mk.to_public().unwrap(), n1.record.public);
}

struct M {
    did: String,
    keys: labyrinth::mailbox::MailboxKeys,
    epoch: EpochPublic,
}

fn member(name: &str, n: u8) -> M {
    let did = format!("did:plc:{name}");
    let keys = labyrinth::mailbox::MailboxKeys::derive(&[n; 32], 0);
    let epoch = EpochPublic::sign(&did, 0, &keys, [n; 32], None, None, &transport(n)).unwrap();
    M { did, keys, epoch }
}

#[test]
fn thread_records_round_trip() {
    let lex = lexicons();
    let ts = datetime_from_ms(5);
    let (a, b) = (member("alice", 1), member("bob", 2));
    let roster = vec![
        (a.did.clone(), a.epoch.clone()),
        (b.did.clone(), b.epoch.clone()),
    ];
    let heads = [a.epoch.head, b.epoch.head];

    let mut m1 = Mek::generate(&heads).unwrap();
    let r1 =
        mek::distribute_labyrinth(THREAD, &mut m1, &a.did, &a.epoch, &a.keys, &roster).unwrap();
    let rec = MekDistribution::from_record(&r1, Some(&a.epoch), ts.clone()).unwrap();
    let v = check(&lex, nsid::MEK, &rec);
    assert_eq!(
        v["sender"]["$type"],
        json!("blue.catbird.partridge.mek#partridgeSender")
    );
    assert_eq!(
        rec.to_record().unwrap(),
        (r1.clone(), Some(a.epoch.clone()))
    );
    assert!(MekDistribution::from_record(&r1, None, ts.clone()).is_err());
    assert!(MekDistribution::from_record(&r1, Some(&b.epoch), ts.clone()).is_err());

    let mut m2 = Mek::generate(&heads).unwrap();
    let r2 = mek::distribute_transport(THREAD, &mut m2, &transport(9), &roster).unwrap();
    let rec2 = MekDistribution::from_record(&r2, None, ts.clone()).unwrap();
    let v = check(&lex, nsid::MEK, &rec2);
    assert_eq!(
        v["sender"]["$type"],
        json!("blue.catbird.partridge.mek#transportSender")
    );
    assert_eq!(rec2.to_record().unwrap(), (r2, None));

    let sealed: Vec<_> = (0..256u64)
        .map(|i| seal_sender(&m1, THREAD, &format!("m{i}"), i, b"hello", &transport(1)).unwrap())
        .collect();
    let batch = Batch::from_messages(THREAD, &sealed, ts.clone()).unwrap();
    check(&lex, nsid::BATCH, &batch);
    assert_eq!(batch.to_messages().unwrap(), sealed);
    assert!(Batch::from_messages(THREAD, &[], ts.clone()).is_err());
    let too_many = vec![sealed[0].clone(); 257];
    assert!(Batch::from_messages(THREAD, &too_many, ts).is_err());
}

/// Positive controls: the validator catches what it claims to.
#[test]
fn validator_rejects_bad_records() {
    let lex = lexicons();
    let a = DeviceSecrets::generate().unwrap();
    let good = serde_json::to_value(Device::from_public(a.public(), datetime_from_ms(0))).unwrap();
    lex.validate_record(nsid::DEVICE, &good).unwrap();

    let mutate = |f: &dyn Fn(&mut Value)| {
        let mut v = good.clone();
        f(&mut v);
        lex.validate_record(nsid::DEVICE, &v)
    };
    assert!(
        mutate(&|v| {
            v.as_object_mut().unwrap().remove("virtual");
        })
        .is_err()
    );
    assert!(mutate(&|v| v["$type"] = json!(nsid::EPOCH)).is_err());
    assert!(mutate(&|v| v["extra"] = json!(1)).is_err());
    assert!(mutate(&|v| v["virtual"] = json!("no")).is_err());
    assert!(mutate(&|v| v["createdAt"] = json!("yesterday")).is_err());
    // 33-byte key, padded base64, raw string instead of $bytes.
    assert!(mutate(&|v| v["deviceKeyPubkey"] = json!({"$bytes": "A".repeat(44)})).is_err());
    assert!(
        mutate(&|v| v["deviceKeyPubkey"] = json!({"$bytes": format!("{}=", "A".repeat(43))}))
            .is_err()
    );
    assert!(mutate(&|v| v["deviceKeyPubkey"] = json!("AAAA")).is_err());
    // A union member with a $type outside the closed union.
    let ts = datetime_from_ms(0);
    let m = member("alice", 1);
    let mut k = Mek::generate(&[m.epoch.head]).unwrap();
    let r = mek::distribute_labyrinth(
        THREAD,
        &mut k,
        &m.did,
        &m.epoch,
        &m.keys,
        &[(m.did.clone(), m.epoch.clone())],
    )
    .unwrap();
    let mut v = serde_json::to_value(MekDistribution::from_record(&r, Some(&m.epoch), ts).unwrap())
        .unwrap();
    lex.validate_record(nsid::MEK, &v).unwrap();
    v["sender"]["$type"] = json!("blue.catbird.partridge.mek#other");
    assert!(lex.validate_record(nsid::MEK, &v).is_err());
    // Integer bounds: canonical PetrelCatbird allows ownerMessage.version 0..=6.
    let ob = OwnerBatch::from_messages(
        &[seal_owner(&[1u8; 32], 0, THREAD, "m", 1, b"x").unwrap()],
        datetime_from_ms(0),
    )
    .unwrap();
    let mut v = serde_json::to_value(ob).unwrap();
    lex.validate_record(nsid::OWNER_BATCH, &v).unwrap();
    v["items"][0]["version"] = json!(6);
    lex.validate_record(nsid::OWNER_BATCH, &v).unwrap();
    v["items"][0]["version"] = json!(7);
    assert!(lex.validate_record(nsid::OWNER_BATCH, &v).is_err());
    // Epoch Hard Shred compaction bounds match canonical PetrelCatbird:
    // compactedKeyTable maxLength = 524288, compactedKeyTableCid maxLength = 256.
    {
        use base64::Engine as _;
        let (p0, n0) = open_genesis(DID, &a, &transport(1)).unwrap();
        let _ = p0;
        let base_epoch =
            serde_json::to_value(Epoch::from_record(&n0.record, datetime_from_ms(0))).unwrap();

        let mut at_max_table = base_epoch.clone();
        at_max_table["compactionCut"] = json!(true);
        at_max_table["compactedKeyTable"] = json!({
            "$bytes": base64::engine::general_purpose::STANDARD_NO_PAD.encode(vec![0u8; 524_288])
        });
        lex.validate_record(nsid::EPOCH, &at_max_table).unwrap();

        let mut over_max_table = base_epoch.clone();
        over_max_table["compactionCut"] = json!(true);
        over_max_table["compactedKeyTable"] = json!({
            "$bytes": base64::engine::general_purpose::STANDARD_NO_PAD.encode(vec![0u8; 524_289])
        });
        assert!(lex.validate_record(nsid::EPOCH, &over_max_table).is_err());

        let mut at_max_cid = base_epoch.clone();
        at_max_cid["compactionCut"] = json!(true);
        at_max_cid["compactedKeyTableCid"] = json!("a".repeat(256));
        lex.validate_record(nsid::EPOCH, &at_max_cid).unwrap();

        let mut over_max_cid = base_epoch;
        over_max_cid["compactionCut"] = json!(true);
        over_max_cid["compactedKeyTableCid"] = json!("a".repeat(257));
        assert!(lex.validate_record(nsid::EPOCH, &over_max_cid).is_err());
    }
    // epochNumber is bounded at 2^40, in the lexicon and in the records layer.
    v["items"][0]["version"] = json!(3);
    v["items"][0]["epochNumber"] = json!(labyrinth::records::MAX_EPOCH_NUMBER);
    lex.validate_record(nsid::OWNER_BATCH, &v).unwrap();
    for n in [labyrinth::records::MAX_EPOCH_NUMBER + 1, u64::MAX] {
        v["items"][0]["epochNumber"] = json!(n);
        assert!(lex.validate_record(nsid::OWNER_BATCH, &v).is_err());
        let ob: OwnerBatch = serde_json::from_value(v.clone()).unwrap();
        assert!(ob.to_messages().is_err());
    }
    let mut em = serde_json::to_value(EpochMember::from_record(
        &labyrinth::epoch::add_device_mac(
            &labyrinth::epoch::PendingEpoch::new(1, [1; 32]),
            a.public(),
        )
        .unwrap(),
        datetime_from_ms(0),
    ))
    .unwrap();
    lex.validate_record(nsid::EPOCH_MEMBER, &em).unwrap();
    em["epochNumber"] = json!(u64::MAX);
    assert!(lex.validate_record(nsid::EPOCH_MEMBER, &em).is_err());
    let rec: EpochMember = serde_json::from_value(em).unwrap();
    assert!(rec.to_record().is_err());
    let mut pubdef = labyrinth::records::EpochPublicDef::from_public(&m.epoch);
    pubdef.epoch_number = u64::MAX;
    assert!(pubdef.to_public().is_err());
}

/// The gap-closing record fields ([CB-36] chat binding, [CB-38] redaction,
/// [CB-37] owner v5, [CB-39] lastUsedAt) validate and round-trip.
#[test]
fn gap_fields_validate() {
    use labyrinth::deletion::{Redaction, StoredRedaction};
    use labyrinth::device::ChatBinding;
    use labyrinth::records::{BatchEntry, RedactionDef};
    let lex = lexicons();
    let ts = datetime_from_ms(9);
    let d = DeviceSecrets::generate().unwrap();
    let binding = ChatBinding::sign(DID, &d.public().device_key_pub, &transport(3));
    let bound = Device::bound(d.public(), &binding, ts.clone());
    check(&lex, nsid::DEVICE, &bound);
    assert_eq!(bound.chat_binding().unwrap(), Some(binding));

    let t = transport(4);
    let mek = Mek::generate(&[[1u8; 32]]).unwrap();
    let sealed = seal_sender(&mek, THREAD, "m1", 7, b"hi", &t).unwrap();
    let mut batch = Batch::from_messages(THREAD, &[sealed], ts.clone()).unwrap();
    let mut r = Redaction::sign(DID, THREAD, "m1", &t);
    r.redacted_at = Some(ts.clone());
    batch.items[0].signed_enc_message.0.clear();
    batch.items[0].redaction = Some(RedactionDef::from_redaction(&r));
    check(&lex, nsid::BATCH, &batch);
    assert_eq!(
        batch.entries().unwrap(),
        vec![BatchEntry::Redacted {
            message_id: "m1".into(),
            timestamp: 7,
            redaction: StoredRedaction::Author(r.clone()),
        }]
    );
    assert!(batch.to_messages().is_err());
    // A bare server removal carries neither key nor signature.
    let bare = RedactionDef {
        transport_pubkey: None,
        sig: None,
        redacted_at: Some(ts.clone()),
    };
    batch.items[0].redaction = Some(bare.clone());
    check(&lex, nsid::BATCH, &batch);
    assert!(matches!(
        &batch.entries().unwrap()[0],
        BatchEntry::Redacted {
            redaction: StoredRedaction::Unsigned { .. },
            ..
        }
    ));
    // The retired sequencer-DS variant (G16: `by` + `reason`) does not parse.
    let retired = json!({"redactedAt": ts, "by": "did:web:ds.example", "reason": "accountDeleted"});
    assert!(serde_json::from_value::<RedactionDef>(retired).is_err());
    // A key without a signature, or a signature without a key, is malformed.
    let mut half = bare;
    half.sig = Some(labyrinth::records::Bytes(vec![0; 64]));
    batch.items[0].redaction = Some(half);
    assert!(batch.entries().is_err());
    let mut unsigned_key = RedactionDef::from_redaction(&r);
    unsigned_key.sig = None;
    batch.items[0].redaction = Some(unsigned_key);
    assert!(batch.entries().is_err());

    let ob = OwnerBatch::from_messages(
        &[labyrinth::message::seal_owner_tombstone(&[1u8; 32], 0, THREAD, "m1", 7, None).unwrap()],
        ts.clone(),
    )
    .unwrap();
    assert_eq!(ob.items[0].version, 5);
    check(&lex, nsid::OWNER_BATCH, &ob);

    let a = DeviceSecrets::generate().unwrap();
    let (p0, _) = open_genesis(DID, &a, &transport(1)).unwrap();
    let e0 = p0.assign_id(space_epoch_id(0));
    let code = RecoveryCode::generate_v2().unwrap();
    let (vrec, _) =
        virtual_device::create_at(DID, &code, &a, &e0, Mechanism::Keychain, &ts).unwrap();
    let mut vd = VirtualDevice::from_bundle(&vrec, None, ts.clone());
    vd.last_used_at = Some(datetime_from_ms(10));
    check(&lex, nsid::VIRTUAL_DEVICE, &vd);

    let read_state = ReadStateRecord::new(vec![0xaa; 64], 0, ts.clone()).unwrap();
    check(&lex, nsid::READ_STATE, &read_state);
    assert!(ReadStateRecord::new(vec![], 0, ts.clone()).is_err());
    assert!(ReadStateRecord::new(vec![0xaa; 16_385], 0, ts.clone()).is_err());
    assert!(
        ReadStateRecord::new(
            vec![0xaa; 32],
            labyrinth::records::MAX_EPOCH_NUMBER + 1,
            ts.clone()
        )
        .is_err()
    );

    let circle_state = CircleOwnerStateRecord::new(vec![0xbb; 128], 0, ts.clone()).unwrap();
    check(&lex, nsid::CIRCLE_OWNER_STATE, &circle_state);
    assert!(CircleOwnerStateRecord::new(vec![], 0, ts.clone()).is_err());
    assert!(CircleOwnerStateRecord::new(vec![0xbb; 262_145], 0, ts.clone()).is_err());
    assert!(
        CircleOwnerStateRecord::new(
            vec![0xbb; 32],
            labyrinth::records::MAX_EPOCH_NUMBER + 1,
            ts.clone()
        )
        .is_err()
    );

    let ar = AuthorRedaction::new(THREAD, "m1", &r, ts.clone());
    check(&lex, nsid::AUTHOR_REDACTION, &ar);

    // Partridge v2 records (`channelKeyring` and `eraLink`) validate against Wave 0 lexicons
    // when present in the sibling `PetrelCatbird` checkout.
    let v2_cid = "11111111-2222-4333-8444-555555555555";
    let keyring =
        ChannelKeyringRecord::new(v2_cid, 0, 0, 1, vec![0xcc; 128], 0, ts.clone()).unwrap();
    assert_eq!(keyring.rkey(), format!("{v2_cid}-0-0000"));
    if lex.docs().any(|(id, _)| id == nsid::CHANNEL_KEYRING) {
        check(&lex, nsid::CHANNEL_KEYRING, &keyring);
    }
    let era_link = EraLinkRecord::new(v2_cid, 0, 1, 5, vec![0xdd; 160], ts).unwrap();
    assert_eq!(era_link.rkey(), "0-1");
    if lex.docs().any(|(id, _)| id == nsid::ERA_LINK) {
        check(&lex, nsid::ERA_LINK, &era_link);
    }
}

#[test]
fn partridge_lexicon_dir_resolution_reports_actionable_errors() {
    let missing_manifest = Path::new("/nonexistent/labyrinth-workspace/labyrinth");
    let err = lexicon::resolve_partridge_dir(None, missing_manifest).unwrap_err();
    assert!(
        err.contains("PetrelCatbird/lexicons/blue/catbird/partridge"),
        "missing sibling error should name expected path: {err}"
    );
    assert!(
        err.contains(lexicon::PARTRIDGE_LEXICON_DIR_ENV),
        "missing sibling error should name env override: {err}"
    );

    let missing_override = std::ffi::OsStr::new("/nonexistent/custom/partridge");
    let err = lexicon::resolve_partridge_dir(Some(missing_override), missing_manifest).unwrap_err();
    assert!(err.contains("/nonexistent/custom/partridge"), "{err}");
    assert!(err.contains(lexicon::PARTRIDGE_LEXICON_DIR_ENV), "{err}");

    // Empty env override falls back to default sibling resolution.
    let canonical = lexicon::canonical_partridge_dir().expect("canonical partridge dir");
    let resolved = lexicon::resolve_partridge_dir(Some(canonical.as_os_str()), missing_manifest)
        .expect("explicit override should resolve");
    assert_eq!(resolved, canonical);
}

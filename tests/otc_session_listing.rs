use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use futures::executor::block_on;
use labyrinth::records::{Bytes, OtcSession, datetime_from_ms, nsid};
use labyrinth::sign::XVerifyingKey;
use labyrinth::store::memory::MemoryBackend;
use labyrinth::store::space::{SpaceError, SpaceMailboxStore, SpaceRef, SpaceRpc};
use labyrinth::store::{AtomicEnrollBundle, MailboxStore, Stored, TimeRange};
use labyrinth::{Error, Result};
use serde_json::{Value, json};

fn make_valid_session(session_id: &str, pubkey_byte: u8, created_ms: u64) -> OtcSession {
    let session = OtcSession {
        type_: nsid::OTC_SESSION.to_owned(),
        session_id: session_id.to_owned(),
        initiator_device_key_pubkey: Bytes(vec![pubkey_byte; 32]),
        ya: Bytes(vec![0x11; 32]),
        ek_otc: Bytes(vec![0x22; 1184]),
        yb: None,
        kem_ct: None,
        sealed_payload: None,
        expires_at: datetime_from_ms(created_ms + 300_000),
        created_at: datetime_from_ms(created_ms),
    };
    session.check().expect("valid test session");
    session
}

struct ScriptedSpaceRpc {
    replies: Mutex<VecDeque<std::result::Result<Vec<u8>, SpaceError>>>,
}

impl ScriptedSpaceRpc {
    fn from_results(
        replies: impl IntoIterator<Item = std::result::Result<Value, SpaceError>>,
    ) -> Arc<dyn SpaceRpc> {
        Arc::new(Self {
            replies: Mutex::new(
                replies
                    .into_iter()
                    .map(|res| res.map(|v| serde_json::to_vec(&v).unwrap()))
                    .collect(),
            ),
        })
    }
}

#[async_trait::async_trait]
impl SpaceRpc for ScriptedSpaceRpc {
    async fn query(
        &self,
        _nsid: &str,
        _params: &[(&str, String)],
    ) -> std::result::Result<Vec<u8>, SpaceError> {
        self.replies.lock().unwrap().pop_front().unwrap_or_else(|| {
            Err(SpaceError::named(
                599,
                "ScriptExhausted",
                "no scripted response left",
            ))
        })
    }

    async fn procedure(
        &self,
        _nsid: &str,
        _payload: &[u8],
    ) -> std::result::Result<Vec<u8>, SpaceError> {
        unreachable!("listing tests never issue write procedures")
    }
}

#[test]
fn memory_list_otc_sessions_returns_empty_then_all_inserted() {
    block_on(async {
        let backend = MemoryBackend::new();
        let mailbox = backend.mailbox("did:plc:alice");

        assert!(mailbox.list_otc_sessions().await.unwrap().is_empty());

        let s1 = make_valid_session("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 0x01, 1_700_000_000_000);
        let s2 = make_valid_session("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 0x02, 1_700_000_010_000);
        mailbox.put_otc_session(&s1).await.unwrap();
        mailbox.put_otc_session(&s2).await.unwrap();

        let listed = mailbox.list_otc_sessions().await.unwrap();
        assert_eq!(listed.len(), 2);
        assert!(listed.contains(&s1));
        assert!(listed.contains(&s2));
    });
}

#[test]
fn space_list_otc_sessions_skips_malformed_and_wrong_rkey() {
    block_on(async {
        let valid = make_valid_session("11111111111111111111111111111111", 0x0A, 1_700_000_000_000);
        let wrong_rkey_session =
            make_valid_session("22222222222222222222222222222222", 0x0B, 1_700_000_005_000);
        let mut bad_ya =
            make_valid_session("44444444444444444444444444444444", 0x0C, 1_700_000_009_000);
        bad_ya.ya = Bytes(vec![0x99; 12]); // fails OtcSession::check() (requires 32 bytes)

        let transport = ScriptedSpaceRpc::from_results([Ok(json!({
            "records": [
                {
                    "rkey": valid.rkey(),
                    "value": serde_json::to_value(&valid).unwrap(),
                },
                {
                    "rkey": "99999999999999999999999999999999",
                    "value": serde_json::to_value(&wrong_rkey_session).unwrap(),
                },
                {
                    "rkey": "33333333333333333333333333333333",
                    "value": {
                        "$type": nsid::OTC_SESSION,
                        "sessionId": "33333333333333333333333333333333"
                    },
                },
                {
                    "rkey": bad_ya.rkey(),
                    "value": serde_json::to_value(&bad_ya).unwrap(),
                },
            ]
        }))]);

        let store = SpaceMailboxStore::new(
            transport,
            SpaceRef::mailbox("did:plc:alice"),
            "did:plc:alice",
        );

        let listed = store.list_otc_sessions().await.unwrap();
        assert_eq!(listed, vec![valid]);
    });
}

#[test]
fn space_list_otc_sessions_empty_collection_returns_empty_vec() {
    block_on(async {
        let empty_transport = ScriptedSpaceRpc::from_results([Ok(json!({ "records": [] }))]);
        let empty_store = SpaceMailboxStore::new(
            empty_transport,
            SpaceRef::mailbox("did:plc:alice"),
            "did:plc:alice",
        );
        assert!(empty_store.list_otc_sessions().await.unwrap().is_empty());

        let repo_not_found_transport = ScriptedSpaceRpc::from_results([Err(SpaceError::named(
            404,
            "RepoNotFound",
            "no records yet",
        ))]);
        let repo_not_found_store = SpaceMailboxStore::new(
            repo_not_found_transport,
            SpaceRef::mailbox("did:plc:alice"),
            "did:plc:alice",
        );
        assert!(
            repo_not_found_store
                .list_otc_sessions()
                .await
                .unwrap()
                .is_empty()
        );
    });
}

struct MinimalMailboxStub;

#[async_trait::async_trait]
impl MailboxStore for MinimalMailboxStub {
    fn owner(&self) -> &str {
        "did:plc:stub"
    }

    async fn create_device(&self, _: &labyrinth::records::Device) -> Result<()> {
        unimplemented!()
    }

    async fn set_device_revoked(&self, _: &XVerifyingKey, _: &str) -> Result<()> {
        unimplemented!()
    }

    async fn get_device(&self, _: &XVerifyingKey) -> Result<Option<labyrinth::records::Device>> {
        unimplemented!()
    }

    async fn list_devices(&self) -> Result<Vec<labyrinth::records::Device>> {
        unimplemented!()
    }

    async fn create_epoch(
        &self,
        _: &labyrinth::records::Epoch,
        _: &[labyrinth::records::EpochMember],
    ) -> Result<String> {
        unimplemented!()
    }

    async fn atomic_enroll(&self, _: &AtomicEnrollBundle) -> Result<String> {
        unimplemented!()
    }

    async fn get_epoch(&self, _: u64) -> Result<Option<Stored<labyrinth::records::Epoch>>> {
        unimplemented!()
    }

    async fn list_epochs(&self) -> Result<Vec<Stored<labyrinth::records::Epoch>>> {
        unimplemented!()
    }

    async fn create_epoch_member(&self, _: &labyrinth::records::EpochMember) -> Result<()> {
        unimplemented!()
    }

    async fn list_epoch_members(&self, _: u64) -> Result<Vec<labyrinth::records::EpochMember>> {
        unimplemented!()
    }

    async fn create_virtual_device(&self, _: &labyrinth::records::VirtualDevice) -> Result<()> {
        unimplemented!()
    }

    async fn get_virtual_device(
        &self,
        _: &[u8; 16],
    ) -> Result<Option<labyrinth::records::VirtualDevice>> {
        unimplemented!()
    }

    async fn list_virtual_devices(&self) -> Result<Vec<labyrinth::records::VirtualDevice>> {
        unimplemented!()
    }

    async fn append_owner_batch(&self, _: &labyrinth::records::OwnerBatch) -> Result<String> {
        unimplemented!()
    }

    async fn list_owner_batches(
        &self,
        _: &str,
        _: TimeRange,
    ) -> Result<Vec<Stored<labyrinth::records::OwnerBatch>>> {
        unimplemented!()
    }

    async fn publish_mailbox_keys(&self, _: &labyrinth::records::MailboxKeysRecord) -> Result<()> {
        unimplemented!()
    }
}

#[test]
fn default_trait_method_returns_not_supported() {
    block_on(async {
        let stub = MinimalMailboxStub;
        assert_eq!(
            stub.list_otc_sessions().await,
            Err(Error::NotSupported("listOtcSessions"))
        );
    });
}

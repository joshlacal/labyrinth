# Storage backends

`Labyrinth` reaches storage only through five traits, gathered in `Backends`. Each is an `async_trait`; on `wasm32` they are `?Send`.

| Trait | Holds | Shipped implementations |
|---|---|---|
| `MailboxStore` | The account's personal mailbox: devices, epochs and their members, virtual devices (recovery bundles), one-time-code sessions, owner batches, read state, `CircleOwnerState` | `SpaceMailboxStore` (personal Space on PDS / `atproto-spacesd`); `MemoryBackend::mailbox` |
| `ThreadStore` | Conversation archives: MEKs, sender and witness batches, control-seq markers, author redactions, attachment manifests | `SpaceThreadStore` (owner-authority shards on PDS / `atproto-spacesd`); `MemoryBackend::threads` |
| `MailboxDirectory` | Peers' public epoch heads, chat-device key history, per-conversation leaf history, sequencer receipt keys | `CompositeDirectory` (PDS × `labyrinth-witness`, with `load_own_epoch_chain_offline_tolerant`), `PdsDirectory`; memory directories for tests |
| `KeyPublisher` | Where this account publishes its own heads | `PdsPublisher` (the public `blue.catbird.partridge.mailboxKeys` record); memory publishers for tests |
| `Clock` | Milliseconds since the Unix epoch | `SystemClock` |

The `#labyrinth_witness` client, `#labyrinth_recovery` client, and XRPC/Space capability transports (`catbird-space-read-cap+jwt`) live in `catbird-mls` (`src/labyrinth/`), while the standalone reference servers are `labyrinth-witness`, `labyrinth-recovery`, and `atproto-spacesd`.

## `MailboxStore`

The required methods cover devices (`create_device`, `get_device`, `list_devices`, `set_device_revoked`), epochs (`create_epoch`, `get_epoch`, `list_epochs`, `create_epoch_member`, `list_epoch_members`), the single-write enrollment bundle (`atomic_enroll`), virtual devices, owner batches (`append_owner_batch`, `list_owner_batches`) and `publish_mailbox_keys`. Methods with default bodies (one-time-code sessions, read and circle state, attachments in the owner archive, `delete_squatted_epoch`, `purge_mailbox`, `delete_account_data`) return `NotSupported` unless the backend implements them.

**Requirements an implementation must meet:**

- `create_epoch` and `create_device` are **create-if-absent**: writing an existing record key fails with `Conflict`. Epoch numbers are claimed this way.
- `atomic_enroll` writes the device, epoch, members and bundle update in one transaction. `SpaceMailboxStore` uses a single `com.atproto.space.applyWrites`.
- Reads return bytes as stored. The client verifies signatures, MACs and CIDs itself, so a backend must not re-encode records.

## `ThreadStore`

Required: `create_mek`, `find_meks`, `append_batch`, `list_batches`, `get_messages`. Optional, with defaults: `list_threads`, `redact_item` (author redactions), `upload_and_commit_attachment` and `get_attachment_verified`, `list_own_attachment_manifests`, `clear_records`.

A `ThreadStore` returns `Forbidden` **only** when the Space really refused the account. The client treats `Forbidden` as removal and switches to owner archiving, so mapping a network error or a missing Space to `Forbidden` would wrongly divert history.

The `*_quarantined` variants return records that failed to parse instead of dropping them, so readers can report tampering.

## `MailboxDirectory`

```rust
async fn latest(&self, did: &str) -> Result<Option<EpochPublic>>;
async fn epoch(&self, did: &str, seq: u64) -> Result<Option<EpochPublic>>;
async fn device_transport_keys(&self, did: &str) -> Result<Vec<ChatDeviceKey>>;
// plus epoch_chain, member_device_keys and the sequencer_receipt_key_* lookups
```

Production clients should use **`CompositeDirectory::new(pds, witness)`**, which requires the public PDS and `#labyrinth_witness` (`labyrinth-witness`) to return identical heads for peers, enrollment, and epoch rotation (reinforced inside MLS trees by the `0xFF02` leaf floor extension). For offline-tolerant cold restore when `#labyrinth_witness` is unreachable, use `CompositeDirectory::load_own_epoch_chain_offline_tolerant` (or `with_offline_own_chain_fallback`), which verifies the PDS self-signed monotonic chain against the recovery-authenticated root while still rejecting forks/rollbacks when the witness is reachable (`CB-47`). `CompositeDirectory::new_allowing_single_source` is an explicit non-production TOFU opt-in.

Chat-device and member-device key lists must be **complete histories, including revoked keys** (`ChatDeviceKey` status). The client uses them (after checking archived `MemberDeviceKeyBinding` entries first, `CB-44`) to decide whether a device was a member when an old message was sent ([CB-27]).

## The Space stores

```rust
let mailbox = SpaceMailboxStore::new(transport.clone(), SpaceRef::mailbox(did), did)
    .with_key_publisher(Box::new(PdsPublisher::new(public_repo, did)));
let threads = SpaceThreadStore::new(transport, did);
```

`transport` implements `SpaceRpc`: `query`, `query_with_headers` and `procedure` for `com.atproto.space.*`, plus Space-scoped blob upload and download. The store handles record keys, writer-revision floors (`WriterRollback`), CID checks and pagination.

`SpaceRef::mailbox(did)` names `at:space/<did>/blue.catbird.partridge.mailbox/self`. `SpaceRef::conversation(writer_did, skey)` names a writer's owner-authority conversation shard, `at:space/{writerDid}/blue.catbird.partridge.conversation/{conversationId}-{generation}` (`CB-45`).

## The memory backend

`MemoryBackend` keeps everything in process. Besides tests, it is useful for fault injection: `tests/fault_lines.rs` and `tests/mek_tamper.rs` show a backend that tampers with, withholds and replays records. `MemorySpaceHost` (`src/store/space/host.rs`) is a reference Space host that `tests/e2e_space.rs` drives through `SpaceRpc`, validating each call against the vendored upstream `com.atproto.space.*` lexicons.

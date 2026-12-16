# Decoupled Labyrinth Services (`mls-ds`, `atproto-spacesd`, `labyrinth-witness`, `labyrinth-recovery`)

**Deployment status (December 16, 2026).** The [service split](DECOUPLING_ARCHITECTURE.md) describes the target roles. Current clients use the `blue.catbird.partridge.*` namespace while the Rust crates retain the `labyrinth` name. The delivery server still includes [Partridge endpoints](https://github.com/joshlacal/mls-ds/tree/main/server/src/handlers/labyrinth), Space hosting and a `labyrinth-protocol` dependency. Native clients can fall back to the verified home delivery service. Check the service declarations and actual client routing before assuming these roles run independently.

| Service | Fragment | Crate / Binary | Role in the target architecture |
|---|---|---|---|
| **`mls-ds`** | `#mls_ds` | `mls-ds/server` | RFC 9420 MLS delivery, push wakes, and `I13` ES256 receipt signing (`{sequencerDid}#mls-receipt-N`), plus MLS chat device / conversation-leaf views (`blue.catbird.chat.*`). |
| **`atproto-spacesd`** | `#atproto_spaces` | `catbird-atproto/atproto-spacesd` | Content-blind Proposal 0016 Space sidecar for vanilla PDSes: hosts personal mailbox Spaces and owner-authority conversation shards (`at:space/{writerDid}/blue.catbird.partridge.conversation/{id}-{gen}`). |
| **`labyrinth-witness`** | `#labyrinth_witness` | `labyrinth/labyrinth-witness` | Monotonic `EpochPublic` head and `RecoveryCustodianBinding` transparency witness (`CompositeDirectory` second source). |
| **`labyrinth-recovery`** | `#labyrinth_recovery` | `labyrinth/labyrinth-recovery` | Rate-limited, hybrid-PQ-sealed (`X25519 + ML-KEM-768`) v3 recovery-share custodian with fsynced external tombstone log. |

**Compatibility routes.** The current delivery server still mounts the directory and share handlers under `handlers/labyrinth/` and the Space host under `space_host/`. Its `relaySpaceCredential` and `relaySpaceRead` endpoints also forward client requests to other Space authorities. Moving storage to a separate service does not automatically retire these relays.

## 1. Roles by Service

### 1a. `mls-ds` (`#mls_ds`) — Sequencer & `I13` Receipts (`CB-44`)

For deployments with separate Space, witness and recovery services, the sequencer can issue receipts independently of those roles. Each `I13` receipt carries `{sequencerDid}#mls-receipt-N` (`ES256`, canonical positive-decimal `N`) and binds conversation, group, epoch, sender device DID URL, entry ID, blinded archive commitment, `seq`, and `issuedAtMs`.

Clients archive epoch-scoped `SequencerReceiptKeyBinding` and `MemberDeviceKeyBinding` records in binding-aware `LBYS` v4 or v5 state and encrypted mailbox metadata (`ThreadBindings`), closing prior sequencer bindings at `split_epoch - 1` on multi-DS migration (`record_sequencer_migration`). Cold restore verifies historical `I13` receipts and `[CB-27]` sender attestations offline against archived bindings without contacting `{sequencerDid}`.

### 1b. `labyrinth-witness` (`#labyrinth_witness`) — Epoch & Custodian Transparency (`CB-47`)

`labyrinth-witness` keeps an append-only SQLite chain of `EpochPublic` heads and `RecoveryCustodianBinding` records per DID:

- `POST /xrpc/blue.catbird.partridge.publishEpochHead` verifies `EpochPublicHeader` hash chains, `membersHash`, XEdDSA `selfSig`/`prevSig`, Ed25519 `[CB-18]` attestation, and monotonic rollback floors via `labyrinth-protocol`, storing and returning an Ed25519 witness co-signature. Forks (`EpochHeadConflict`), gaps, and rollbacks (`EpochRollback`) fail with `409 Conflict`.
- `GET /xrpc/blue.catbird.partridge.getEpochHead` returns the target `epoch`, contiguous verified `chain`, `floorSeq`, and witness co-signature.
- `POST /xrpc/blue.catbird.partridge.purgeMailbox` raises `epoch_head_floors` and deletes prior heads, returning `restartEpochNumber`.
- `POST /xrpc/blue.catbird.partridge.publishCustodianBinding` verifies the account device's Ed25519 signature against the witnessed epoch's attestation key and enforces strictly monotonic `share_generation` + `prev_custodian_did` chaining (`RecoveryCustodianBinding::validate_transition`).
- `GET /xrpc/blue.catbird.partridge.getCustodianBinding` returns the latest witnessed `RecoveryCustodianBinding` and witness signature.

`CompositeDirectory::new(pds, witness)` continues failing closed (`DirectoryIncomplete` / `DirectoryFork`) on peer lookups, enrollment, and epoch rotation. For cold-restore decryption when `#labyrinth_witness` is unreachable, `CompositeDirectory::load_own_epoch_chain_offline_tolerant` verifies the self-signed monotonic PDS chain against the recovery-authenticated epoch root while still failing closed whenever the witness is reachable.

### 1c. `labyrinth-recovery` (`#labyrinth_recovery`) — v3 Share Custodian (`CB-48`)

`labyrinth-recovery` stores only 32-byte v3 recovery shares encrypted at rest under a mounted KEK (`AES-256-GCM`) with an fsynced external HMAC-protected tombstone journal replayed on startup:

- `GET /xrpc/blue.catbird.partridge.getRecoveryShareCapabilities` reports V3 hybrid-PQ transit suite `RECOVERY_SHARE_PQ_SUITE` (`X25519 + ML-KEM-768`), transit protocol version, and current key IDs.
- `POST /xrpc/blue.catbird.partridge.putRecoveryShare` rejects tombstoned `(did, vdeviceId)` pairs (`409 RecoveryShareConflict`) and encrypts new shares at rest.
- `POST /xrpc/blue.catbird.partridge.getRecoveryShare` enforces per-DID and per-IP `MAX_BAD_ATTEMPTS` lockout (`429 RateLimited`), verifies `fetchVerifier` in constant time, and seals the share to the caller's single-use 1,216-byte hybrid-PQ (`X25519 || ML-KEM-768`) `recipientPublicKey` (`Rule I16`).
- `POST /xrpc/blue.catbird.partridge.deleteRecoveryShare` fsyncs the external tombstone file **before** wiping SQLite ciphertext.
- `GET /xrpc/blue.catbird.partridge.listRecoveryShares` lists active share metadata.

The client verifies signed `RecoveryCustodianBinding` records against the witness. During setup it can still select the verified home delivery service when no separate custodian is configured. Check which custodian holds the existing share before changing services.

## 2. XRPC surface by service

| Service | Active Endpoints |
|---|---|
| `labyrinth-witness` (`#labyrinth_witness`) | `/.well-known/did.json`, `blue.catbird.partridge.publishEpochHead`, `getEpochHead`, `purgeMailbox`, `publishCustodianBinding`, `getCustodianBinding` |
| `labyrinth-recovery` (`#labyrinth_recovery`) | `/.well-known/did.json`, `blue.catbird.partridge.getRecoveryShareCapabilities`, `putRecoveryShare`, `getRecoveryShare`, `deleteRecoveryShare`, `listRecoveryShares` |
| `atproto-spacesd` (`#atproto_spaces`) | `/.well-known/did.json`, `com.atproto.space.*` (`applyWrites`, `getRecord`, `listRecords`, `deleteRecord`, `getRepo`, `listWriters`, `listSpaces`, `authorizeSpaceSync`, `registerCapability`, `revokeCapability`, `uploadBlob`, `getBlob`) |
| `mls-ds` (`#mls_ds`) | MLS chat / delivery endpoints (`blue.catbird.chat.*`), `I13` ES256 receipts, `accountDeletedEntry` sequencing. Also serves transitional `blue.catbird.partridge.*` handlers. |

**Errors.** Failures are XRPC error bodies `{"error", "message"}`. catbird-mls maps them in `src/labyrinth/transport.rs` `map_xrpc_error`:

| Wire error | Client error |
|---|---|
| `EpochNotFound` (400/404) | `NotFound("epoch")` |
| `ConversationNotFound` (400/404) | `NotFound("conversation")` |
| `EpochHeadConflict`, `RecordAlreadyExists`, `InvalidSwap`; `InvalidEpochChain` (400/409) | `Conflict` |
| `NotEntitled`, `AccessOutsideMembershipInterval` (HTTP 400 only) | `Forbidden` |
| any 401 or 403 | `Forbidden` |
| everything else | `Backend` |

Storage failures cross the wire as `InternalServerError`.

## 3. Calls outside `blue.catbird.partridge.*`

- `blue.catbird.chat.getConversationState` gives the pinned `sequencerDid`, production conversation Space/generation and sequenced account deletions. It may fill an empty Space pin but never replace one. It does not replace durable receipt-key history or per-device peer epoch pins.
- Receipt/redaction verification resolves the exact `{sequencerDid}#mls-receipt-N` named by the signed object. Canonical positive-decimal `N`, `receipts_required`, authority and P-256 SEC1 bytes are durable conversation state; prior methods survive rotation/current-document removal and IDs are never reused.
- Conversation Spaces are read directly from each writer's PDS or `#atproto_spaces` sidecar (`atproto-spacesd`) via `com.atproto.space.authorizeSpaceSync` using deterministic Ed25519 capability grants (`catbird.labyrinth.space-read-cap.v1`); `mls-ds` never relays Space credentials or reads.

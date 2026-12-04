# mls-ds and Labyrinth

Each account’s personal Space on its personal data server (PDS) holds its Labyrinth mailbox. The conversation’s Space holds its encrypted history (SPEC §8, [CB-37], [CB-38]). The MLS delivery service maintains the directory and sequences events. Version-3 recovery codes also require a 32-byte recovery share per method. The service encrypts the stored share under a separately mounted key and seals each successful response to the requesting device. [Recovery-share storage and restore contract](https://github.com/joshlacal/mls-ds/blob/5f6c870c778924ce7b94593de317e531702e9e30/server/docs/recovery-shares.md)

The client side is catbird-mls `src/labyrinth/transport.rs` (`GatewayXrpcTransport`, `DsDirectoryStore`). The server side is mls-ds `server/src/handlers/labyrinth/` and `server/src/labyrinth/`.

**Release status.** This contract supports the Catbird 1.0 Spaces public beta. The November 7 review recorded outstanding stress and gateway fault checks; binary and production qualification require separate runtime evidence. See the [current release status](https://github.com/joshlacal/labyrinth/blob/main/README.md) and [historical review decisions](DECISIONS.md).

**Retired design.** This file used to hold the 2026-10-04 design that made mls-ds a full Labyrinth storage backend (`createDevice`, `createEpoch`, `getEpoch`, `appendOwnerBatch`, `createMek`, `appendBatch`, `listBatches`, `registerOrfState`, `putAttachmentRef`, the `labyrinthRelay` federation relay) and the October 23 Space-reference endpoints (`getThreadStorage`, `appendSpaceBatch`, `listSpaceBatches`). mls-ds serves none of them. Their lexicons are still in `lexicons/blue/catbird/labyrinth/`, but they are not a contract. The old design is in VCS history, and [DECISIONS.md](DECISIONS.md) records why it was chosen.

## 1. What mls-ds provides

### 1a. [CB-29] First contact is cross-checked

mls-ds keeps an append-only chain of `EpochPublic` heads per DID. `publishEpochHead` accepts a head only if all of these hold:
- the recomputed `epochHead` (including `membersHash`) matches, and the XEdDSA `selfSig` verifies;
- the [CB-18] attestation is signed by the **calling** chat device (`AttestationNotCaller` otherwise);
- the epoch extends the stored chain, is above the account's rollback floor (`labyrinth.epoch_head_floors`, `L-F01`), and its `prevSig` verifies under the previous epoch's signing key.

Re-sending identical bytes succeeds. A different head at a stored epoch number fails with `409 EpochHeadConflict`.

Each account publishes every head to its public PDS (`mailboxKeys/<12-digit epoch>` then `self`) and mls-ds. A locally opened epoch is durably pending until both sources contain the exact same head. Session open and sync retry publication. Native status exposes pending epoch, stalled/error and retry count; archive work stays queued rather than being discarded or allowed to bypass a mismatch.

catbird-mls reads peers through strict `CompositeDirectory`. Pins deliberately remain per-device, so restore inherits no peer pins and repeats first contact:
- both sources must provide the exact same head and intermediate chain;
- missing or stale one-source data fails `DirectoryIncomplete`;
- a same-sequence mismatch fails `DirectoryFork`;
- failures are not cached, and no production or restored-device path silently selects TOFU.

`new_allowing_single_source` is an explicit non-production TOFU opt-in.

### 1b. [CB-27] Order comes from signed receipts

mls-ds does not stamp Labyrinth records. Each `I13` receipt carries the exact verification method `{sequencerDid}#mls-receipt-N`, where `N` is canonical positive decimal, and binds conversation, group, epoch, sender device DID URL, entry ID, blinded archive commitment, `seq` and `issuedAtMs`.

The receipt supplies sequencer order, not original-sender attestation. Readers separately verify `OriginalSenderAttestation`, historical device-key inventory and the sender's conversation-leaf interval.

After the first valid receipt, the conversation durably latches `receipts_required` and stores its authority plus P-256 SEC1 public bytes by key ID. Rotation retains every prior method. A key ID is immutable and never reused; the same ID with changed bytes fails closed. Removing a method from the current DID document never restores receiptless/timestamp fallback.

### 1c. [CB-28] Truncation needs the PDS and mls-ds to collude

`check_epoch_integrity` compares the mailbox's newest epoch with the newest head both directories anchor. The strict two-source rule applies after restore even when the device has no local pin. A missing source is `DirectoryIncomplete`, a directory ahead of the mailbox is `EpochTruncated`, and a fork fails closed. `purgeMailbox` and `deleteAccountData` delete the head chain but raise the floor, so a re-enrolled mailbox restarts strictly above deleted epochs.

## 2. XRPC surface: `blue.catbird.labyrinth.*`

Six directory endpoints remain (`PROCEDURES` and `QUERIES` in mls-ds `server/src/handlers/labyrinth/mod.rs`):

| NSID | Kind | Input → output | Notes |
|---|---|---|---|
| `publishEpochHead` | procedure | `{epoch}` → `{}` | The checks in §1a. The caller's DID is the epoch's DID. |
| `getEpochHead` | query | `did, epochNumber?` → `{epoch, chain, floorSeq, receivedAt}` | Latest head when `epochNumber` is absent. `EpochNotFound` when none. Relayed to the DID's home DS under federation. |
| `getChatDeviceKeys` | query | `did, cursor?, limit?` → `{keyId, signingPublicKey, createdAt, revokedAt?}[]` | Complete historical key inventory, including revoked keys. A `keyId` is immutable: the same ID may never name different bytes. Relayed to the DID's home DS. |
| `getMemberDevices` | query | `threadId, did, cursor?, limit?` → `{keyId, signingPublicKey, joinedSeq, removedSeq?}[]` | Complete per-leaf history for one conversation, keyed by the same immutable device key IDs. |
| `purgeMailbox` | procedure | `{}` → `{}` | Deletes the caller's head chain and raises its floor to the newest deleted epoch. |
| `deleteAccountData` | procedure | `{}` → `{}` | Account deletion on this DS. It sequences a signed `accountDeletedEntry` in every active conversation this DS sequences for the account, relays the deletion to remote sequencers, prunes the account's application and C33 opening ciphertext, deletes push bindings, and purges the head chain. A DS that cannot sign or relay an owed entry refuses the whole deletion (`SignerUnavailable`, `PeerHomeUnavailable`). |

The same router also serves two later additions, mounted only when `LABYRINTH_ENABLED` is set:

- `getMailboxKeysRecord` fetches a peer's public `blue.catbird.labyrinth.mailboxKeys` record from its PDS and verifies the signed repository proof (CAR and MST inclusion or non-inclusion) instead of trusting the PDS response.
- The recovery-share endpoints for version-3 recovery codes: `putRecoveryShare`, `getRecoveryShare` (a POST), `deleteRecoveryShare`, `listRecoveryShares`, `listRecoveryShareEvents` and `getRecoveryShareCapabilities`. mls-ds `server/docs/recovery-shares.md` describes how shares are stored and erased.

**Authentication.** Every call is made by an enrolled chat device. Queries carry `actorDeviceId` plus `catbird-labyrinth-read` and `catbird-labyrinth-read-signature`. The signature is Ed25519 by the chat device key over `CATBIRD-LABYRINTH-READ\0` followed by the claim, and the claim covers every wire parameter. Procedures carry `catbird-labyrinth-write` and `catbird-labyrinth-write-signature`, signed over `CATBIRD-LABYRINTH-WRITE\0` (catbird-mls `src/labyrinth/write_auth.rs`). Operation ids are idempotent for 7 days (`labyrinth.operations`). The read-header golden vector `tests/vectors/labyrinth_read_header.json` is byte-identical to the copy mls-ds pins (`server/tests/fixtures/labyrinth_read_header.json`, tested in `server/src/labyrinth/read_auth.rs`); no test in this crate reads it.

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

## 3. Calls outside `blue.catbird.labyrinth.*`

- `blue.catbird.chat.getConversationState` gives the pinned `sequencerDid`, production conversation Space/generation and sequenced account deletions. It may fill an empty Space pin but never replace one. It does not replace durable receipt-key history or per-device peer epoch pins.
- Receipt/redaction verification resolves the exact `{sequencerDid}#mls-receipt-N` named by the signed object. Canonical positive-decimal `N`, `receipts_required`, authority and P-256 SEC1 bytes are durable conversation state; prior methods survive rotation/current-document removal and IDs are never reused.
- `blue.catbird.chat.relaySpaceCredential` and `blue.catbird.chat.relaySpaceRead` carry a current member's conversation-Space credential exchange and reads through its home DS. The home DS forwards only the closed read-only allowlist; the client still verifies credential expiry before and after each read, proof of possession, record/commit MACs, exact URI/CID and complete paginated inventory.

# Full Decoupling of `mls-ds` from Labyrinth (`CB-44` – `CB-48`)

**Date:** 2026-12-13  
**Status** — Target architecture for `blue.catbird.partridge.*`. The current delivery server still compiles the Space host and Partridge handlers and depends on `labyrinth-protocol`. Clients can still use the home delivery service for compatibility. See [backend deployment](MLSDS_BACKEND.md).

## Summary

`mls-ds` previously accumulated four distinct trust and availability roles for Labyrinth: (1) `I13` receipt sequencer, (2) epoch-key directory, (3) conversation Space authority + `putRecord` fallback database, and (4) v3 recovery-code server-share custodian. Co-locating those roles turned a live MLS delivery outage or home-DS migration into a historical archive lockout and collapsed the split-trust model into a single high-value target.

The design keeps live delivery, push wakes and receipt signing on `mls-ds`. Three independently deployable services take on the other responsibilities, each with its own identity, keys and database.

| Service | Service Fragment | Crate / Binary | Sole Responsibility |
|---|---|---|---|
| **`mls-ds`** | `#mls_ds` | `mls-ds/server` | RFC 9420 MLS delivery, KeyPackages/Welcomes, push wakes, `I13` ES256 receipt signing (`{sequencerDid}#mls-receipt-N`). The current server also implements compatibility routes. |
| **`atproto-spacesd`** | `#atproto_spaces` | `catbird-atproto/atproto-spacesd` | Content-blind Proposal 0016 Space sidecar for vanilla PDSes (e.g. `bsky.social`): hosts personal mailbox Spaces and owner-authority conversation shards with Ed25519 capability verification. |
| **`labyrinth-witness`** | `#labyrinth_witness` | `labyrinth/labyrinth-witness` | Minimal monotonic epoch-head and `RecoveryCustodianBinding` transparency witness (`CompositeDirectory` second copy against rogue-PDS split-view/rollback). |
| **`labyrinth-recovery`** | `#labyrinth_recovery` | `labyrinth/labyrinth-recovery` | Rate-limited, V3 hybrid-PQ-sealed (`X25519 + ML-KEM-768`) recovery-share custodian with fsynced external tombstone log. Zero overlap with MLS delivery or Space blobs. |

---

## Protocol Profile Decisions (`CB-44` – `CB-48`)

### `[CB-44]` Offline-Survivable `I13` Receipt Verification & Multi-DS Migration
- Every `mls-ds` sequencer continues signing `I13` receipts with `{sequencerDid}#mls-receipt-N` (ES256, P-256).
- Whenever a client first observes or rotates a conversation's sequencer receipt key, it persists an epoch-scoped `SequencerReceiptKeyBinding` (`sequencer_did`, `key_id`, `alg`, `public_key_sec1`, `min_epoch`, `max_epoch`, `group_context_anchor`, `observed_at_ms`) — alongside observed `MemberDeviceKeyBinding` records for `[CB-27]` sender attestation — inside the encrypted personal mailbox Space (`threadMeta`) and conversation archive manifest.
- **Offline survival:** Cold restore on a wiped device verifies historical `I13` receipts against archived `SequencerReceiptKeyBinding` entries covering each message's epoch without any live network fetch to `{sequencerDid}`.
- **Multi-DS migration:** Re-anchoring a live MLS group from `ds_1` to `ds_2` at epoch `E` closes `ds_1`'s binding at `max_epoch = Some(E - 1)` and appends `ds_2`'s binding at `min_epoch = E` anchored to `GroupContext(E)`. Epochs `< E` verify under `ds_1`'s archived key; epochs `>= E` verify under `ds_2`'s archived key, even after `ds_1` is permanently shut down.

### `[CB-45]` Owner-Authority Conversation Shards + Ed25519 Capability Grant (Option #1)
- **Why Option #1 over Option #2 (`did:key` Space authority):**
  1. `atproto-spaces/src/did_resolver.rs` (`HttpDidResolver`) and `Petrel/rust/petrel-spaces/src/resolver.rs` (`SpaceHostResolver`) only resolve `did:plc:` and `did:web:` (rejecting `did:key:`).
  2. `did:key:` carries no `#atproto_space_host` / `#atproto_pds` endpoint for `authorizeSpaceSync` or `listWriters`.
  3. `atproto-spaces/src/tokens.rs` enforces `ES256`/`ES256K` with `kid = "#atproto"` (no `EdDSA` in Space authority tokens).
  4. Option #1 aligns directly with Circles' `require_owner_is_space_authority` (`catbird-mls/src/circles/keys.rs:99`) and preserves each writer's sovereignty to tombstone or revoke its own shard on its own host.
- **Space URI:** Each writer stores its outbound batches, MEK distributions, redactions, and attachment manifests in **`at:space/{writerDid}/blue.catbird.partridge.conversation/{conversationId}-{generation}`** on its own PDS or delegated `#atproto_spaces` sidecar (`atproto-spacesd`). `{sequencerDid}` never appears in any Space URI and never mints Space credentials.
- **Zero-roster-leak capability grant:**
  - Writers never upload plaintext group member DID lists to PDS Space ACLs.
  - From the Labyrinth thread/generation secret `gen_secret`, members deterministically derive a domain-separated Ed25519 keypair strictly disjoint from MEK derivation:
    ```text
    sk_seed = HKDF-Expand(
        HKDF-Extract(salt = "catbird.labyrinth.space-read-cap.v1", ikm = gen_secret),
        info = "space-read-cap|conv=" || conversation_id || "|gen=" || generation,
        L = 32
    )
    (sk_space_read, pk_space_read) = Ed25519KeypairFromSeed(sk_seed)
    ```
  - `{writerDid}` registers `pk_space_read` as an authorized read capability verifier on its Space host for `{conversationId}-{generation}`.
  - Any restoring member unwraps `gen_secret` from its own personal mailbox Space, derives `sk_space_read`, signs a short-lived (60s) audience-bound `catbird-space-read-cap+jwt` (`aud = writer_space_host_did`, `sub = space_uri`, `jti`), and exchanges it directly at `{writerDid}`'s Space host (`com.atproto.space.authorizeSpaceSync`) for a standard `atproto-space-credential+jwt`.
- **Resilient multi-shard restore & `ownerBatch` checkpoints:**
  - Reading a conversation across member shards never aborts the entire restore when one peer PDS is offline or unreachable. The client restores all reachable shards, detects exact missing `I13` sequence ranges, and merges verified `ownerBatch` copies from the account's personal mailbox Space (`at:space/{selfDid}/blue.catbird.partridge.mailbox/self`).
  - Periodic / epoch-boundary `ownerBatch` rollup checkpoints allow active members to retain receipt-verified history even if an earlier writer's PDS permanently disappears.

### `[CB-46]` Standalone Content-Blind Space Sidecar (`atproto-spacesd` / `#atproto_spaces`)
- Extracted from `mls-ds/server/src/space_host/` into `catbird-atproto/atproto-spacesd`.
- Own service DID (`did:web:...`), own P-256 authority signing key, own SQLite store (`space_records`, `space_capabilities`, `space_writers`, `space_delegation_jtis`, `space_credential_jtis`).
- Supports owner-authenticated writes (`putRecord`, `deleteRecord`, `registerCapability`, `revokeCapability`) and capability-authenticated or owner-authenticated reads (`authorizeSpaceSync`, `listWriters`, `getSpace`, `listRecords`, `getRecord`).
- Resolved from the account's `#atproto_spaces` service declaration — completely independent of `#mls_ds`.

### `[CB-47]` Standalone Epoch-Key Transparency Witness (`labyrinth-witness` / `#labyrinth_witness`)
- Extracted from `mls-ds/server/src/handlers/labyrinth/directory.rs` into `labyrinth/labyrinth-witness`.
- Own service DID, own Ed25519 witness co-signing key, own SQLite store (`epoch_heads`, `epoch_head_floors`, `custodian_bindings`).
- Enforces strictly monotonic, device-signed hash-chained `EpochPublic` transitions via `labyrinth-protocol` and rejects rollbacks/forks.
- Also witnesses `RecoveryCustodianBinding` updates so a compromised PDS cannot substitute a malicious recovery custodian DID.
- **Liveness rule:** Enrollment and epoch rotation require exact PDS × `#labyrinth_witness` convergence (`CompositeDirectory::new`). Cold-restore decryption tolerates an unreachable `#labyrinth_witness` by verifying the self-signed epoch hash chain against the user's recovery/passkey-authenticated root (`CompositeDirectory::verify_own_chain_offline_fallback`).

### `[CB-48]` Standalone v3 Recovery Custodian (`labyrinth-recovery` / `#labyrinth_recovery`) & Signed `RecoveryCustodianBinding`
- Extracted from `mls-ds/server/src/handlers/labyrinth/recovery_shares.rs` into `labyrinth/labyrinth-recovery`.
- Own service DID, V3 hybrid-PQ share transit sealing (`RECOVERY_SHARE_PQ_SUITE` = `X25519 || ML-KEM-768` 1,216-byte single-use `recipientPublicKey`, Rule `I16`), own SQLite store + fsynced HMAC-authenticated external tombstone file, aggressive per-DID and per-IP rate limiting.
- **Selecting a custodian.** A separate recovery service can keep the same identity when the home delivery service changes. The [native setup path](https://github.com/joshlacal/catbird-mls/blob/a73661ca873d4065c8788dbdbc59511a59032dc0/src/client/native_archive.rs#L1941) can still select the verified home service for a legacy account. Confirm the existing binding and test recovery before retiring that service.
- **Signed `RecoveryCustodianBinding`:**
  ```rust
  pub struct RecoveryCustodianBinding {
      pub account_did: String,
      pub custodian_did: String,
      pub share_generation: u64,
      pub prev_custodian_did: Option<String>,
      pub epoch_number: u64,
      pub signer_device_id: String,
      pub signature: Vec<u8>, // Ed25519 over domain-separated canonical bytes
  }
  ```
  Stored in the personal mailbox manifest and witnessed in `labyrinth-witness`. Cold restore verifies the signature against the account's epoch-authenticated device key (and witness when reachable) before releasing `fetchToken`. Custodian migration (`custodian_A -> custodian_B`) signs `share_generation + 1`, uploads a freshly split v3 share to `custodian_B`, witnesses the binding, and tombstones the share on `custodian_A`.
- `v2` client-only recovery codes and Passkey WebAuthn `prf`-wrapped recovery bundles remain first-class zero-server recovery methods.

---

## Crate & Migration Map

1. **`labyrinth/` workspace** (`members = [".", "labyrinth-protocol", "labyrinth-witness", "labyrinth-recovery"]`):
   - `labyrinth-protocol`: `SequencerReceiptKeyBinding`, `MemberDeviceKeyBinding`, `RecoveryCustodianBinding`, `SpaceReadCapability` HKDF + Ed25519 proof helpers.
   - `labyrinth`: offline `SequencerReceiptKeyBinding` verification in `Labyrinth`, `CompositeDirectory` offline-tolerant own-chain verification, resilient multi-shard + `ownerBatch` merge & checkpointing in `client/read.rs` & `client/archive.rs`, updated `docs/` & `docs/book/src/`.
   - `labyrinth-witness`: standalone Axum HTTP service + SQLite store + client.
   - `labyrinth-recovery`: standalone Axum HTTP service + SQLite store + external tombstone log + HPKE sealing + rate limiter.
2. **`catbird-atproto/` workspace** (`members = [".", "atproto-spaces", "atproto-spacesd"]`):
   - `atproto-spaces`: Ed25519 capability proof (`catbird-space-read-cap+jwt`) types & verifier helper.
   - `atproto-spacesd`: standalone content-blind Space sidecar Axum service + SQLite store.
3. **`mls-ds/server`**:
   - Purge `handlers/labyrinth/`, `labyrinth/`, `space_host/`, `handlers/chat/space_relay.rs`, `federation/space_read_relay.rs`, `labyrinth-protocol` dep, and `chat.conversation_spaces*` / `labyrinth.*` runtime hooks + drop migration.
4. **`catbird-mls`**:
   - Rewire `recovery_shares.rs` to `#labyrinth_recovery` + `RecoveryCustodianBinding` (no `#mls_ds` pin).
   - Rewire `native_archive_space.rs` + `labyrinth/transport.rs` + `labyrinth/space.rs` to owner-authority shards (`at:space/{writerDid}/...`), `#atproto_spaces`, `#labyrinth_witness`, offline `SequencerReceiptKeyBinding`, and epoch-boundary `ownerBatch` checkpoints.
   - Add full 4-scenario fault-injection survival integration test suite (`tests/labyrinth_decoupling_survival.rs`) running real loopback HTTP instances of `ds_1`, `ds_2`, `atproto-spacesd` (Alice & Bob), `labyrinth-witness`, and `labyrinth-recovery` (`recovery_1` & `recovery_2`).

# `labyrinth-recovery` (`#labyrinth_recovery`)

Standalone rate-limited, hybrid-PQ-sealed version-3 Partridge recovery-share custodian (`CB-48`, `Rule I16`) in the `labyrinth` workspace. Built on Axum + SQLite (`journal_mode = WAL`, `synchronous = FULL`) with **`#![forbid(unsafe_code)]`**.

## Role in 5-Plane Decoupling

`labyrinth-recovery` holds only uniformly random 32-byte server shares for version-3 ("erasable") 40-character recovery codes, completely decoupled from `mls-ds` (`#mls_ds`) and Space storage (`#atproto_spaces`):

- **Custodian binding (`CB-48`):** Clients authenticate which `#labyrinth_recovery` DID holds their active share via an Ed25519-signed `RecoveryCustodianBinding` witnessed in `#labyrinth_witness`, so changing `mls-ds` never invalidates recovery codes and a rogue PDS cannot redirect `fetchToken` submissions.
- **At-rest KEK encryption:** Shares are encrypted at rest with `AES-256-GCM` under an operator-supplied 32-byte KEK (`LABYRINTH_RECOVERY_SHARE_KEK_FILE`, `0600` permissions enforced on Unix, and `LABYRINTH_RECOVERY_SHARE_KEK_ID`), AAD-bound to `catbird.labyrinth.recovery_share.storage.v1\0 || did || 0x00 || vid || key_id` and self-tested with a startup canary.
- **Fsynced external tombstone journal:** Before wiping any share row from SQLite, `deleteRecoveryShare` appends and `fsync`s an HMAC-SHA256-authenticated entry (`catbird-labyrinth-recovery-tombstone-mac-v1\0`) to an external tombstone file. Startup replays every external tombstone onto SQLite before serving routes so restoring a stale SQLite backup cannot resurrect deleted shares.
- **Constant-time verification & lockout:** `fetchVerifier` comparisons use `subtle::ConstantTimeEq`. Wrong attempts trigger per-DID and per-IP `429 RateLimited` lockouts (`MAX_BAD_ATTEMPTS = 5`, `DEFAULT_LOCKOUT_SECS = 300`, `Retry-After` header).
- **Hybrid-PQ transit sealing (`Rule I16`):** Released shares are encapsulated to the caller's single-use 1,216-byte hybrid post-quantum `recipientPublicKey` (`X25519 || ML-KEM-768`, `labyrinth_protocol::seal_recovery_share`) bound to `did || 0x00 || vid`.

## HTTP & XRPC Surface (`blue.catbird.partridge.*`)

| Route | Method | Purpose |
|---|---|---|
| `/.well-known/did.json` | `GET` | Publishes `{serviceDid}`, `#labyrinth-recovery-1` verification method, and `#labyrinth_recovery` service endpoint |
| `/xrpc/blue.catbird.partridge.getRecoveryShareCapabilities` | `GET` | Reports active hybrid-PQ transit suite (`RECOVERY_SHARE_PQ_SUITE`), transit protocol version, and key IDs |
| `/xrpc/blue.catbird.partridge.putRecoveryShare` | `POST` | Stores a KEK-encrypted 32-byte share and `fetchVerifier`, rejecting tombstoned `(did, vdeviceId)` pairs with `409 RecoveryShareConflict` |
| `/xrpc/blue.catbird.partridge.getRecoveryShare` | `POST` | Enforces rate limits, checks `fetchVerifier` in constant time, and returns the share sealed under hybrid-PQ `X25519 + ML-KEM-768` |
| `/xrpc/blue.catbird.partridge.deleteRecoveryShare` | `POST` | Fsyncs the external HMAC tombstone journal first, then deletes the SQLite ciphertext row |
| `/xrpc/blue.catbird.partridge.listRecoveryShares` | `GET` | Lists active share metadata (`vdeviceId`, `mechanism`, timestamps, `fetchCount`) for the authenticated DID |

## Embedding & Testing

`RecoveryServer::start_ephemeral(service_did, db_path_or_mem, tombstone_path)` starts an in-process loopback server on `127.0.0.1:0` (`cargo test -p labyrinth-recovery`).

# `labyrinth-witness` (`#labyrinth_witness`)

Standalone monotonic epoch-head and `RecoveryCustodianBinding` transparency witness service (`CB-47`, `CB-48`) in the `labyrinth` workspace. Built on Axum + SQLite (`journal_mode = WAL`, `synchronous = FULL`) with **`#![forbid(unsafe_code)]`**.

## Role in 5-Plane Decoupling

`labyrinth-witness` provides the independent second directory source paired with an account's public PDS (`blue.catbird.partridge.mailboxKeys`) inside `CompositeDirectory`. It holds zero message ciphertexts, zero Space blobs, and zero recovery shares:

- Validates `EpochPublicHeader` hash chains, `membersHash`, XEdDSA `selfSig`/`prevSig`, Ed25519 `[CB-18]` chat-device transport attestations, optional `promotionSig`, and monotonic purge floors via `labyrinth-protocol`.
- Rejects forks (`409 EpochHeadConflict`), sequence gaps (`409 InvalidEpochChain`), and rollbacks (`409 EpochRollback`), co-signing accepted transitions under `CATBIRD-LABYRINTH-WITNESS-EPOCH-V1\0` with `{serviceDid}#labyrinth-witness-1` (Ed25519).
- Validates and co-signs `RecoveryCustodianBinding` transitions (`CATBIRD-LABYRINTH-WITNESS-CUSTODIAN-V1\0`) so a rogue PDS cannot silently swap an account's `#labyrinth_recovery` share custodian (`CB-48`).

## HTTP & XRPC Surface (`blue.catbird.partridge.*`)

| Route | Method | Purpose |
|---|---|---|
| `/.well-known/did.json` | `GET` | Publishes `{serviceDid}`, Multikey `#labyrinth-witness-1`, and `#labyrinth_witness` (`LabyrinthWitness`) service endpoint |
| `/xrpc/blue.catbird.partridge.publishEpochHead` | `POST` | Verifies and appends the next `EpochPublic` head (or genesis `floor + 1` after purge), returning `witnessSignature` |
| `/xrpc/blue.catbird.partridge.getEpochHead` | `GET` | Returns the requested or latest `epoch`, contiguous verified `chain`, `floorSeq`, and `witnessSignature` |
| `/xrpc/blue.catbird.partridge.purgeMailbox` | `POST` | Raises `epoch_head_floors` for an account DID and deletes prior heads, returning `restartEpochNumber` |
| `/xrpc/blue.catbird.partridge.publishCustodianBinding` | `POST` | Verifies monotonic `share_generation` + `prev_custodian_did` and account-device Ed25519 signature, returning `witnessSignature` |
| `/xrpc/blue.catbird.partridge.getCustodianBinding` | `GET` | Returns the latest witnessed `RecoveryCustodianBinding` and `witnessSignature` |

## Embedding & Testing

`WitnessServer::start_ephemeral(service_did, db_path_or_mem)` launches an in-process loopback server on `127.0.0.1:0` for integration and fault-injection suites (`cargo test -p labyrinth-witness`).

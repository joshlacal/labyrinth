# `labyrinth-witness` (`#labyrinth_witness`)

Standalone monotonic epoch-head and `RecoveryCustodianBinding` transparency witness service (`CB-47`, `CB-48`) in the `labyrinth` workspace. Built on Axum + SQLite (`journal_mode = WAL`, `synchronous = FULL`) with **`#![forbid(unsafe_code)]`**.

## Role in 5-Plane Decoupling

`labyrinth-witness` provides the independent second directory source paired with an account's public PDS (`blue.catbird.partridge.mailboxKeys`) inside `CompositeDirectory`. It holds zero message ciphertexts, zero Space blobs, and zero recovery shares:

- Validates `EpochPublicHeader` hash chains, `membersHash`, XEdDSA `selfSig`/`prevSig`, Ed25519 `[CB-18]` chat-device transport attestations, and monotonic purge floors via `labyrinth-protocol`.
- Rejects forks (`409 EpochHeadConflict`), sequence gaps (`409 InvalidEpochChain`), and rollbacks (`409 EpochRollback`), co-signing accepted transitions under `CATBIRD-LABYRINTH-WITNESS-EPOCH-V1\0` with `{serviceDid}#labyrinth-witness-1` (Ed25519).
- Validates and co-signs `RecoveryCustodianBinding` transitions (`CATBIRD-LABYRINTH-WITNESS-CUSTODIAN-V1\0`) so a rogue PDS cannot silently swap an account's `#labyrinth_recovery` share custodian (`CB-48`).

## Caller Authentication

Account-scoped routes require `Authorization: Bearer <token>`, where the token is an AT Protocol service-auth JWT from the calling account's PDS. The caller is the token's verified issuer. A `did` in the body or query is optional and must equal that issuer (`403 Forbidden` otherwise). The `x-catbird-did` and `x-caller-did` headers are ignored.

- The signature must verify against the `#atproto` key in the issuer's DID document, `aud` must be this service's DID, either alone or followed by `#labyrinth_witness`, and `lxm` must be the NSID of the route being called.
- `jti` is required and works once, so every attempt, including a retry, needs a new token. A token may live for at most 120 seconds.
- Any failure, including a failed DID lookup, returns `401` before the request body is parsed or any state changes.

See [Caller authentication](../README.md#caller-authentication) for what this does not protect against, and for the rule that the service runs as a single instance.

The epoch-head and custodian-binding signature checks still apply in addition to the token. `promotionSig` is accepted but not verified.

## HTTP & XRPC Surface (`blue.catbird.partridge.*`)

| Route | Method | Caller | Purpose |
|---|---|---|---|
| `/.well-known/did.json` | `GET` | Public | Publishes `{serviceDid}`, Multikey `#labyrinth-witness-1`, and `#labyrinth_witness` (`LabyrinthWitness`) service endpoint |
| `/xrpc/blue.catbird.partridge.publishEpochHead` | `POST` | Account token | Verifies and appends the next `EpochPublic` head (or genesis `floor + 1` after purge), returning `witnessSignature` |
| `/xrpc/blue.catbird.partridge.getEpochHead` | `GET` | Public | Returns the requested or latest `epoch`, contiguous verified `chain`, `floorSeq`, and `witnessSignature` |
| `/xrpc/blue.catbird.partridge.purgeMailbox` | `POST` | Account token | Raises `epoch_head_floors` for an account DID and deletes prior heads, returning `restartEpochNumber` |
| `/xrpc/blue.catbird.partridge.publishCustodianBinding` | `POST` | Account token | Verifies monotonic `share_generation` + `prev_custodian_did` and account-device Ed25519 signature, returning `witnessSignature` |
| `/xrpc/blue.catbird.partridge.getCustodianBinding` | `GET` | Public | Returns the latest witnessed `RecoveryCustodianBinding` and `witnessSignature` |

## Embedding & Testing

`WitnessServer::start_ephemeral(service_did, db_path_or_mem, key_resolver)` launches an in-process loopback server on `127.0.0.1:0` for integration and fault-injection suites (`cargo test -p labyrinth-witness`). `key_resolver` supplies the accounts' signing keys. Tests get a fixed one, and matching tokens, from the `test-support` feature of `labyrinth-service-auth`.

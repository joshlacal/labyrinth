# `labyrinth-witness` (`#labyrinth_witness`)

Standalone monotonic epoch-head and `RecoveryCustodianBinding` transparency witness service (`CB-47`, `CB-48`) in the `labyrinth` workspace. Built on Axum + SQLite (`journal_mode = WAL`, `synchronous = FULL`) with **`#![forbid(unsafe_code)]`**.

## Role in 5-Plane Decoupling

`labyrinth-witness` provides the independent second directory source paired with an account's public PDS (`blue.catbird.partridge.mailboxKeys`) inside `CompositeDirectory`. It holds zero message ciphertexts, zero Space blobs, and zero recovery shares:

- Validates `EpochPublicHeader` hash chains, `membersHash`, XEdDSA `selfSig`/`prevSig`, Ed25519 `[CB-18]` chat-device transport attestations, and monotonic purge floors via `labyrinth-protocol`.
- Rejects forks (`409 EpochHeadConflict`), sequence gaps (`409 InvalidEpochChain`), and rollbacks (`409 EpochRollback`), co-signing accepted transitions under `CATBIRD-LABYRINTH-WITNESS-EPOCH-V1\0` with `{serviceDid}#labyrinth-witness-1` (Ed25519).
- Validates and co-signs `RecoveryCustodianBinding` transitions (`CATBIRD-LABYRINTH-WITNESS-CUSTODIAN-V1\0`) so a rogue PDS cannot silently swap an account's `#labyrinth_recovery` share custodian (`CB-48`).

- Refuses a custodian binding whose `share_generation` is above 2^63 - 1 or whose `epoch_number` is above 2^40 (`409 InvalidEpochChain`).
- Refuses a custodian binding signed for an epoch older than the account's latest witnessed epoch (`409 StaleEpoch`). The client must load the current epoch and sign again. Repeating the binding that is already recorded still succeeds.

## Trust Limit

The witness trusts a verified account token alone and keeps no device list. What follows from that:

- Someone holding the account's sign-in session can purge the account's key history, register first keys and publish a custodian binding.
- The 72-hour rule in `blue.catbird.partridge.purgeMailbox.json` is enforced by the delivery service and not by the witness.
- `promotionSig` is accepted but not verified by the witness.

Device claims, which would let the witness check that a request comes from one of the account's devices, are planned after launch. Until they exist, no client may treat the witness as a source of account keys.

## Caller Authentication

Account-scoped routes require `Authorization: Bearer <token>`, where the token is an AT Protocol service-auth JWT from the calling account's PDS. The caller is the token's verified issuer. A `did` in the body or query is optional and must equal that issuer (`403 Forbidden` otherwise). The `x-catbird-did` and `x-caller-did` headers are ignored.

- The signature must verify against the `#atproto` key in the issuer's DID document, `aud` must be this service's DID, either alone or followed by `#labyrinth_witness`, and `lxm` must be the NSID of the route being called.
- `jti` is required and works once, so every attempt, including a retry, needs a new token. A token may live for at most 120 seconds.
- Any failure, including a failed DID lookup, returns `401` before the request body is parsed or any state changes.

See [Caller authentication](../README.md#caller-authentication) for what this does not protect against, and for the rule that the service runs as a single instance.

The epoch-head and custodian-binding signature checks still apply in addition to the token.

## HTTP & XRPC Surface (`blue.catbird.partridge.*`)

| Route | Method | Caller | Purpose |
|---|---|---|---|
| `/.well-known/did.json` | `GET` | Public | Publishes `{serviceDid}`, Multikey `#labyrinth-witness-1`, and `#labyrinth_witness` (`LabyrinthWitness`) service endpoint |
| `/health` | `GET` | Public | `200 {"status":"ok"}` when the database can be read, otherwise `503 {"status":"unavailable"}` |
| `/xrpc/blue.catbird.partridge.publishEpochHead` | `POST` | Account token | Verifies and appends the next `EpochPublic` head (or genesis `floor + 1` after purge), returning `witnessSignature` |
| `/xrpc/blue.catbird.partridge.getEpochHead` | `GET` | Public | Returns the requested or latest `epoch`, contiguous verified `chain`, `floorSeq`, and `witnessSignature` |
| `/xrpc/blue.catbird.partridge.purgeMailbox` | `POST` | Account token | Raises `epoch_head_floors` for an account DID and deletes prior heads, returning `restartEpochNumber` |
| `/xrpc/blue.catbird.partridge.publishCustodianBinding` | `POST` | Account token | Verifies the latest epoch, monotonic `share_generation` + `prev_custodian_did` and account-device Ed25519 signature, returning `witnessSignature` |
| `/xrpc/blue.catbird.partridge.getCustodianBinding` | `GET` | Public | Returns the latest witnessed `RecoveryCustodianBinding` and `witnessSignature` |

## Configuration & Key Management

- `LABYRINTH_WITNESS_BIND` (default `127.0.0.1:8081`): local socket bind address. Binding to loopback does **not** overwrite the published DID document endpoint.
- `LABYRINTH_WITNESS_DID` (default `did:web:witness.catbird.blue`): service DID. By default, `/.well-known/did.json` advertises the derived `https://` origin.
- `LABYRINTH_WITNESS_PUBLIC_ENDPOINT` (optional): explicit `https://` override for the DID document `serviceEndpoint`. Non-HTTPS values are rejected at startup.
- `LABYRINTH_WITNESS_SIGNING_KEY_FILE`: path to a regular file with `0600` permissions on Unix containing the 32-byte Ed25519 signing seed (raw 32 bytes or 64 hex chars). `LABYRINTH_WITNESS_SIGNING_KEY_HEX` is accepted as an alternative when no key file is set, and is never written to SQLite.
- `LABYRINTH_WITNESS_DB` (required): SQLite database path. The service refuses to start without it, so a missing setting cannot leave it running on a database that disappears at the next restart. Use `:memory:` for a throwaway run. Newly created files use `0600` permissions on Unix; existing files permitting group or world access fail startup.
- **Legacy key migration (`LABYRINTH_WITNESS_SCRUB_LEGACY_KEYS=1`):** Startup fails closed if an existing SQLite database contains plaintext rows in the legacy `witness_config` table. Export the key to a `0600` key file, then restart once with `LABYRINTH_WITNESS_SCRUB_LEGACY_KEYS=1` to delete and drop `witness_config`, run `VACUUM`, and truncate the WAL.

## Running It

The service finishes open requests and exits cleanly on `SIGTERM` and Ctrl-C. [`deploy/`](../deploy/README.md) has the systemd unit and the steps to install, back up, restore and update it.

## Embedding & Testing

`WitnessServer::start_ephemeral(service_did, db_path_or_mem, key_resolver)` launches an in-process loopback server on `127.0.0.1:0` for integration and fault-injection suites (`cargo test -p labyrinth-witness`). `key_resolver` supplies the accounts' signing keys. Tests get a fixed one, and matching tokens, from the `test-support` feature of `labyrinth-service-auth`.

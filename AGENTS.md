# AGENTS.md (`labyrinth` / Partridge workspace)

Engineering and coding-agent guidelines for the `labyrinth` workspace.

## Naming & Wire Namespace Contract

- **Repository & Cargo packages:** Currently named **`labyrinth`** (`labyrinth`, `labyrinth-protocol`, `labyrinth-service-auth`, `labyrinth-witness`, `labyrinth-recovery`). A coordinated crate and repository rename to **`partridge`** is planned; do **not** rename Cargo package names in isolation without updating sibling path dependencies in `catbird-mls`, `catbird-mls-web`, `CatbirdMLSCore` (`apple-artifact-manifest.py` / `rebuild-ffi.sh`), `catmos`, and CI workflows.
- **Wire & Lexicon namespace:** Already cut over on `main` (`partridge-cutover-20261214`, PR `#30`) to **`blue.catbird.partridge.*`** defined in `../PetrelCatbird/lexicons/blue/catbird/partridge/`. Never introduce new `blue.catbird.labyrinth.*` NSIDs, Space URIs, or XRPC endpoints.

## Workspace Crates & Safety Rules

All five crates use `edition = "2024"`, `rust-version = "1.88"`, and enforce **`#![forbid(unsafe_code)]`** in every library and binary target (`52be84e210df`):

1. **`labyrinth` (root):** Sans-I/O protocol engine (`aead`, `hpke`, `epoch`, `mek`, `message`, `vault_key_table`, `recovery_code`, `virtual_device`, `otc`, `deletion`, `attachment`, `fingerprint`), `blue.catbird.partridge.*` record codecs (`src/records/`), async storage traits (`Send + Sync` native, `?Send` on `wasm32`), `SpaceMailboxStore` / `SpaceThreadStore`, `CompositeDirectory`, and `CircleOwnerState` / `ReadState` (`src/client/{circle_roster,circle_ops,owner_state}.rs`).
2. **`labyrinth-protocol` (`labyrinth-protocol/`):** Zero-secrets shared verification and transit primitives: `I13` ES256 receipt & blinded `archive_commitment` checks, `EpochPublicHeader` hash chains + `membersHash` + `PARTRIDGE-PROMOTE-V1:` `promotionSig`, `0xFF02` MLS leaf epoch-floor extension codec (`leaf_extension.rs`), `SequencerReceiptKeyBinding`, `MemberDeviceKeyBinding`, `RecoveryCustodianBinding`, and V3 hybrid-PQ recovery-share transit (`X25519 + ML-KEM-768`, `recovery_transit.rs`). (Space read capability derivation lives in `atproto-spaces::capability::derive_space_read_capability_keypair`.)
3. **`labyrinth-witness` (`labyrinth-witness/`):** Standalone Axum + SQLite transparency witness (`#labyrinth_witness`, `CB-47`) serving `blue.catbird.partridge.{publishEpochHead,getEpochHead,purgeMailbox,publishCustodianBinding,getCustodianBinding}` and `/.well-known/did.json`.
4. **`labyrinth-recovery` (`labyrinth-recovery/`):** Standalone Axum + SQLite + fsynced HMAC external-tombstone custodian (`#labyrinth_recovery`, `CB-48`) serving `blue.catbird.partridge.{getRecoveryShareCapabilities,putRecoveryShare,getRecoveryShare,deleteRecoveryShare,listRecoveryShares}` with per-DID/per-IP rate limiting and V3 hybrid-PQ share transit sealing.
5. **`labyrinth-service-auth` (`labyrinth-service-auth/`):** Caller authentication for the two services: `CallerAuth` wraps Petrel's `ServiceAuthVerifier`, and `network_key_resolver` looks up signing keys. Every account-scoped handler MUST call `CallerAuth::verify` with its own route NSID before it parses the body or touches state, and use the returned DID as the account. Never take the caller from another header, the body or the query. The `test-support` feature mints tokens and forged requests for tests only.

## Sibling Dependencies

Cargo resolves two sibling repositories beside `labyrinth/` (matching revisions pinned in `.github/workflows/ci.yml`):
- `../Petrel` (`rust/petrel-spaces`, `rust/petrel-crypto`, `rust/petrel-atproto`)
- `../catbird-atproto` (`atproto-spaces`)

## Key Protocol & Verification Invariants

- **5-Plane Decoupling (`CB-44`–`CB-48`):** The target design separates history services from delivery. Current `mls-ds` builds retain compatibility handlers. Conversation shards use owner authority (`at:space/{writerDid}/blue.catbird.partridge.conversation/{id}-{gen}`) with Ed25519 `catbird-space-read-cap+jwt` capability exchange (`CB-45`–`CB-46`), directory lookups cross-check public PDS `mailboxKeys` against `#labyrinth_witness` (`CB-47`), v3 share custody uses `#labyrinth_recovery` bound via witnessed `RecoveryCustodianBinding` (`CB-48`), and historical `I13` receipts verify offline against archived `SequencerReceiptKeyBinding` ranges (`CB-44`).
- **Workstream D (`#32`) & Control-Seq Markers (`#31`):** Outbound committed archives use **v6 MLS-bound `AES-256-DNDK-GCM` AAD**, archive encrypted control-seq markers so `missing_receipt_seqs` distinguishes control entries from missing messages, enforce `0xFF02` MLS leaf rollback floors, and support explicit Hard Shred via GGM `VaultKeyTable`.
- **`CircleOwnerState` approved roster:** Only an account approved in `CircleOwnerState.roster` may receive a Circle key, and only from its `historyFrom` version. A server-supplied list may narrow recipients, never widen them. Every merge tie resolves toward less access. A decision that ends or withholds access must owe a key version above any version already owed. Keep the rules in `src/client/circle_roster.rs` pure, and free of CBMC-unfriendly `Iterator::flatten` constructs, so the Kani proofs in `src/client/circle_roster_proofs.rs` run against production code.
- **Confidentiality Gate (`D10_CONFIDENTIALITY`):** Never write internal review tokens in comments, docs, or commit messages; use public identifiers (`CB-1`–`CB-48`, `I1`–`I16`, `D-1`–`D-10`, `O1`–`O13`).

## Build, Test & Deep Verification Commands

### Pre-commit Hooks

Install [`lefthook`](https://github.com/evilmartians/lefthook) and activate the repo hooks (`lefthook.yml`) to run merge-conflict, `cargo fmt --all -- --check`, and `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` checks locally on staged `.rs` changes:

```bash
brew install lefthook
# or: go install github.com/evilmartians/lefthook@latest

lefthook install
```

```bash
# Tier-1 format, clippy (all 5 workspace crates), and release tests
cargo fmt --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release
cargo test --release --all-features

# wasm32 portability check for sans-I/O & Space client crates
cargo check -p labyrinth -p labyrinth-protocol --target wasm32-unknown-unknown

# Frozen v2/v3 recovery-code vector reproduction
python3 tests/check_recovery_code_v3_vectors.py
```

### Tier-2 Verification (`.github/workflows/verification-deep.yml`)

- **Stateful & mixed-version proptests:** `PROPTEST_CASES=2000 CARGO_PROFILE_DEV_OPT_LEVEL=3 cargo test --locked --test proptest_owner_state_machine --test mixed_version_owner_state_proptest --test mutants_owner_state_killers`
- **Quint ITF replay:** `cargo test --release --test quint_itf_replay` (`tests/fixtures/labyrinth_backup.itf.json`, `labyrinth_circles.itf.json`)
- **Miri (`nightly-2026-08-21`):** strict-provenance checks across `client::circle_roster`, `padding`, `aead::dndk_gcm`, `otc`, `recovery_code`, and `labyrinth-protocol` `archive_commitment`.
- **`cargo-mutants` (`27.1.0`):** `cargo mutants --in-place` (enforces 0 missed and 0 timeout mutants).
- **Constant-time `dudect` & secret hygiene:** `CATBIRD_RUN_DUDECT_CI=1 cargo test --release --locked --test secret_hygiene_and_dudect -- --nocapture --test-threads=1`.

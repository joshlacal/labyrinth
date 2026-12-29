# labyrinth (`blue.catbird.partridge.*`)

Post-quantum encrypted message-history backup, multi-device recovery, and Circles `CircleOwnerState` CRDT workspace for Catbird's MLS chat on the AT Protocol (adapted from Meta's **Labyrinth 1.1 / Minos** whitepaper as the Catbird profile).

## Naming & Wire Namespace (`labyrinth` crate vs. `blue.catbird.partridge.*`)

- **Crate & repository name:** Currently **`labyrinth`** (Cargo workspace members: `labyrinth`, `labyrinth-protocol`, `labyrinth-service-auth`, `labyrinth-witness`, `labyrinth-recovery`), with a planned crate/repository rename to **`partridge`** for naming consistency with `catbird`, `petrel`, and `swan`.
- **Active wire & lexicon namespace:** Already cut over on `main` (`partridge-cutover-20261214`, PR `#30`) to **`blue.catbird.partridge.*`** ([`PetrelCatbird/lexicons/blue/catbird/partridge/`](https://github.com/joshlacal/PetrelCatbird/tree/main/lexicons/blue/catbird/partridge)), including post-OAuth stateless QR Partridge device handoff, `PARTRIDGE-PROMOTE-V1:` `promotionSig`, and WebAuthn `rpId` binding.
- **Zero `unsafe` code:** Every crate and binary in this workspace enforces `#![forbid(unsafe_code)]`.

## Documentation

- [Agent & engineering guidelines](AGENTS.md)
- [5-plane `mls-ds` decoupling architecture (`CB-44`–`CB-48`)](docs/DECOUPLING_ARCHITECTURE.md) and [decoupled service contracts](docs/MLSDS_BACKEND.md)
- [Owner-authority conversation shards in Spaces](docs/SPACE_CONVERSATIONS.md) and [protocol profile (`SPEC.md`)](docs/SPEC.md)
- Published mdBook guide: <https://joshlacal.github.io/labyrinth/> and rustdoc API reference: <https://joshlacal.github.io/labyrinth/api/labyrinth/>

**Status: Catbird 1.0 Baseline (unaudited).** Powers encrypted message-history backup, multi-device recovery, and Circles state across `catbird-mls`, `CatbirdMLSCore v1.5.48`, and `catbird-mls-web`. The crates are not yet published to `crates.io` and have not yet undergone an independent third-party cryptographic audit.

## 5-Plane Architecture (`CB-44`–`CB-48`)

MLS keeps live messages end-to-end encrypted in transit, but deletes historical epoch secrets for forward secrecy. This workspace adds an encrypted per-account **personal mailbox Space** (`at:space/{did}/blue.catbird.partridge.mailbox/self`) and **owner-authority conversation shards** (`at:space/{writerDid}/blue.catbird.partridge.conversation/{conversationId}-{generation}`) stored in AT Protocol Spaces.

The service split lets operators run the following roles separately. The current delivery service still mounts [Partridge handlers](https://github.com/joshlacal/mls-ds/tree/main/server/src/handlers/labyrinth) and a Space host, and links `labyrinth-protocol`. Clients can still fall back to their home delivery service. See [deployment status](docs/MLSDS_BACKEND.md).

1. **Live MLS Sequencing (`mls-ds` / `#mls_ds`, `CB-44`):** Performs only RFC 9420 MLS delivery, push wakes, and `I13` ES256 receipt signing (`{sequencerDid}#mls-receipt-N`). Clients archive epoch-scoped `SequencerReceiptKeyBinding` and `MemberDeviceKeyBinding` records so cold restore verifies historical `I13` receipts and `[CB-27]` sender attestations completely offline, including across multi-DS sequencer migrations.
2. **Owner-Authority Conversation Shards & Space Storage (`#atproto_spaces` / member PDSes, `CB-45`–`CB-46`):** Each writer stores its MEKs, message batches, encrypted control-seq markers (`#31`), redactions, and attachment manifests on its own PDS or standalone `atproto-spacesd` sidecar. Peers authenticate reads directly to `{writerDid}`'s Space host using deterministic Ed25519 `catbird-space-read-cap+jwt` capability proofs derived from the generation secret (`atproto_spaces::capability::derive_space_read_capability_keypair`), never exposing plaintext member DID lists to Space ACLs. Unreachable peer shards during restore surface exact `missing_receipt_seqs` and merge verified `ownerBatch` checkpoints.
3. **Epoch & Custodian Transparency Witness ([`labyrinth-witness`](labyrinth-witness/README.md) / `#labyrinth_witness`, `CB-47`):** Standalone Axum + SQLite witness service enforcing monotonic `EpochPublic` hash chains and `RecoveryCustodianBinding` transitions. `CompositeDirectory` cross-checks public PDS `blue.catbird.partridge.mailboxKeys` records against `#labyrinth_witness` (with offline-tolerant own-chain verification on cold restore), reinforced inside MLS groups by the **`0xFF02` leaf capability floor** (`Workstream D`, `#32`).
4. **Hybrid-PQ v3 Share Custody ([`labyrinth-recovery`](labyrinth-recovery/README.md) / `#labyrinth_recovery`, `CB-48`):** Standalone rate-limited custodian storing KEK-encrypted 32-byte v3 recovery shares with an fsynced HMAC-authenticated external tombstone journal, bound via witnessed `RecoveryCustodianBinding` (never pinned to `#mls_ds`) and sealed in transit under single-use 1,216-byte hybrid-PQ `X25519 + ML-KEM-768` ephemeral keys (`Rule I16`).
5. **Client & Sans-I/O Protocol Core (`labyrinth` & `labyrinth-protocol`):** Pure state machines and cryptographic primitives usable across native (`Send + Sync`) and `wasm32-unknown-unknown` (`?Send`).

## Cryptographic Primitives & Workstream D (`#32`)

- **v6 MLS-bound `AES-256-DNDK-GCM` AAD (`#32`):** Key-committing `AES-256-DNDK-GCM` (`KC_Choice = 1`, 24-byte nonce, suite byte `0x02`) with PADMÉ padding and v6 AAD binding MLS group, epoch, and message coordinates directly into archived ciphertexts (retaining backward read support for earlier owner/sender formats).
- **GGM `VaultKeyTable` & Explicit Hard Shred (`#32`, `src/vault_key_table.rs`):** Puncturable GGM pseudorandom tree derivation enabling explicit per-message cryptographic Hard Shred forward erasure alongside cooperative signed `blue.catbird.partridge.authorRedaction` unsends (`CB-38`).
- **`0xFF02` MLS Leaf Epoch-Floor Codec (`#32`, `labyrinth-protocol/src/leaf_extension.rs`):** Serializes and validates Partridge epoch-floor, genesis-ID, and `pk_hash` commitments carried in MLS `LeafNode` extension `0xFF02` to defeat directory rollback even under PDS + witness collusion.
- **Hybrid Post-Quantum Key Establishment (`I16`):** **Hawk HPKE** (`X25519 + ML-KEM-768`, standard mode for MEK distribution and PSK mode with `distPsk` for `EpochMember.encryptedEntropy`), **CPace + ephemeral ML-KEM-768** 6-digit device pairing (`src/otc.rs`), and **V3 hybrid-PQ recovery-share transit** (`X25519 + ML-KEM-768`).
- **Device Attestation & Signatures:** `Ed25519` MLS chat-device transport attestation (`[CB-3]`, `[CB-18]`, `PARTRIDGE-PROMOTE-V1:` `promotionSig`) and `XEdDSA` (`0x30` physical / `0x32` virtual / `0x31` auth) mailbox epoch signatures.
- **Elliptic-Quadric 3-Erasure Recovery Codes (`[CB-12]`, `src/recovery_code.rs`):** 40-character codes over a homoglyph-mapped 32-symbol alphabet using a 4×38 parity-check matrix constructed from points on the elliptic quadric $x_1 = a^2 + ab + b^2$ in $\mathrm{PG}(3, 32)$ ($\gamma = 6 + \omega \in \mathrm{GF}(1024)$), guaranteeing linear independence of every 3-column subset to correct up to 3 typos/erasures.
- **`CircleOwnerState` approved roster (`src/client/circle_roster.rs`):** The owner-approved member list of an encrypted Circle. Server-supplied member lists can narrow the recipients of a key but never widen them. The merge is commutative, associative and idempotent, and ties resolve toward less access. Proved under Kani and covered by property tests, mutation tests and a Quint model replay.

## Workspace Layout

| Path | What it does |
|---|---|
| `src/aead/`, `src/hpke/`, `src/sign.rs`, `src/padding.rs`, `src/vault_key_table.rs` | `AES-256-DNDK-GCM` (v6 MLS-bound AAD), `AES-GCM-Extended`, `Hawk HPKE` (`X25519 + ML-KEM-768`), `XEdDSA` & `Ed25519`, `PADMÉ` padding, GGM `VaultKeyTable` Hard Shred. (The paper's ORF is retired, `SPEC §3.6`.) |
| `src/device.rs`, `src/epoch/`, `src/mailbox.rs` | Devices, epoch opening/chaining, `membersHash`, mailbox keypairs, and epoch heads |
| `src/recovery_code.rs`, `src/virtual_device/`, `src/otc.rs` | `GF(32)` elliptic-quadric recovery codes (v2 & v3), virtual-device bundles, WebAuthn Passkey PRF (`rpId`-bound), `CPace + ML-KEM-768` 6-digit OTC |
| `src/mek/`, `src/message.rs` | MEK distribution and opening; owner-mode and sender-mode v6 MLS-bound message encryption and control-seq markers |
| `src/records/` | AT Protocol record types for `blue.catbird.partridge.*` lexicons |
| `src/store/` | Async traits (`MailboxStore`, `ThreadStore`, `MailboxDirectory`, `KeyPublisher`), `MemoryBackend`, `PdsDirectory`/`PdsPublisher`, and `SpaceMailboxStore` / `SpaceThreadStore` / `MemorySpaceHost` |
| `src/client/` | `Labyrinth` client, `CompositeDirectory` (PDS × `#labyrinth_witness` + offline own-chain fallback), multi-shard + `ownerBatch` gap rescue, and `CircleOwnerState` / `ReadState` CRDTs |
| `labyrinth-protocol/` | Zero-secrets verifier & transit crate (`I13` receipts, `EpochPublicHeader` + `promotionSig`, `0xFF02` leaf extension codec, `SequencerReceiptKeyBinding`, `MemberDeviceKeyBinding`, `RecoveryCustodianBinding`, V3 hybrid-PQ share transit) |
| `labyrinth-service-auth/` | Service-token caller authentication shared by the two standalone services |
| `labyrinth-witness/` | Standalone HTTP + SQLite epoch-head and `RecoveryCustodianBinding` transparency witness (`#labyrinth_witness`) |
| `labyrinth-recovery/` | Standalone HTTP + SQLite + fsynced external-tombstone v3 recovery-share custodian (`#labyrinth_recovery`) |
| `../PetrelCatbird/lexicons/blue/catbird/partridge/` | Active `blue.catbird.partridge.*` record and XRPC lexicons; clone PetrelCatbird beside this repository, or set `PARTRIDGE_LEXICON_DIR`, to run the tests |

**We do not claim wire compatibility with Meta's Messenger.** Meta publishes no test vectors; Catbird's vectors live in `tests/vectors/` and `tests/fixtures/`.

## Caller Authentication

`labyrinth-recovery` and `labyrinth-witness` identify the caller of an account-scoped route by a verified AT Protocol service token (`labyrinth-service-auth`). The token must be signed by the account's `#atproto` key, addressed to that service, bound to the route's NSID, used once, and valid for at most 120 seconds. No other header, and no `did` in the request, identifies a caller.

Each service accepts exactly two audience (`aud`) forms: its DID alone, or its DID with its own service ID (`did#labyrinth_recovery` or `did#labyrinth_witness`). The IDs match the service entries in each `/.well-known/did.json`. The second form lets an app ask for a narrow OAuth `rpc` permission, which names one service, instead of a wildcard.

These routes stay public: `/.well-known/did.json` on both services, `getRecoveryShareCapabilities` on recovery, and `getEpochHead` and `getCustodianBinding` on the witness.

Limits:

- **A PDS session is enough to act for its account.** Anyone who holds the account's PDS session, or its signing key, can obtain these tokens. On the recovery service they can store, list and delete shares; releasing a share also needs the fetch token. On the witness they can purge the account's epoch history, register its first keys and publish a custodian binding, and `promotionSig` is accepted but not verified. Do not treat the witness as a source of account keys. See [the witness trust limit](labyrinth-witness/README.md#trust-limit).
- **No device-signed claim is checked.** The services have no table of an account's devices. Device claims are planned after launch.
- **Run each service as a single instance.** Used tokens are remembered in process memory. A second instance would accept a token the first has already seen, and a token used just before a restart can be replayed until it expires (at most 120 seconds plus 5 seconds of clock skew).
- **A replaced signing key can work for up to 5 more minutes**, because fetched keys are cached for that long. An expired entry is never used, so an account whose DID document cannot be fetched is refused.

## Running the Tests

Clone `Petrel` and `catbird-atproto` beside `labyrinth/` (Rust `1.88+`, `edition = "2024"`):

```bash
cargo test --release                  # release mode keeps ML-KEM and GF(32) recovery-code tests fast
cargo test --release --workspace      # adds the protocol, service-auth, witness and recovery crates
cargo test --release --all-features   # includes sim fault-injection paths
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --check
```

### Pre-commit Hooks

Install [`lefthook`](https://github.com/evilmartians/lefthook) and enable the repository hooks (`lefthook.yml`) to run merge-conflict, `cargo fmt --all -- --check`, and `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` checks on staged Rust changes:

```bash
brew install lefthook
# or: go install github.com/evilmartians/lefthook@latest

lefthook install
```

Key suites include `tests/workstream_d_vault_hardening.rs` (`0xFF02`, v6 MLS-bound AAD, GGM `VaultKeyTable` Hard Shred), `tests/control_seq_markers.rs` (gap-free `I13` control-seq markers), `tests/partridge_hardening.rs`, `tests/decoupling_core.rs`, `tests/proptest_owner_state_machine.rs` & `tests/mixed_version_owner_state_proptest.rs` (`CircleOwnerState` CRDTs), `tests/quint_itf_replay.rs`, `tests/secret_hygiene_and_dudect.rs`, `tests/recovery_code_v3.rs`, and `tests/lexicon_records.rs`. Tier-2 CI (`.github/workflows/verification-deep.yml`) runs Kani CBMC proofs, Miri strict provenance, `cargo-mutants` (0 survivors), `PROPTEST_CASES=2000`, and macOS release `dudect` Welch t-tests.

## Security Caveats & Residual Limitations

- **Unaudited public baseline:** An external third-party cryptographic audit remains outstanding.
- **Epoch truncation (`[CB-28]`, `[CB-47]`):** Detected whenever `#labyrinth_witness` is independent of the mailbox Space host (`CompositeDirectory`), and bounded within active MLS conversations by the `0xFF02` MLS leaf epoch floor (`Workstream D`).
- **Public enrollment signal (`[CB-19]`):** Publishing `blue.catbird.partridge.mailboxKeys` in the public PDS repo reveals that an account uses Partridge backup and when epochs rotate.
- **Removed chat devices (`[CB-27]`, `[CB-44]`):** Messages and MEKs signed by a chat device that was later removed verify when an `I13` sequencer receipt orders them before the device's removal window (`MemberDeviceKeyBinding` / `SequencerReceiptKeyBinding`). Addressing a new MEK always requires a currently active device.
- **Deletion vs. Hard Shred (`[CB-38]`, `#32`):** Author unsend (`blue.catbird.partridge.authorRedaction`) is cooperative across peer witness shards, whereas explicit Hard Shred puncturing in `VaultKeyTable` destroys local/vault key material for targeted messages; copies already decrypted by peers or retained in host-level storage snapshots outside key puncture scope remain bounded by host retention.
- **Client state is secret (`[CB-30]`):** `Labyrinth::export_state()` contains private device keys, epoch roots, `VaultKeyTable` secrets, and MEKs; store it only in SQLCipher or platform keychains.

## References

- Labyrinth v1 whitepaper (Dec 2023): <https://engineering.fb.com/wp-content/uploads/2023/12/TheLabyrinthEncryptedMessageStorageProtocol_12-6-2023.pdf>
- Labyrinth v1.1 / Minos whitepaper (Apr 2026): <https://engineering.fb.com/wp-content/uploads/2026/05/Minos-Updates-2026-Encrypted-Backups-White-Paper.pdf>
- AES-256-DNDK-GCM: <https://datatracker.ietf.org/doc/draft-gueron-cfrg-dndkgcm/>
- CPace: <https://datatracker.ietf.org/doc/draft-irtf-cfrg-cpace/>
- XEdDSA: <https://signal.org/docs/specifications/xeddsa/>

## License

MIT OR Apache-2.0, at your option (`LICENSE` / `LICENSE-MIT` and `LICENSE-APACHE`).

# Architecture

Partridge / Labyrinth (`labyrinth` workspace, wire namespace `blue.catbird.partridge.*`) separates encrypted history into isolated planes so that no single server holds everything and `mls-ds` holds zero history-backup state (`CB-44`–`CB-48`).

```text
             ┌───────────────────────── a Catbird device ──────────────────────────┐
             │  catbird-mls (MLS chat)  ──archive/restore──▶  labyrinth::Labyrinth │
             │  (0xFF02 floor, QR, FFI)                        (sans-I/O, #![forbid(unsafe_code)]) │
             └───────┬──────────────────────┬───────────────────────┬──────────────┘
                     │ store traits         │                       │
        ┌────────────▼───────────┐ ┌────────▼────────────────┐ ┌──────▼─────────────────┐
        │ Personal mailbox Space │ │ Owner-authority shards  │ │ Directory & Custody    │
        │ PDS / atproto-spacesd  │ │ PDS / atproto-spacesd   │ │  • public PDS repo:    │
        │  devices, epochs,      │ │  each writer hosts its  │ │    partridge.mailboxKeys│
        │  recovery bundles,     │ │  own MEKs, v6 batches,  │ │  • labyrinth-witness:  │
        │  ownerBatch, bindings, │ │  control-seq markers,   │ │    epoch & custodian   │
        │  ReadState, Circles    │ │  unsends, attachments   │ │  • labyrinth-recovery: │
        │  CircleOwnerState CRDT │ │  (Ed25519 read cap JWT) │ │    v3 PQ share custody │
        └────────────────────────┘ └─────────────────────────┘ └────────────────────────┘
                 private                 capability-read             witness / custody
```

## The three kinds of state

**1. The personal mailbox.** Every account (an AT Protocol DID) has one mailbox stored in a personal Space on its own PDS or `#atproto_spaces` sidecar (`atproto-spacesd`) at `at:space/<did>/blue.catbird.partridge.mailbox/self`. It holds the account's enrolled devices, its chain of *epochs* (rotating whenever a device is removed), encrypted *recovery bundles*, an encrypted *owner archive* of history (including periodic `ownerBatch` checkpoints, `CB-45`), archived `SequencerReceiptKeyBinding` / `MemberDeviceKeyBinding` metadata (`CB-44`), GGM `VaultKeyTable` Hard Shred state (`#32`), and encrypted multi-device CRDT records (`readState` and `circleOwnerState`, `#28`). Only the account's own devices can write here.

**2. Owner-authority conversation shards (`CB-45`, `CB-46`).** Each writer stores its outbound MEK distributions, immutable v6 MLS-bound `AES-256-DNDK-GCM` message batches (`#32`), encrypted control-seq markers (`#31`), signed unsends, and attachment manifests in its own owner-authority shard `at:space/{writerDid}/blue.catbird.partridge.conversation/{conversationId}-{generation}` hosted on its PDS or `atproto-spacesd`. Rather than uploading plaintext member lists into Space ACLs, members derive a deterministic Ed25519 capability keypair from the generation secret (`catbird.labyrinth.space-read-cap.v1`) and exchange a short-lived `catbird-space-read-cap+jwt` directly at each peer writer's Space host (`com.atproto.space.authorizeSpaceSync`).

**3. The directory & MLS `0xFF02` floor (`CB-47`, `#32`).** To encrypt history for a peer, a sender needs that peer's current mailbox public keys. Each account publishes them twice: as `blue.catbird.partridge.mailboxKeys` records in its **public** PDS repo, and on `#labyrinth_witness`'s (`labyrinth-witness`) append-only epoch-head chain. Readers use `CompositeDirectory`, which accepts a peer's keys only when both copies agree exactly (with offline-tolerant own-chain verification on cold restore when the witness is unreachable), and MLS peers additionally enforce the `0xFF02` leaf capability epoch floor advertised in the MLS ratchet tree.

## Decoupled services (`CB-44` – `CB-48`)

`mls-ds` (`#mls_ds`) is **only** the MLS delivery service and `I13` receipt sequencer (`blue.catbird.chat.*`), with zero Partridge/Labyrinth handlers, zero Space tables, and zero `labyrinth-protocol` dependency. Non-MLS responsibilities live in three standalone services:

- **`atproto-spacesd` (`#atproto_spaces`)**: content-blind Proposal 0016 Space sidecar for vanilla PDSes (personal mailboxes and owner-authority conversation shards).
- **`labyrinth-witness` (`#labyrinth_witness`)**: standalone monotonic epoch-head and `RecoveryCustodianBinding` transparency witness (`CompositeDirectory` second copy).
- **`labyrinth-recovery` (`#labyrinth_recovery`)**: standalone rate-limited, V3 hybrid-PQ-sealed (`X25519 + ML-KEM-768`) recovery-share custodian with an fsynced external tombstone journal. See [Recovery](recovery.md).

## Inside the workspace

Every crate in the workspace enforces `#![forbid(unsafe_code)]`. The protocol layers do no I/O, running identically on native targets (`Send + Sync`) and in the browser (`wasm32`, `?Send`).

| Module / Crate | What it does |
|---|---|
| `aead`, `hpke`, `sign`, `padding`, `vault_key_table` | `AES-256-DNDK-GCM` (v6 MLS-bound AAD) & `AES-GCM-Extended`, `Hawk HPKE` (`X25519 + ML-KEM-768`), `XEdDSA` & `Ed25519`, `PADMÉ` padding, GGM `VaultKeyTable` Hard Shred |
| `device`, `epoch`, `mailbox` | Devices, opening and chaining epochs, `membersHash`, mailbox key pairs and epoch heads |
| `recovery_code`, `virtual_device`, `otc` | Elliptic-quadric `GF(32)` 3-erasure recovery codes, recovery bundles, WebAuthn Passkey PRF (`rpId`-bound), `CPace + ML-KEM-768` one-time codes |
| `mek`, `message` | MEK distribution and opening; owner-mode and sender-mode v6 MLS-bound message encryption and control-seq markers |
| `records` | AT Protocol record types for `blue.catbird.partridge.*` lexicons |
| `store` | Async storage traits, `MemoryBackend`, `PdsDirectory`/`PdsPublisher`, and `SpaceMailboxStore` / `SpaceThreadStore` |
| `client` | `Labyrinth` client, `CompositeDirectory`, multi-shard + `ownerBatch` gap rescue, and `CircleOwnerState` / `ReadState` CRDTs |
| `deletion`, `attachment`, `fingerprint` | Signed unsends, attachment ciphertext checks, safety numbers |
| `labyrinth-protocol` (workspace crate) | Shared zero-secrets verifiers & transit primitives: `I13` receipts, `EpochPublicHeader` + `promotionSig`, `0xFF02` leaf extension codec, `SequencerReceiptKeyBinding`, `MemberDeviceKeyBinding`, `RecoveryCustodianBinding`, `derive_space_read_capability`, V3 hybrid-PQ share transit |
| `labyrinth-witness` (workspace crate) | Standalone HTTP + SQLite epoch-head & `RecoveryCustodianBinding` witness service (`#labyrinth_witness`) |
| `labyrinth-recovery` (workspace crate) | Standalone HTTP + SQLite + external-tombstone V3 hybrid-PQ recovery-share custodian (`#labyrinth_recovery`) |

## Where the code that calls it lives

- Client side: `catbird-mls` `src/labyrinth/` (decoupled witness, recovery, PDS, and Space capability transports) and `src/client/{native_archive,native_archive_space,partridge_leaf_ext,qr_rendezvous}.rs`, plus `catbird-mls-web` `src/wasm_archive*.rs`.
- Server side: `atproto-spacesd` (`catbird-atproto/atproto-spacesd`), `labyrinth-witness` (`labyrinth/labyrinth-witness`), `labyrinth-recovery` (`labyrinth/labyrinth-recovery`), plus `mls-ds` strictly for MLS delivery and `I13` receipt signing.

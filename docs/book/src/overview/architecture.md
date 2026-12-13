# Architecture

Labyrinth has three kinds of state, and each lives in a different place so that no single server holds everything.

```text
             ┌───────────────────────── a Catbird device ──────────────────────────┐
             │  catbird-mls (MLS chat)  ──archive/restore──▶  labyrinth::Labyrinth │
             │                                                (no I/O of its own)  │
             └───────┬──────────────────────┬───────────────────────┬──────────────┘
                     │ store traits         │                       │
        ┌────────────▼───────────┐ ┌────────▼────────────────┐ ┌──────▼─────────────────┐
        │ Personal mailbox Space │ │ Owner-authority shards  │ │ Directory (two copies) │
        │ PDS / atproto-spacesd  │ │ PDS / atproto-spacesd   │ │  • public PDS repo:    │
        │  devices, epochs,      │ │  each writer hosts its  │ │    mailboxKeys         │
        │  recovery bundles,     │ │  own MEKs, batches,     │ │  • labyrinth-witness:  │
        │  owner archive,        │ │  unsends, attachments   │ │    epoch & custodian   │
        │  bindings, read state  │ │  (Ed25519 read cap)     │ │    witness chain       │
        └────────────────────────┘ └─────────────────────────┘ └────────────────────────┘
                 private                 capability-read               public
```

## The three kinds of state

**1. The personal mailbox.** Every account (an atproto DID) has exactly one mailbox, stored in a personal Space on its own PDS or `#atproto_spaces` sidecar (`atproto-spacesd`) at `at:space/<did>/blue.catbird.labyrinth.mailbox/self`. It holds the account's Labyrinth devices, its chain of *epochs* (the account-wide keys that rotate whenever a device is removed), encrypted *recovery bundles*, an encrypted *owner archive* of history (including periodic `ownerBatch` checkpoints, `CB-45`), archived `SequencerReceiptKeyBinding` / `MemberDeviceKeyBinding` metadata (`CB-44`), and encrypted multi-device state such as read position. Only the account's own devices can write here.

**2. Owner-authority conversation shards (`CB-45`, `CB-46`).** Each writer stores its outbound MEK distributions, immutable batches of encrypted messages, signed unsends, and attachment manifests in its own owner-authority shard `at:space/{writerDid}/blue.catbird.labyrinth.conversation/{conversationId}-{generation}` hosted on its PDS or `atproto-spacesd`. Rather than uploading plaintext member lists into Space ACLs, members derive a deterministic Ed25519 capability keypair from the generation secret (`catbird.labyrinth.space-read-cap.v1`) and authenticate `com.atproto.space.authorizeSpaceSync` directly against each peer writer's Space host.

**3. The directory (`CB-47`).** To encrypt history so that a peer can read it, a sender needs that peer's current mailbox public keys. Each account publishes them twice: as `blue.catbird.labyrinth.mailboxKeys` records in its **public** PDS repo, and on `#labyrinth_witness`'s (`labyrinth-witness`) append-only epoch-head chain. Readers use `CompositeDirectory`, which accepts a peer's keys only when both copies agree exactly (with offline-tolerant own-chain verification on cold restore when the witness is unreachable).

## Decoupled services (`CB-44` – `CB-48`)

`mls-ds` is **only** the MLS delivery service and `I13` receipt sequencer. It orders MLS entries, signs `I13` ES256 receipts, and serves MLS chat device / conversation-leaf views (`blue.catbird.chat.*`), with zero Labyrinth handlers, zero Space tables, and zero `labyrinth-protocol` dependency. The remaining non-MLS responsibilities are isolated in three standalone services:

- **`atproto-spacesd` (`#atproto_spaces`)**: content-blind Proposal 0016 Space sidecar for vanilla PDSes (personal mailboxes and owner-authority conversation shards).
- **`labyrinth-witness` (`#labyrinth_witness`)**: standalone monotonic epoch-head and `RecoveryCustodianBinding` transparency witness (`CompositeDirectory` second copy).
- **`labyrinth-recovery` (`#labyrinth_recovery`)**: standalone rate-limited, HPKE-sealed v3 recovery-share custodian with an fsynced external tombstone log. See [Recovery](recovery.md).

## Inside the crate

The protocol layers do no I/O. The client talks to storage only through four async traits, so the same code runs natively and in the browser (`wasm32`).

| Module | What it does |
|---|---|
| `aead`, `hpke`, `sign`, `padding`, `encoding` | Primitives: AES-256-DNDK-GCM and AES-GCM-Extended, Hawk HPKE (X25519 + ML-KEM-768), XEdDSA and Ed25519, PADMÉ padding, KDF helpers |
| `device`, `epoch`, `mailbox` | Devices, opening and chaining epochs, mailbox key pairs and epoch heads |
| `recovery_code`, `virtual_device`, `otc` | Recovery codes with typo correction, recovery bundles, the passkey wrap, one-time codes |
| `mek`, `message` | MEK distribution and opening; owner-mode and sender-mode message encryption |
| `records` | atproto record types for every lexicon |
| `store` | The storage traits (`MailboxStore`, `ThreadStore`, `MailboxDirectory`, `KeyPublisher`), an in-memory backend, the public `mailboxKeys` publisher, and the Space stores |
| `client` | `Labyrinth`, the high-level client a chat app calls, and `CompositeDirectory` |
| `deletion`, `attachment`, `fingerprint` | Signed unsends, attachment ciphertext checks, safety numbers |
| `labyrinth-protocol` (workspace crate) | Shared zero-secrets verifiers for `I13` receipts, epoch-head chains, `SequencerReceiptKeyBinding`, `MemberDeviceKeyBinding`, `RecoveryCustodianBinding`, and `derive_space_read_capability` |
| `labyrinth-witness` (workspace crate) | Standalone HTTP + SQLite epoch-head & `RecoveryCustodianBinding` witness service (`#labyrinth_witness`) |
| `labyrinth-recovery` (workspace crate) | Standalone HTTP + SQLite + external-tombstone HPKE v3 recovery-share custodian (`#labyrinth_recovery`) |

## Where the code that calls it lives

- Client side: catbird-mls `src/labyrinth/` (session wiring, the mls-ds transport) and `src/client/native_archive*.rs` (the production archive and the authenticated Space reader).
- Server side: `atproto-spacesd` (`catbird-atproto/atproto-spacesd`), `labyrinth-witness` (`labyrinth/labyrinth-witness`), `labyrinth-recovery` (`labyrinth/labyrinth-recovery`), plus `mls-ds` strictly for MLS delivery and `I13` receipt signing.

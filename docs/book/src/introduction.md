# Labyrinth (`blue.catbird.partridge.*`) for Catbird

Catbird's chat is end-to-end encrypted with MLS (the Messaging Layer Security protocol, RFC 9420). MLS protects messages in transit between the devices that are in a conversation at that moment. It does not, by itself, give a new phone, a reinstalled app or a restored account the conversation's earlier messages.

**Labyrinth** (active wire and lexicon namespace **`blue.catbird.partridge.*`**, planned crate/repository rename to **`partridge`**) fills that gap. It is a `#![forbid(unsafe_code)]` Rust workspace adapting Meta's *Labyrinth Encrypted Message Storage Protocol*, version 1.1, for Catbird's MLS chat and encrypted Circles on AT Protocol. It keeps an encrypted archive of chat history that only the account's own enrolled devices, or a recovery method the user set up, can open. The servers that store the archive see ciphertext and bounded metadata, which [the security model](overview/security-model.md) lists exactly.

> **Status: Catbird 1.0 Baseline (unaudited).** Ships in Catbird 1.0 (`CatbirdMLSCore v1.5.48`, `catbird-mls`, `catbird-mls-web`) alongside OpenMLS `0.10.0-rc.1` (`0x0010`), backing up `I13` receipt-bound chat history into AT Protocol Spaces under `blue.catbird.partridge.*` with v6 MLS-bound `AES-256-DNDK-GCM` AAD, `0xFF02` MLS leaf rollback floors, and explicit Hard Shred. It has not yet been independently audited by an external third party.
>
> We do **not** claim wire compatibility with Meta's Messenger implementation. Meta publishes no test vectors; ours are in `tests/vectors/` and `tests/fixtures/`.

## Who this book is for

- **Readers and security reviewers** who want to know what Partridge / Labyrinth protects, what it does not, and where each guarantee comes from. Start with [Architecture](overview/architecture.md) and the [Security model](overview/security-model.md).
- **Developers** integrating the client or running the decoupled services. Start with [Building and testing](guide/building.md) and [Using the client](guide/integrating.md).
- **Protocol reviewers** who want every byte. The [protocol profile](reference/SPEC.md) fixes every choice the whitepaper leaves open, tagged **[CB-n]**, and the [decision log](reference/DECISIONS.md) records why.

## How the 5-plane architecture fits into Catbird (`CB-44`–`CB-48`)

| Component | Role |
|---|---|
| [`catbird-mls`](https://github.com/joshlacal/catbird-mls) | Catbird's MLS client SDK. Sends and receives live MLS messages, enforces `0xFF02` MLS leaf epoch floors, and calls `labyrinth` to archive and restore history. |
| `labyrinth` & `labyrinth-protocol` (this workspace) | Sans-I/O history protocol, `CircleOwnerState` CRDTs, and shared verifier/transit primitives (`I13` receipts, `EpochPublicHeader`, `0xFF02` leaf floor codec, `SequencerReceiptKeyBinding`, `RecoveryCustodianBinding`, `derive_space_read_capability`). |
| [`mls-ds`](https://github.com/joshlacal/mls-ds) (`#mls_ds`) | Catbird's MLS delivery service. Strictly orders live MLS entries and signs `I13` ES256 receipts (`{sequencerDid}#mls-receipt-N`). Has zero history-backup handlers, zero Space tables, and zero `labyrinth-protocol` dependency (`CB-44`). |
| **`atproto-spacesd`** (`#atproto_spaces`) & member PDSes | Host each account's *personal mailbox Space* (`at:space/{did}/blue.catbird.partridge.mailbox/self`) and each writer's *owner-authority conversation shard* (`at:space/{writerDid}/blue.catbird.partridge.conversation/{id}-{gen}`) with deterministic Ed25519 `catbird-space-read-cap+jwt` verification (`CB-45`, `CB-46`). |
| **`labyrinth-witness`** (`#labyrinth_witness`) | Standalone monotonic epoch-head and `RecoveryCustodianBinding` transparency witness (`CompositeDirectory` second source against rogue-PDS split-view or rollback, `CB-47`). |
| **`labyrinth-recovery`** (`#labyrinth_recovery`) | Standalone rate-limited, V3 hybrid-PQ-sealed (`X25519 + ML-KEM-768`) recovery-share custodian with an fsynced external tombstone journal (`CB-48`). |

## Primary sources

- Labyrinth v1 whitepaper (December 2023): <https://engineering.fb.com/wp-content/uploads/2023/12/TheLabyrinthEncryptedMessageStorageProtocol_12-6-2023.pdf>
- Labyrinth v1.1 / Minos whitepaper (April 2026): <https://engineering.fb.com/wp-content/uploads/2026/05/Minos-Updates-2026-Encrypted-Backups-White-Paper.pdf>
- AES-256-DNDK-GCM: <https://datatracker.ietf.org/doc/draft-gueron-cfrg-dndkgcm/>
- CPace: <https://datatracker.ietf.org/doc/draft-irtf-cfrg-cpace/>
- XEdDSA: <https://signal.org/docs/specifications/xeddsa/>

## Reporting a vulnerability

Please don't open a public issue. Report privately through [GitHub private vulnerability reporting](https://github.com/joshlacal/labyrinth/security/advisories/new) or email `security@catbird.blue`. The full policy is in [`SECURITY.md`](https://github.com/joshlacal/labyrinth/blob/main/SECURITY.md).

## License

MIT OR Apache-2.0, at your option.

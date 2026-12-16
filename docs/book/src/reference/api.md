# API reference (rustdoc)

The Rust API documentation is generated with `cargo doc` across the four `#![forbid(unsafe_code)]` workspace crates and published next to this book:

- [`labyrinth`](../api/labyrinth/index.html): the sans-I/O client (`Labyrinth`), `Backends`, store traits and memory/Space implementations, `blue.catbird.partridge.*` records, GGM `VaultKeyTable` Hard Shred, `CircleOwnerState` CRDTs, recovery codes and errors.
- [`labyrinth_protocol`](../api/labyrinth_protocol/index.html): zero-secrets epoch-head chain (`EpochPublicHeader` + `promotionSig`), `0xFF02` MLS leaf extension codec, `I13` sequencer-receipt verification, `SequencerReceiptKeyBinding`, `RecoveryCustodianBinding`, `derive_space_read_capability`, and V3 hybrid-PQ share transit shared with `catbird-mls`, `catbird-mls-web`, `labyrinth-witness`, and `labyrinth-recovery` (`mls-ds` has zero dependency on it).
- [`labyrinth_witness`](../api/labyrinth_witness/index.html): standalone `#labyrinth_witness` (`CB-47`) HTTP/SQLite transparency witness service.
- [`labyrinth_recovery`](../api/labyrinth_recovery/index.html): standalone `#labyrinth_recovery` (`CB-48`) HTTP/SQLite/external-tombstone V3 hybrid-PQ share custodian.

Locally, build the same pages with:

```bash
cargo doc --no-deps -p labyrinth -p labyrinth-protocol -p labyrinth-witness -p labyrinth-recovery --open
```

The workspace crates are not yet published to `crates.io` (pending the planned rename from `labyrinth` to `partridge`), so there is no `docs.rs` page yet.

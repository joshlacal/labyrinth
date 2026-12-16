# API reference (rustdoc)

The published Rust API reference covers the client and the protocol library. Build the service crates locally for their full references.

- [`labyrinth`](../api/labyrinth/index.html): the sans-I/O client (`Labyrinth`), `Backends`, store traits and memory/Space implementations, `blue.catbird.partridge.*` records, GGM `VaultKeyTable` Hard Shred, `CircleOwnerState` CRDTs, recovery codes and errors.
- [`labyrinth_protocol`](../api/labyrinth_protocol/index.html): zero-secrets epoch-head chain (`EpochPublicHeader` + `promotionSig`), `0xFF02` MLS leaf extension codec, `I13` sequencer-receipt verification, `SequencerReceiptKeyBinding`, `RecoveryCustodianBinding`, `derive_space_read_capability`, and V3 hybrid-PQ share transit shared with `catbird-mls`, `catbird-mls-web`, `labyrinth-witness`, and `labyrinth-recovery` and the current delivery server.
- `labyrinth_witness` (local build): standalone `#labyrinth_witness` (`CB-47`) HTTP/SQLite transparency witness service.
- `labyrinth_recovery` (local build): standalone `#labyrinth_recovery` (`CB-48`) HTTP/SQLite/external-tombstone V3 hybrid-PQ share custodian.

To build all four references locally, run

```bash
cargo doc --no-deps -p labyrinth -p labyrinth-protocol -p labyrinth-witness -p labyrinth-recovery --open
```

The workspace crates are not yet published to `crates.io` (pending the planned rename from `labyrinth` to `partridge`), so there is no `docs.rs` page yet.

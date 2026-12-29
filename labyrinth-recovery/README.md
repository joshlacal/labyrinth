# `labyrinth-recovery` (`#labyrinth_recovery`)

Standalone rate-limited, hybrid-PQ-sealed version-3 Partridge recovery-share custodian (`CB-48`, `Rule I16`) in the `labyrinth` workspace. Built on Axum + SQLite (`journal_mode = WAL`, `synchronous = FULL`) with **`#![forbid(unsafe_code)]`**.

## Role in 5-Plane Decoupling

`labyrinth-recovery` holds only uniformly random 32-byte server shares for version-3 ("erasable") 40-character recovery codes, completely decoupled from `mls-ds` (`#mls_ds`) and Space storage (`#atproto_spaces`):

- **Custodian binding (`CB-48`):** Clients authenticate which `#labyrinth_recovery` DID holds their active share via an Ed25519-signed `RecoveryCustodianBinding` witnessed in `#labyrinth_witness`, so changing `mls-ds` never invalidates recovery codes and a rogue PDS cannot redirect `fetchToken` submissions.
- **At-rest KEK encryption:** Shares are encrypted at rest with `AES-256-GCM` under an operator-supplied 32-byte KEK (`LABYRINTH_RECOVERY_SHARE_KEK_FILE`, `0600` permissions enforced on Unix, and `LABYRINTH_RECOVERY_SHARE_KEK_ID`), AAD-bound to `catbird.labyrinth.recovery_share.storage.v1\0 || did || 0x00 || vid || key_id` and self-tested with a startup canary.
- **Fsynced external tombstone journal:** Before wiping any share row from SQLite, `deleteRecoveryShare` appends and `fsync`s an HMAC-SHA256-authenticated entry (`catbird-labyrinth-recovery-tombstone-mac-v1\0`) to an external tombstone file (`LABYRINTH_RECOVERY_TOMBSTONE_FILE`, created with `0600` permissions on Unix and validated on startup). Startup replays every external tombstone onto SQLite before serving routes so restoring a stale SQLite backup cannot resurrect deleted shares, then atomically compacts tombstones older than `LABYRINTH_RECOVERY_TOMBSTONE_RETENTION_SECS` (default 90 days, strictly greater than `LABYRINTH_RECOVERY_BACKUP_RETENTION_SECS`, default 30 days). Per-DID (`LABYRINTH_RECOVERY_MAX_TOMBSTONES_PER_DID`, default `256`) and global (`LABYRINTH_RECOVERY_MAX_TOMBSTONES_TOTAL`, default `1000000`) tombstone quotas are enforced at share admission (`putRecoveryShare`, counting `existing_tombstones + live_shares`) and return `422 RecoveryTombstoneLimitReached` (without `Retry-After`) once reached, while live share limits (`32` per DID) return `422 RecoveryShareLimitReached`; `deleteRecoveryShare` is exempt from quota caps so existing live shares can always be revoked and tombstoned.
- **Constant-time verification & lockout:** `fetchVerifier` comparisons use `subtle::ConstantTimeEq`. Concurrent `getRecoveryShare` requests reserve an in-flight attempt slot atomically before awaiting storage reads so parallel brute-force requests cannot bypass `MAX_BAD_ATTEMPTS`. Wrong attempts trigger bounded per-DID and per-IP `429 RateLimited` lockouts (`MAX_BAD_ATTEMPTS = 5`, `DEFAULT_LOCKOUT_SECS = 300`, `LABYRINTH_RECOVERY_RATE_LIMITER_MAX_ENTRIES` default `65536`, `Retry-After` header). Set `LABYRINTH_RECOVERY_TRUSTED_PROXIES` (comma-separated IPs/CIDRs) when deploying behind a reverse proxy so `X-Forwarded-For` is parsed right-to-left (right-most untrusted hop) only from trusted peers; trusted-proxy requests without a valid untrusted forwarded IP return `400 InvalidRequest` rather than falling back to the proxy IP or disabling per-IP rate limiting, while direct loopback requests omit per-IP lockout.
- **Hybrid-PQ transit sealing (`Rule I16`):** Released shares are encapsulated to the caller's single-use 1,216-byte hybrid post-quantum `recipientPublicKey` (`X25519 || ML-KEM-768`, `labyrinth_protocol::seal_recovery_share`) bound to `did || 0x00 || vid`.

## Caller Authentication

Account-scoped routes require `Authorization: Bearer <token>`, where the token is an AT Protocol service-auth JWT from the calling account's PDS. The caller is the token's verified issuer. A `did` in the body or query is optional and must equal that issuer (`403 Forbidden` otherwise). The `x-catbird-did` and `x-caller-did` headers are ignored.

- The signature must verify against the `#atproto` key in the issuer's DID document, `aud` must be this service's DID, either alone or followed by `#labyrinth_recovery`, and `lxm` must be the NSID of the route being called.
- `jti` is required and works once, so every attempt, including a retry, needs a new token. A token may live for at most 120 seconds.
- Any failure, including a failed DID lookup, returns `401` before the request body is parsed or any state changes.

See [Caller authentication](../README.md#caller-authentication) for what this does not protect against, and for the rule that the service runs as a single instance.

## HTTP & XRPC Surface (`blue.catbird.partridge.*`)

| Route | Method | Caller | Purpose |
|---|---|---|---|
| `/.well-known/did.json` | `GET` | Public | Publishes `{serviceDid}`, `#labyrinth-recovery-1` verification method, and `#labyrinth_recovery` service endpoint |
| `/health` | `GET` | Public | `200 {"status":"ok"}` when the database can be read, otherwise `503 {"status":"unavailable"}` |
| `/xrpc/blue.catbird.partridge.getRecoveryShareCapabilities` | `GET` | Public | Reports active hybrid-PQ transit suite (`RECOVERY_SHARE_PQ_SUITE`), transit protocol version, and key IDs |
| `/xrpc/blue.catbird.partridge.putRecoveryShare` | `POST` | Account token | Stores a KEK-encrypted 32-byte share and `fetchVerifier`, rejecting tombstoned `(did, vdeviceId)` pairs with `409 RecoveryShareConflict` |
| `/xrpc/blue.catbird.partridge.getRecoveryShare` | `POST` | Account token | Enforces rate limits, checks `fetchVerifier` in constant time, and returns the share sealed under hybrid-PQ `X25519 + ML-KEM-768` |
| `/xrpc/blue.catbird.partridge.deleteRecoveryShare` | `POST` | Account token | Fsyncs the external HMAC tombstone journal first, then deletes the SQLite ciphertext row |
| `/xrpc/blue.catbird.partridge.listRecoveryShares` | `GET` | Account token | Lists active share metadata (`vdeviceId`, `mechanism`, timestamps, `fetchCount`, `verifyCount`) for the authenticated DID |

`getRecoveryShare` releases the share whatever `purpose` the caller states, so `listRecoveryShares` shows both kinds of fetch. `fetchCount` and `lastFetchedAt` cover restores. `verifyCount` and `lastVerifiedAt` cover fetches with `purpose: "verify"`. Each `last…At` field is absent until the first such fetch. An existing database gains the two verify columns at start-up, with past verify fetches uncounted.

`putRecoveryShare` checks for a deletion again inside its database transaction, so a store that overlaps a delete of the same share cannot bring it back.

## Configuration & Key Management

- `LABYRINTH_RECOVERY_BIND` (default `127.0.0.1:8082`): local socket bind address. Binding to loopback does **not** overwrite the published DID document endpoint.
- `LABYRINTH_RECOVERY_DID` (default `did:web:recovery.catbird.blue`): service DID. By default, `/.well-known/did.json` advertises the derived `https://` origin.
- `LABYRINTH_RECOVERY_PUBLIC_ENDPOINT` (optional): explicit `https://` override for the DID document `serviceEndpoint`. Non-HTTPS values are rejected at startup.
- `LABYRINTH_RECOVERY_SIGNING_KEY_FILE` and `LABYRINTH_RECOVERY_KEM_KEY_FILE`: paths to regular files with `0600` permissions on Unix containing the 32-byte Ed25519 signing seed and X25519 KEM static secret (raw 32 bytes or 64 hex chars). Private keys are never written to SQLite.
- `LABYRINTH_RECOVERY_SHARE_KEK_FILE` and `LABYRINTH_RECOVERY_SHARE_KEK_ID`: 32-byte share-encryption KEK file (`0600` enforced on Unix) and key identifier.
- `LABYRINTH_RECOVERY_DB` (required): SQLite database path. The service refuses to start without it, so a missing setting cannot leave it running on a database that disappears at the next restart. Use `:memory:` for a throwaway run. Newly created files use `0600` permissions on Unix; existing files permitting group or world access fail startup.
- `LABYRINTH_RECOVERY_TOMBSTONE_FILE` (default `./labyrinth-recovery-tombstones.log`): the external HMAC-authenticated deletion journal. Newly created files use `0600` permissions on Unix; existing files permitting group or world access (`mode & 0o077 != 0`) fail startup. Startup also fails when the database holds shares and this file is missing or empty, because shares deleted since the database copy was made would return. Restore the newest journal instead of starting without one.
- `LABYRINTH_RECOVERY_TRUSTED_PROXIES` (optional): comma-separated IP addresses or CIDRs of reverse proxies permitted to supply `X-Forwarded-For` for per-IP rate limiting on `getRecoveryShare`.
- **Legacy key migration (`LABYRINTH_RECOVERY_SCRUB_LEGACY_KEYS=1`):** Startup fails closed if an existing SQLite database contains plaintext rows in the legacy `recovery_config` table. Export the Ed25519 and X25519 keys to `0600` key files, then restart once with `LABYRINTH_RECOVERY_SCRUB_LEGACY_KEYS=1` to delete and drop `recovery_config`, run `VACUUM`, and truncate the WAL.

### Tombstone Journal Upgrade Preflight & Procedure

Earlier versions of `labyrinth-recovery` created `LABYRINTH_RECOVERY_TOMBSTONE_FILE` using the process umask (commonly `0644`). Upgraded builds create new journals with `0600` permissions and fail closed on startup if an existing tombstone journal permits group or other access (`mode & 0o077 != 0`). **Do not delete or truncate the journal to clear a startup permission error**—deleting the journal drops historical revocation tombstones.

**Preflight (before deploying or restarting):**

1. Identify the active journal path (`LABYRINTH_RECOVERY_TOMBSTONE_FILE`, default `./labyrinth-recovery-tombstones.log`).
2. Inspect file type, ownership, permissions, and size without modifying the file:
   - Linux: `stat -c '%a %U:%G %s %n' "$LABYRINTH_RECOVERY_TOMBSTONE_FILE"`
   - macOS/BSD: `stat -f '%Lp %Su:%Sg %z %N' "$LABYRINTH_RECOVERY_TOMBSTONE_FILE"`
3. Confirm the path is a regular file owned by the `labyrinth-recovery` service user (for example `labyrinth:labyrinth` in the container image) and check whether any group or other permission bits are set (any mode where `mode & 0o077 != 0`, such as `644` or `640`).

**Supported upgrade procedure for existing journals:**

1. Stop the running `labyrinth-recovery` instance cleanly (for in-place upgrades).
2. Optionally create an owner-only (`0600`) backup copy of the existing journal before changing metadata; leave the live journal file intact.
3. Tighten permissions in place and align ownership with the service user:
   ```sh
   chown labyrinth:labyrinth "$LABYRINTH_RECOVERY_TOMBSTONE_FILE"  # if needed for your service user
   chmod 0600 "$LABYRINTH_RECOVERY_TOMBSTONE_FILE"
   ```
4. Re-run `stat` (and optionally `wc -l` or `sha256sum`) to verify mode `600`, correct ownership, and unchanged journal contents.
5. Start the upgraded `labyrinth-recovery` binary. Startup validates `0600` permissions, verifies the HMAC header and every existing tombstone entry, and replays all existing tombstones onto SQLite while preserving the journal contents.

### Trusted-Proxy Forwarded-Header Verification (Pre-Upgrade)

Earlier versions of `labyrinth-recovery` fell back to per-DID-only rate limiting (`None`) when a request arrived from a peer in `LABYRINTH_RECOVERY_TRUSTED_PROXIES` with a missing, all-trusted, or malformed rightmost `X-Forwarded-For` hop. Upgraded builds fail closed with `400 InvalidRequest` (`malformed X-Forwarded-For header` or `missing untrusted client IP in X-Forwarded-For header`) on `POST /xrpc/blue.catbird.partridge.getRecoveryShare` so misconfigured proxies or malformed headers cannot silently disable per-IP rate limiting.

Deployments that leave `LABYRINTH_RECOVERY_TRUSTED_PROXIES` unset or empty are unaffected (non-loopback peers use their socket IP and loopback peers omit per-IP lockout). For existing installations that set `LABYRINTH_RECOVERY_TRUSTED_PROXIES`, verify the forwarded-header configuration before upgrading:

1. **Audit `LABYRINTH_RECOVERY_TRUSTED_PROXIES` against actual upstream hops:**
   - Confirm that `LABYRINTH_RECOVERY_TRUSTED_PROXIES` includes the socket IP/CIDR of every reverse proxy, ingress controller, or load balancer that connects to `labyrinth-recovery` (as well as any intermediate proxy hops that append to `X-Forwarded-For`), and does **not** include end-user client address ranges.
2. **Inspect reverse-proxy header forwarding for `getRecoveryShare`:**
   - Verify the proxy appends or sets `X-Forwarded-For` with the real client IP on `POST /xrpc/blue.catbird.partridge.getRecoveryShare` (for example `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` or `$remote_addr` in nginx, or equivalent forwarding in Caddy, Envoy, or a cloud load balancer).
   - Confirm no intermediate proxy strips `X-Forwarded-For`, rewrites it to a non-IP token (such as `unknown` or a `host:port` string), or forwards only internal/trusted proxy IPs.
3. **Check live or staged access logs before rolling out:**
   - Inspect existing proxy access logs (or a passive header capture in staging) for `POST /xrpc/blue.catbird.partridge.getRecoveryShare` requests reaching `labyrinth-recovery` from any peer in `LABYRINTH_RECOVERY_TRUSTED_PROXIES`.
   - Confirm that for every legitimate request:
     - At least one `X-Forwarded-For` header is present.
     - Walking comma-separated hops from right to left, every trailing trusted-proxy hop is a plain IPv4 or IPv6 literal (no ports, quotes, hostnames, or non-UTF-8 bytes).
     - The first non-trusted hop encountered from the right is a valid, untrusted client IP outside `LABYRINTH_RECOVERY_TRUSTED_PROXIES`. (Malformed or non-UTF-8 client-supplied entries to the *left* of that hop are ignored and will not cause a `400`.)
4. **Check internal monitors and synthetic callers:**
   - Verify whether any health checks, smoke tests, or internal callers invoke `getRecoveryShare` through a trusted proxy without an untrusted client IP in `X-Forwarded-For`; those calls will receive `400 InvalidRequest` after upgrading unless they pass a valid untrusted forwarded IP or connect over a non-trusted path.
5. **Run a staging smoke check (optional):**
   - Against a staging instance configured with the same `LABYRINTH_RECOVERY_TRUSTED_PROXIES` value, send a proxied `POST /xrpc/blue.catbird.partridge.getRecoveryShare` request and confirm it passes header validation (returning `200`/`404` based on token validity rather than `400 InvalidRequest`), while a request from a trusted proxy with no `X-Forwarded-For` or only trusted proxy IPs returns `400 InvalidRequest`.

## Running It

The service finishes open requests and exits cleanly on `SIGTERM` and Ctrl-C. [`deploy/`](../deploy/README.md) has the systemd unit and the steps to install, back up, restore and update it.

## Embedding & Testing

`RecoveryServer::start_ephemeral(service_did, db_path_or_mem, tombstone_path, key_resolver)` starts an in-process loopback server on `127.0.0.1:0` (`cargo test -p labyrinth-recovery`). `key_resolver` supplies the accounts' signing keys. Tests get a fixed one, and matching tokens, from the `test-support` feature of `labyrinth-service-auth`.

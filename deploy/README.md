# Running the witness and recovery services

One systemd unit for each service:

| Unit | Service | Local address | Data | Keys |
|---|---|---|---|---|
| `labyrinth-witness.service` | [`labyrinth-witness`](../labyrinth-witness/README.md) | `127.0.0.1:8081` | `/var/lib/labyrinth-witness` | `/etc/labyrinth-witness/keys` |
| `labyrinth-recovery.service` | [`labyrinth-recovery`](../labyrinth-recovery/README.md) | `127.0.0.1:8082` | `/var/lib/labyrinth-recovery/{db,journal}` | `/etc/labyrinth-recovery/keys` |

Each unit runs one container from an image pinned by digest, as an unprivileged
user, with a read-only file system, no capabilities and no port open beyond the
host itself. A reverse proxy or tunnel on the host publishes it over HTTPS.

Run exactly **one** instance of each service. Spent tokens and wrong-guess
lockouts are held in memory, so a second instance would accept a token twice
and double the number of guesses.

## Before you start

- Docker, `curl` and `openssl` on the host.
- The image digests. `.github/workflows/release.yml` publishes
  `ghcr.io/joshlacal/labyrinth/labyrinth-witness` and `.../labyrinth-recovery`.
- A public HTTPS name for each service. The units use
  `did:web:witness.catbird.blue` and `did:web:recovery.catbird.blue`. **Settle
  the names before the first real account uses them:** clients sign tokens for
  the service's DID and store it in custodian bindings.
- A nightly backup that covers the paths under [Backups](#backups).

## Install

Run as root from a checkout of this repository.

1. Create a user and directories for each service:

   ```bash
   for s in labyrinth-witness labyrinth-recovery; do
     useradd --system --no-create-home --shell /usr/sbin/nologin "$s"
     install -d -m 0755 "/etc/$s"
     install -d -m 0700 -o "$s" -g "$s" "/etc/$s/keys" "/var/lib/$s"
   done
   install -d -m 0700 -o labyrinth-recovery -g labyrinth-recovery \
     /var/lib/labyrinth-recovery/db /var/lib/labyrinth-recovery/journal
   ```

2. Create the keys, once. This refuses to replace a key that exists:

   ```bash
   new_key() {   # service, file name
     local path="/etc/$1/keys/$2"
     [ ! -e "$path" ] || { echo "$path already exists"; return 1; }
     (umask 077 && openssl rand -out "$path" 32) && chown "$1:$1" "$path"
   }
   new_key labyrinth-witness signing.key
   new_key labyrinth-recovery signing.key
   new_key labyrinth-recovery kem.key
   new_key labyrinth-recovery share.kek
   ```

   Copy all four into the password manager now (`base64 < file`). Do not put
   them in the backup bucket. **If `share.kek` is lost, every stored recovery
   share is lost with it, and the deletion journal can no longer be read.**
   A new signing key gives the service a new identity, and clients that remember
   the old key reject what it signs.

3. Install the units, and set the two values that belong to this host:

   ```bash
   install -m 0644 deploy/labyrinth-*.service /etc/systemd/system/
   for s in labyrinth-witness labyrinth-recovery; do
     install -d "/etc/systemd/system/$s.service.d"
     printf '[Service]\nEnvironment=IMAGE=%s\nEnvironment=RUN_AS=%s\n' \
       "ghcr.io/joshlacal/labyrinth/$s@sha256:<DIGEST>" "$(id -u "$s"):$(id -g "$s")" \
       > "/etc/systemd/system/$s.service.d/host.conf"
   done
   # Put each service's own digest in its host.conf, then:
   systemctl daemon-reload
   systemctl enable --now labyrinth-witness labyrinth-recovery
   ```

   `systemctl start` returns only once `/health` answers. A service that stays
   down says why in `journalctl -u <unit>`.

4. Point the reverse proxy at the two local addresses, and check from outside:

   ```bash
   curl -fsS https://witness.catbird.blue/health
   curl -fsS https://witness.catbird.blue/.well-known/did.json
   curl -fsS https://recovery.catbird.blue/health
   curl -fsS https://recovery.catbird.blue/.well-known/did.json
   ```

   Each DID document must name the public `https://` address, never a local one.

5. Restart both services and fetch the DID documents again. The keys in them must not
   change.

### Caller addresses in the recovery service

The recovery service locks out an address after repeated wrong guesses. It sees
every request arrive from the Docker network's gateway, so it needs the real
address from `X-Forwarded-For`. The unit therefore creates its own Docker
network with a fixed gateway, `172.30.82.1`, and lists only that address in
`LABYRINTH_RECOVERY_TRUSTED_PROXIES`.

- The reverse proxy must append the caller's address to `X-Forwarded-For`.
- If another proxy sits in front of it, add that proxy's address to the list
  too, because the service uses the last address that it does not trust.
- If `172.30.82.0/29` is already used on the host, create the network by hand
  with a free subnet (`docker network create --subnet … --gateway …
  labyrinth-recovery`). The unit keeps a network that exists. Set
  `LABYRINTH_RECOVERY_TRUSTED_PROXIES` to its gateway in `host.conf`.

## Monitoring

`GET /health` answers `200 {"status":"ok"}` when the service can read its
database, and `503` when it can't. Check it on the host, and through the public
name so that a broken proxy or certificate shows up too.

## Backups

| What | How |
|---|---|
| `/var/lib/labyrinth-witness/witness.db` | SQLite online backup, every night |
| `/var/lib/labyrinth-recovery/db/recovery.db` | SQLite online backup, every night |
| `/var/lib/labyrinth-recovery/journal/` | File copy, every night, **after** the database |
| Keys | Password manager only |

Never copy a live database with `cp` or a file backup: recent writes sit in the
`-wal` file next to it. Nest's backup kit (`ops/backups` in `joshlacal/nest`)
takes these copies with `BACKUP_SQLITE_DBS` and `BACKUP_EXTRA_DIRS`, and has the
restore steps.

The recovery journal records each deletion before the share is deleted, and is
applied to the database at every start.

- Restore the **newest** journal, whatever the age of the database. On a server
  that still has its journal, leave the journal alone.
- The service refuses to start when the database holds shares and the journal is
  missing or empty, because deleted shares would come back. Restore the journal.
  If no copy exists, start with an empty database: the affected accounts then
  need a new recovery code.
- A deleted share stays in older encrypted backups until they expire. It is
  sealed under `share.kek`, which is not in the backups.

A witness restored from an older copy no longer has the epochs published since.
Compare a few accounts' `getEpochHead` with their public
`blue.catbird.partridge.mailboxKeys` records before you reopen it.

## Updating and rolling back

Take a backup, change `IMAGE` in `host.conf` to the new digest, then:

```bash
systemctl daemon-reload && systemctl restart labyrinth-witness
```

To roll back, put the previous digest back and do the same. Change one service
at a time.

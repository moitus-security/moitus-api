# An installation's configuration

A self-hosted installation of moitus is described by one file, written by its operators and read by
`moitus install`, `moitus check` and `moitus update`. Everything else an installation needs is
derived from it: each program's settings, the containers and their networks. It names secrets only
by the files that hold them, never their values, so the file itself can be kept in the operators'
own version control.

The file is YAML 1.2, restricted: one document, block or flow mappings and sequences, plain or
quoted scalars; no anchors, aliases or tags. Every key is one this document defines: an unknown
key, a key twice, a value of another type or out of range is refused, naming where it is. Nothing
is read from the environment.

`config.schema.json` is the same rules as a JSON Schema (2020-12), for editors; `example.yaml` is
a whole file. `vectors/config.json` holds files every reader accepts and refuses.

## The file

```yaml
moitus: 1
installation: ins_7m2kq9x4c8v1w6tb3hzd
region: us
licence: /etc/moitus/licence.json
addresses:
  api: https://api.moitus.example.com
  s3: https://s3.moitus.example.com
front:
  certificate: /etc/moitus/tls/fullchain.pem
  certificate_key: /etc/moitus/secrets/tls.key
key_store:
  kind: gcpkms
  key: projects/example/locations/us/keyRings/moitus/cryptoKeys/root
  backup_key: projects/example/locations/us/keyRings/moitus/cryptoKeys/backups
  backup_credentials: /etc/moitus/secrets/backup_kms.json
storage:
  kind: s3
  bucket: moitus-example-us
  region: us-east-1
databases:
  global: /etc/moitus/secrets/global_database_url
  cell: /etc/moitus/secrets/cell_database_url
  audit: /etc/moitus/secrets/audit_database_url
  vault: /etc/moitus/secrets/vault_database_url
  registry: /etc/moitus/secrets/registry_database_url
copies:
  api: 2
  s3: 2
registry_token: /etc/moitus/secrets/registry_token
backups: /var/lib/moitus/backups
state: /var/lib/moitus/state
settings:
  VAULT_AUDIT_HEADS_KEEP: 840h
```

| Key | |
|---|---|
| `moitus` | this file's format: `1` |
| `installation` | the installation's id, as its licence names it: `ins_` and 20 characters of `0-9a-z` |
| `region` | the region this installation is (binding.md); one region per installation in version 1 |
| `licence` | the licence's file (formats/signed.md) |
| `addresses.api`, `addresses.s3` | the addresses callers reach moitus's API and its S3 layer at: `https://`, a host name, no path; two different hosts. Virtual-hosted S3 addresses are subdomains of `addresses.s3` |
| `front` | the TLS certificate (PEM, its chain) and its private key's file, for both addresses |
| `key_store.kind` | where the region's root key is: `file` or `gcpkms` |
| `key_store.file` | with `file`: the file holding the root key, 64 hex characters |
| `key_store.backup_keys` | with `file`: the folder holding the backup keys, one file of 32 random bytes per UTC day, made by the day's first backup and deleted by `moitus backups prune` once the day began longer ago than the backups' window (`BACKUP_KEEP`, 30 days, a setting of `moitus`) less an hour: then no backup made that day opens again, as far as the disk forgets a file deleted. A folder apart from `backups` and `state`, none inside another |
| `key_store.key` | with `gcpkms`: the Cloud KMS key's resource name, `projects/…/locations/…/keyRings/…/cryptoKeys/…`, a symmetric key for encryption |
| `key_store.backup_key` | with `gcpkms`: the Cloud KMS key holding the backup keys, another than `key`, named alike: a symmetric key for encryption whose versions are destroyed one day after they are scheduled to be (its `destroy_scheduled_duration`, 1 day at most). Each UTC day's backups are sealed under a version of its own, made by the day's first backup; `moitus backups prune` schedules its destruction once the day began longer ago than the backups' window (`BACKUP_KEEP`, 30 days, a setting of `moitus`) less that duration and an hour, so it is destroyed within the window, and no backup made that day opens again. The service account of `key_store.backup_credentials` makes, uses and destroys its versions |
| `key_store.credentials` | with `gcpkms`, optional: a service account's key file, for `key`; the machine's own identity without it |
| `key_store.backup_credentials` | with `gcpkms`: the key file of a service account of its own, for `backup_key`: read by the `moitus` command alone, never given to a program, and no other piece's file (not `key_store.credentials`, nor `storage.credentials`) |
| `storage.kind` | where the files are: `s3` (Amazon S3 or any S3-compatible storage: R2, MinIO) or `gcs` |
| `storage.bucket` | the bucket, which moitus alone uses |
| `storage.endpoint` | with `s3`, optional: the storage's address: `https://`, or `http://` only for a host on the installation's own network: a loopback or private address (`127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), or a name of one label (no dot), which `moitus check` resolves to such addresses only; Amazon S3 without it |
| `storage.region` | with `s3`: the storage's region (`auto` for R2) |
| `storage.access_key`, `storage.secret_key` | with `s3`, optional, together: the files holding the access key's id and secret; the machine's own role without them |
| `storage.credentials` | with `gcs`, optional: a service account's key file; the machine's own identity without it |
| `databases.global`, `.cell`, `.audit`, `.vault`, `.registry` | for each of moitus's five PostgreSQL databases, the file holding its URL (`postgres://`, its password in its user part, never in its query as `password`, `passfile` or `sslpassword`); five different databases, `vault` and `registry` on a server only the vault reaches |
| `copies.api`, `copies.s3` | how many copies of each, 1 to 64 (2 when absent); the vault runs one |
| `registry_token` | the file holding the read-only token for moitus's image registry that comes with the licence |
| `backups` | the folder an update backs up the databases to before it changes anything, each backup sealed under its day's backup key (`key_store.backup_key` or `key_store.backup_keys`) |
| `state` | the folder `moitus` keeps what it writes in: the Compose file and each program's settings derived from this file, the secrets it makes itself (the API's authentication key and the vault's door tokens, in `state/secrets`, each `0400`, never in this file), and every release it ran. A folder apart from `backups` and `key_store.backup_keys`, none inside another |
| `settings` | optional: a program's setting by its name, to a value other than its default, as text; only the settings each program's documentation lists as tunable, never one that holds a secret or that this file sets |

Every path is absolute, and holds no `:` (each file is mounted into its program at its own path,
and a `:` would split the mount). The files that hold secrets are `front.certificate_key`,
`key_store.file`, `key_store.credentials`, `key_store.backup_credentials`, `storage.access_key`, `storage.secret_key`,
`storage.credentials`, every `databases.*` and `registry_token`: each must belong to the user that
runs `moitus`, with mode `0400` or `0440`. The `backups` folder holds copies of every database, the vault's included: it
must belong to that user with mode `0700`, and so must `state`, which holds the secrets `moitus`
makes, and `key_store.backup_keys`, which holds the backup keys. `moitus check` refuses any other.

`settings` holds at most 64 settings, each value at most 256 characters.

**A changed file takes effect only through `moitus`.** No program reads this file: `moitus`
derives each program's settings and containers from it. A change is put in force by `moitus apply`
(the check again, then each copy replaced one at a time, as an update rolls out, on the same
release), which records `installation.configure`. `moitus install`, `update` and `rollback` put the
file in force too. Every `installation.*` entry records the SHA-256 of the file's bytes in force
once it is done (`config_sha256`, formats/audit.md), so the chain says which configuration ran
when; `vectors/config.json` gives each valid file's SHA-256.

## What reads it

- **`moitus check`**: the file, then every piece it names: the licence checks, signed by none of
  the keys the installation's releases retired (formats/signed.md, "Retiring a key"; none before
  `moitus install`), and is in force; the key store answers (a wrap and an unwrap of a test value),
  and so do its backup keys: a test value wrapped and unwrapped under the day's backup key, made
  if there is none, as the day's first backup would; with `gcpkms`, the backup key is for
  encryption, its `destroy_scheduled_duration` is 1 day at most, and
  `backup_credentials`' service account holds each permission the backup keys need on it, is no
  other key file's account of the file (its `client_email`), and neither the root key's identity
  (`credentials`, or the machine's own) nor, with `gcs`, the storage's (`storage.credentials`)
  holds any of `cloudkms.cryptoKeyVersions.destroy`, `useToEncrypt`, `useToDecrypt` or
  `restore`, or `cloudkms.cryptoKeys.setIamPolicy`, on the backup key; with `file`, the folder
  holds nothing but the days' keys, each a file of its own (a link, or anything else written over
  an hour before, fails); and no day's backup key outlived the backups' window (`BACKUP_KEEP` less
  that duration), naming the days, as when `moitus backups prune` does not run every hour. The
  bucket takes a write, a read and a delete; each database is reached, and is empty or moitus's
  own (its migrations all among the release's, none with another SHA-256); the certificate
  covers both addresses. It names each piece that fails and keeps nothing: the test object it
  writes it deletes, and it changes no setting or database, and makes no key but the day's backup
  key, as the day's first backup would.
- **`moitus install`**: the check, then the installation set up from zero: the secrets it makes
  written to `state/secrets`, the databases migrated, the release it installs kept with the keys
  it retires, the programs started (`installation.install` in the installation's chain,
  formats/audit.md).
- **`moitus update`**: the check again before and after, and the databases backed up before it
  changes anything (`installation.update`): first the backups past their window pruned, as
  `moitus backups prune` does; then each database into
  `backups/<UTC day>/<run>/<database>.dump` (`0600`, in folders `0700`), sealed under the day's
  backup key, bound to the installation, the region, the run and the database, and verified:
  opened back whole, and read by `pg_restore --list`. A prune or a backup that fails stops the
  update before it changes anything (error `backup`).
- **`moitus apply`**: the check, then a changed file put in force (`installation.configure`; a
  check or a rollout that fails records it `failed`, the file before still in force).
- **`moitus backups prune`**, run every hour (the operators' scheduler): each day's backup key
  destroyed, or scheduled to be, as `key_store.backup_key` and `key_store.backup_keys` say, and
  the backups sealed under it deleted; with `file`, what a key being made left when its run
  stopped (a `.key.*` file written over an hour before) deleted too. Past a key or a folder it
  cannot remove it carries on, and names every one it could not.
- **`moitus backups open <file> <backup> <dump>`**, as the same user, the last resort: the dump a
  backup of `moitus update` holds, written to the new file `<dump>` (`0600`) once the whole
  backup opened, for restoring it with `pg_restore`. A backup changed, cut short, moved to another
  name or folder, or of a day whose key is destroyed leaves no `<dump>`.

## Updating

A release's migrations only add to what the releases since its `rolls_back_to` read
(formats/signed.md): a table, a column with a default or nullable, an index, a value a reader
must expect. A migration never drops, renames or changes the type of what one of those releases
reads, and never makes a column of theirs required. What a release stops using is removed by a
later release whose `rolls_back_to` is past the last one that used it. So every version back to
`rolls_back_to` runs on the updated databases, and a rollback never restores a backup.

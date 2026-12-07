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
| `key_store.key` | with `gcpkms`: the Cloud KMS key's resource name, `projects/…/locations/…/keyRings/…/cryptoKeys/…`, a symmetric key for encryption |
| `key_store.credentials` | with `gcpkms`, optional: a service account's key file; the machine's own identity without it |
| `storage.kind` | where the files are: `s3` (Amazon S3 or any S3-compatible storage: R2, MinIO) or `gcs` |
| `storage.bucket` | the bucket, which moitus alone uses |
| `storage.endpoint` | with `s3`, optional: the storage's address: `https://`, or `http://` only for a host on the installation's own network: a loopback or private address (`127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), or a name of one label (no dot), which `moitus check` resolves to such addresses only; Amazon S3 without it |
| `storage.region` | with `s3`: the storage's region (`auto` for R2) |
| `storage.access_key`, `storage.secret_key` | with `s3`, optional, together: the files holding the access key's id and secret; the machine's own role without them |
| `storage.credentials` | with `gcs`, optional: a service account's key file; the machine's own identity without it |
| `databases.global`, `.cell`, `.audit`, `.vault`, `.registry` | for each of moitus's five PostgreSQL databases, the file holding its URL (`postgres://`, its password in it); five different databases, `vault` and `registry` on a server only the vault reaches |
| `copies.api`, `copies.s3` | how many copies of each, 1 to 64 (2 when absent); the vault runs one |
| `registry_token` | the file holding the read-only token for moitus's image registry that comes with the licence |
| `backups` | the folder an update backs up the databases to before it changes anything |
| `state` | the folder `moitus` keeps what it writes in: the Compose file and each program's settings derived from this file, the secrets it makes itself (the API's authentication key and the vault's door tokens, in `state/secrets`, each `0400`, never in this file), and every release it ran. A folder apart from `backups`, neither inside the other |
| `settings` | optional: a program's setting by its name, to a value other than its default, as text; only the settings each program's documentation lists as tunable, never one that holds a secret or that this file sets |

Every path is absolute, and holds no `:` (each file is mounted into its program at its own path,
and a `:` would split the mount). The files that hold secrets are `front.certificate_key`,
`key_store.file`, `key_store.credentials`, `storage.access_key`, `storage.secret_key`,
`storage.credentials`, every `databases.*` and `registry_token`: each must belong to the user that
runs `moitus`, with mode `0400` or `0440`. The `backups` folder holds copies of every database, the vault's included: it
must belong to that user with mode `0700`, and so must `state`, which holds the secrets `moitus`
makes. `moitus check` refuses any other.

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
  `moitus install`), and is in force; the key store answers (a wrap and an unwrap of a test value); the bucket takes a write, a read and a
  delete; each database is reached, and is empty or moitus's own (its migrations all among the
  release's, none with another SHA-256); the certificate covers both addresses. It names each
  piece that fails and keeps nothing: the test object it writes it deletes, and it changes no
  setting, key or database.
- **`moitus install`**: the check, then the installation set up from zero: the secrets it makes
  written to `state/secrets`, the databases migrated, the release it installs kept with the keys
  it retires, the programs started (`installation.install` in the installation's chain,
  formats/audit.md).
- **`moitus update`**: the check again before and after (`installation.update`).
- **`moitus apply`**: the check, then a changed file put in force (`installation.configure`).

## Updating

A release's migrations only add to what the releases since its `rolls_back_to` read
(formats/signed.md): a table, a column with a default or nullable, an index, a value a reader
must expect. A migration never drops, renames or changes the type of what one of those releases
reads, and never makes a column of theirs required. What a release stops using is removed by a
later release whose `rolls_back_to` is past the last one that used it. So every version back to
`rolls_back_to` runs on the updated databases, and a rollback never restores a backup.

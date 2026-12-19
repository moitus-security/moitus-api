# The audit chain

Each organisation's audit log is a chain per region and environment (a region's cell never reads
another's): every entry carries the hash of the one before it, and the region's vault signs the
head of the chain at a set interval. With an export and the
installation's public key, the organisation checks that no entry was changed, removed or put in
between, without trusting moitus's database.

The account has a chain of its own per region and environment, in the same format with
`organisation` empty: what its keys do to the account itself (its organisations, its own access
keys). Every entry and head names its region and account, so one account's export never checks as
another's. The installation has a chain of its own per region, with `account`, `organisation` and
`environment` empty: what its operators do to the installation itself (below, "The installation's
chain"). A request refused
before it is known whose it is (no valid access key) goes to the installation's security log, not to
a chain.

## An entry

Each entry has these fields, in this order; a field that does not apply is empty (`""`):

| Field | |
|---|---|
| `seq` | its number in the chain, from 1, with no gaps |
| `at` | when, in UTC, RFC 3339 with milliseconds: `2026-12-02T09:00:01.250Z` |
| `region`, `account`, `organisation`, `environment` | whose chain it is (`organisation` empty in the account's chain) |
| `type` | what happened (the API's audit event types) |
| `result` | `ok`, `refused` or `failed` |
| `error` | the error's code when it was refused or failed |
| `caller` | the access key's id, or the person's id in Control |
| `acting_as` | the account's id when the account acted as the organisation |
| `request_id` | the request's id, as its response gave it: the caller's own when it named one (openapi/README.md, "Requests and responses") |
| `subject` | the subject's id |
| `key_version` | the version of the key used, or 0 |
| `purpose` | the purpose the caller declared for a key's loan (`support`), as it gave it |
| `bucket` | the bucket |
| `object` | what the entry is about, **sealed** (below), in its text form |

An export gives each entry with these fields and two more: `prev`, the previous entry's hash, and
`hash`, its own, both in hex. An entry of type `audit.restored` has six fields more, in its
`restored` object, which no other type has (below, "A restored chain"); an entry of the
installation's chain has three more, in its `installation` object, which no other has.

**The sealed object.** Names of objects and fields, the ids callers give the objects they open
keys for, and a file's hash can all be personal data, so the chain holds and covers them sealed:
once the subject is erased they never open again, and the chain still checks. Before sealing, the
object is

```
lp(name) || lp(sha256)
```

with `name` the object's name, the field, or the caller's object id, and `sha256` the 32 bytes of
a file's SHA-256 as it arrived (proof of integrity), or empty. It is sealed as a value (value.md)
under a data key of use `audit` of the subject (or of the organisation), with the field
`moitus.audit.object`. Such keys are never lent: the names are opened only through
`/v1/audit/events` with the `audit` scope, and every opening is recorded.

## The hash

```
entry bytes = binding("audit-entry", previous hash, uint64 seq, at, region, account, organisation, environment,
                      type, result, error, caller, acting_as, request_id, subject,
                      key version (uint32, or empty when 0), purpose, bucket, object)
hash        = SHA-256(entry bytes)
```

using the binding's encoding (binding.md): every field length-prefixed, text as UTF-8. A hash is
its 32 bytes; the first entry's previous hash is 32 zero bytes. An `audit.restored` entry's bytes
add its own fields after the object:

```
restored entry bytes = entry bytes || lp(uint64 restores) || lp(uint64 checked_seq) || lp(uint64 restored_seq)
                       || lp(restored_hash) || lp(uint64 signed_seq) || lp(signed_hash)
```

and an installation entry's (below) after the object, likewise:

```
installation entry bytes = entry bytes || lp(from_version) || lp(to_version) || lp(release_sha256)
                           || lp(licence_sha256) || lp(config_sha256)
```

## The signed head

At an interval (a setting) and with every export, the vault signs the latest entry of each chain.
It keeps, apart from the audit database, the heads it signed for each chain, and signs a new head
only once it has checked that the entries since the last extend it: each `prev` is the hash before
it and `seq` has no gap. A chain that does not extend what it signed is refused and raises an
alarm, so whoever can write the audit database cannot have a rewritten chain signed.

```
head bytes = binding("audit-head", region, account, organisation, environment, uint64 seq, hash,
                     uint64 restores, signed_at, key id)
signature  = by the key the key id names, in its algorithm (README.md, "Signatures"),
             of the head bytes
```

with `restores` the chain's count of accepted restores (below), 0 until the first.

The signing keys are held by the region's key store and published by their id, each with its
algorithm, its public key in that algorithm's form, the time it signs from (`since`) and, once
retired, until (`until`), at `GET /v1/audit/keys`.

An entry is tamper-evident once a signed head covers it: at most the signing interval after it is
written, or at once for an export, which carries a head signed for it.

## Rotating the signing key

The key that retires signs the next one, so an organisation that pins the old key takes the new
one from the published keys alone:

```
rotation bytes = binding("audit-key-rotation", retiring key id, next key id, next key's algorithm,
                         next public key, next since)
signature      = by the retiring key, in its algorithm (README.md, "Signatures"),
                 of the rotation bytes
```

with the algorithm as `GET /v1/audit/keys` names it, the public key in that algorithm's form and
`since` written as an entry's `at`. The next key may be of another algorithm than the retiring
one: a rotation is how a region moves its heads to a new algorithm. The next key is published
with `rotated_from`, the retiring key's id, and `rotation_signature`; the retiring key's `until`
is the next key's `since`. The retiring key's private half is deleted from the vault's database
at the rotation, and from then on it signs nothing; a copy in a backup of the vault lasts as long
as that backup.

## A restored chain

When the audit database is restored from a backup, a chain ends at an entry R, behind the last
head the vault signed for it, S. The entries after R that the vault signed are lost, and so are
any written after S and never signed. The vault refuses to sign the chain and raises the alarm, as
for any chain that does not extend what it signed, until an operator accepts the restore. moitus
keeps answering meanwhile, so the chain may already hold new entries after R, under the numbers of
lost ones.

The vault keeps every head it signs for a set period, longer than the audit database's backups are
kept, and after it the last head of each day; it never thins a chain that does not extend its last
head, nor a head an acceptance names. The operator accepts each chain with the time of the backup.
R is the chain's last entry the audit database wrote at or before that time, by the time it writes
beside each entry under the chain's lock, from its own clock and outside the entry's hash (an
entry's `at` is when the act happened, and may be earlier: an entry written after the restore can
carry an `at` before the backup). The vault refuses the acceptance as a rewrite unless every head
it kept on the chain's current line (heads of the current count, and of an earlier count up to
every later restore's R) at or before R, or signed before the backup's time, still matches the
chain; B is the latest of those at or before R. It
records the acceptance in its own database, appends one entry of type `audit.restored`, at N after
the chain's last, and signs a head over it at once. It never signs a chain holding an
`audit.restored` entry it has not recorded.

The entry's `caller` is `operator:<id>`, the operator as stated at the acceptance, with `<id>` an
opaque id of 1 to 64 characters, `^[a-z0-9][a-z0-9._-]{0,63}$`, never a name or an email; its
`request_id` starts `rst_`; its `at` is the vault's clock. Its own fields:

| Field | |
|---|---|
| `restores` | the chain's count of accepted restores, this one included; it only rises |
| `checked_seq` | B, or 0 when the vault kept no head at or before R |
| `restored_seq` | R, the last entry the restore kept, or 0 |
| `restored_hash` | the chain's hash at R (32 zero bytes when R is 0) |
| `signed_seq` | S, the last entry the vault had signed before the restore |
| `signed_hash` | the hash S's head signed |

So, plainly:

- entries 1 to B are as heads the vault kept signed them;
- entries B+1 to R are the backup's, as it kept them: signed before, and not checked again;
- entries R+1 to S, and any written after S and never signed, are lost;
- entries R+1 to N−1 were first signed at the acceptance: their content and times are the audit
  database's.

Every head after the acceptance carries the new count. A reader of the events that sees the count
rise reads again from R+1: the numbers after R now name other entries.

## The installation's chain

What an installation's operators do to it is recorded in its own chain per region, beside the
accounts': `account`, `organisation` and `environment` empty, `type` one of the five below. The
vault signs its heads as it signs every chain's, so a rewritten record of an update is refused and
raises the alarm like any other. No account reads it through the API: an operator exports and
checks it from the installation itself, with `moitus`, against the same published keys.

| `type` | Written |
|---|---|
| `installation.install` | once, when `moitus install` set the installation up: `from_version` empty |
| `installation.update` | when an update ended: `ok`, or `failed` with the step that failed (below) |
| `installation.rollback` | when the installation went back to an earlier version, by itself after a failed update or by hand: `from_version` the version left, `to_version` the version returned to; by hand, `failed` with the step that failed (below) |
| `installation.licence` | when the installation took in a licence (a new file): `from_version` and `to_version` the version running |
| `installation.configure` | when `moitus apply` put a changed configuration file in force (install/README.md): `from_version` and `to_version` the version running; or `failed` with the step that failed (below) |

Each has an `installation` object of its own, and no other entry has one:

| Field | |
|---|---|
| `from_version` | the version before, or empty |
| `to_version` | the version after |
| `release_sha256` | the SHA-256 of the file of the signed release (signed.md) running once the entry's act is done: the one installed, updated to or returned to |
| `licence_sha256` | the SHA-256 of the licence's file (signed.md) in force once the act is done: the one taken in, for `installation.licence` |
| `config_sha256` | the SHA-256 of the configuration file's bytes (install/README.md) in force once the act is done |

Each is 32 bytes, in hex in an export. On a failed `installation.update`, `installation.rollback`
or `installation.configure`, all three are what runs after it: the release and the file in force
before, as the rollback that follows a failed update says.

Its `caller` is `operator:<id>` as in "A restored chain", or `moitus` for what the installation did
by itself (a rollback after a failed check); its `request_id` starts `run_`, one per run of the
command, so a failed update and the rollback it caused share it. A failed entry's `error` names
the step: `signature` (the release did not check), `check` (an install check failed again),
`backup` (a prune of the backups past their window failed, or a backup did not verify),
`migration`, `rollout` (a copy did not answer its health check or its request) or `watch` (errors
or latency rose after the last copy). An update fails at any of them; a rollback at `signature`,
`check`, `rollout` or `watch`; `moitus apply` at `check`, `rollout` or `watch`.

## Checking an export

1. **Pin the keys.** Keep the signing keys from a first `GET /v1/audit/keys`, and refuse a key
   that was not among them later, unless it arrives through a channel the organisation trusts or
   through a rotation: a published key whose `rotated_from` is a pinned key and whose
   `rotation_signature` checks with it is pinned in turn, and the pinned key's `until` becomes its
   `since`; rotations are followed in order. Each key is rotated once: a rotation is refused when
   a pinned key already names the same `rotated_from`, or when the retiring key's `until` is
   already another time than the next key's `since`. A key of an algorithm the checker does not
   implement, or whose public key is not of its algorithm's form, is never pinned, by a rotation
   or otherwise; nor is a pinned key's id published again with another public key or algorithm.
   A head signed outside its key's `since` and `until` is refused.
2. Start from 32 zero bytes and a count of 0, or from the last head already checked: its `seq`,
   hash and count (`restores`).
3. For each entry in order: `seq` follows the previous one, `prev` is the hash so far, and the
   entry's hash is the hash of its bytes. Only an `audit.restored` entry has `restored`, and in it:
   `restores` is above the count so far, and becomes it; `checked_seq` ≤ `restored_seq` <
   `signed_seq`, and `restored_seq` < the entry's `seq`; `restored_seq` is not before the entry
   the export starts after, nor before the previous `audit.restored` entry; and `restored_hash` is
   the chain's hash at `restored_seq`. Only an entry of one of the installation's five types has
   `installation`, and only in the installation's chain (`account`, `organisation` and
   `environment` empty), with `release_sha256`, `licence_sha256` and `config_sha256` of 32 bytes.
4. The last entry's hash and `seq` are the signed head's, its count is the head's `restores`, and
   the signature checks with the pinned key its id names, in that key's algorithm.
5. **Refuse a rollback.** Keep the last head checked. The export's head is refused when the last
   head has a higher count, or the same count and a higher `seq`, or the same count and `seq` and
   another hash: the chain was rewritten. A lower count is a restore since (6).
6. **After a restore.** Ask the export from the last head's `seq` + 1 with its count
   (`restores`). When the chain's count has risen since, let E be the `audit.restored` entry whose
   count is one above the last head's, and R its `restored_seq`: moitus starts the export at R+1
   when that is earlier than asked, and at 1 when E is no longer in the chain (a later restore
   lost it). Then:
   - the export holds E, unless it starts at 1 and no entry in it has E's count;
   - when the last head's `seq` is at most E's R, the check starts from the last head, as in 2;
   - otherwise the last head was of entries since lost: its `seq` is at most E's `signed_seq`, and
     when its `seq` is `signed_seq`, its hash is E's `signed_hash`; the export starts at R+1 and the check from
     the first entry's `prev`, which E's `restored_hash` must be;
   - when E was lost, the last head is of a line lost to a later restore: only its count is
     checked, and the chain from entry 1.

A restore is not a failed check: the checker reports each one (its count, B, R, S and N, and who
accepted it) and treats a count the organisation has not acknowledged as needing its attention.

## Test vectors

`vectors/audit.json`:

- `chains`: an organisation's chain of five entries (a file written with its hash, a key's loan
  with its purpose, a refusal and an erasure among them) and the account's own chain of two, each
  with its hashes, its signed head, the head's bytes and signature;
- `other_account`: the organisation chain's first entry as another account's, with its other hash;
- `key`: the key that checks every head below but the rotation's, as `GET /v1/audit/keys`
  publishes it (its public key in hex here): `test-audit-1`, of `ecdsa-p256-sha256`, a test key
  that signs nothing else. Its signatures are ECDSA's deterministic form (RFC 6979), each with s
  at most (n − 1) / 2, so the vectors are the same bytes on every run.
- `rotation`: `test-audit-1` rotated to `test-audit-2`, an `ed25519` key: the next key as
  `GET /v1/audit/keys` publishes it, the rotation's bytes and its signature, which checks with
  `key`; `head`, the organisation's chain's head signed by `test-audit-2`, which checks with it
  once pinned through the rotation, and with no other; and `refused`, rotations every checker
  refuses, each with the bytes signed and the signature: one signed over bytes that do not name
  the next key's algorithm; one to a key of an algorithm no checker implements (`none`); to an
  `ed25519` key of 33 bytes, to the `ed25519` identity (a point of small order) and to one in a
  non-canonical encoding (y + p); to a P-256 key in its compressed form, off the curve, and the
  point at infinity; and `test-audit-1` published again under another algorithm.
- `restored`: chains after restores, each in full from entry 1 with its signed head, and `before`,
  the head signed over the line the restore cut, which the chain's head supersedes: the
  organisation's chain restored to entry 3 (B 2, S 5) with one entry written since; the account's
  chain restored from an empty backup (R 0, so `restored_hash` is 32 zero bytes); and the first
  restored again to entry 4, losing its `audit.restored` entry, so its count goes from 0 to 2 and
  a head of count 0 is of a lost line.
- `refused`: exports every checker refuses, each with the last head checked (`last`, or null when
  checked from entry 1), the export's entries from where it starts, and its signed head: a head
  whose count is below the last head's; an `audit.restored` entry whose count does not rise; a
  `restored_hash` that is not the chain's hash at R; `checked_seq` after `restored_seq`;
  `restored_seq` not before `signed_seq`; a head whose count is not its last `audit.restored`
  entry's; a last head of the lost line at `signed_seq` with another hash than `signed_hash`; an
  `audit.restored` entry without `restored`; `restored` on an entry of another type; and the
  organisation's chain with its head's ECDSA signature given with n − s, as r and s side by
  side, and with a third INTEGER inside its SEQUENCE.
- `installation`: an installation's chain in the us region (an install, a licence taken in, a
  changed configuration applied, a failed update and the rollback it caused, then an update),
  with its signed head, naming the releases and licence of `signed.json` and the configuration
  files of `install/vectors/config.json` by their files' SHA-256; and exports every checker
  refuses (`refused`): `installation` on an entry of another type, and an installation entry in
  an account's chain.

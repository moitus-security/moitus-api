# The audit chain

Each organisation's audit log is a chain per region and environment (a region's cell never reads
another's): every entry carries the hash of the one before it, and the region's vault signs the
head of the chain at a set interval. With an export and the
installation's public key, the organisation checks that no entry was changed, removed or put in
between, without trusting moitus's database.

The account has a chain of its own per region and environment, in the same format with
`organisation` empty: what its keys do to the account itself (its organisations, its own access
keys). Every entry and head names its region and account, so one account's export never checks as
another's. A request refused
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
| `request_id` | the request's id, as its response gave it |
| `subject` | the subject's id |
| `key_version` | the version of the key used, or 0 |
| `purpose` | the purpose the caller declared for a key's loan (`support`), as it gave it |
| `bucket` | the bucket |
| `object` | what the entry is about, **sealed** (below), in its text form |

An export gives each entry with these fields and two more: `prev`, the previous entry's hash, and
`hash`, its own, both in hex.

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

using the binding's encoding (binding.md): every field length-prefixed, text as UTF-8. The first
entry's previous hash is 32 zero bytes.

## The signed head

At an interval (a setting) and with every export, the vault signs the latest entry of each chain.
It keeps, apart from the database, the last `seq` and hash it signed for each chain, and signs a
new head only once it has checked that the entries since then extend it: each `prev` is the hash
before it and `seq` has no gap. A chain that does not extend what it signed is refused and raises
an alarm, so whoever can write the database cannot have a rewritten chain signed.

```
head bytes = binding("audit-head", region, account, organisation, environment, uint64 seq, hash, signed_at, key id)
signature  = ECDSA P-256 over SHA-256(head bytes), ASN.1 DER
```

The signing keys are held by the region's key store and published by their id, each with the
time it signs from (`since`) and, once retired, until (`until`), at `GET /v1/audit/keys`.

An entry is tamper-evident once a signed head covers it: at most the signing interval after it is
written, or at once for an export, which carries a head signed for it.

## Rotating the signing key

The key that retires signs the next one, so an organisation that pins the old key takes the new
one from the published keys alone:

```
rotation bytes = binding("audit-key-rotation", retiring key id, next key id, next public key, next since)
signature      = ECDSA P-256 over SHA-256(rotation bytes) with the retiring key, ASN.1 DER
```

with the public key its 65-byte uncompressed point and `since` written as an entry's `at`. The
next key is published with `rotated_from`, the retiring key's id, and `rotation_signature`; the
retiring key's `until` is the next key's `since`. The retiring key's private half is deleted
from the vault's database at the rotation, and from then on it signs nothing; a copy in a backup
of the vault lasts as long as that backup.

## Checking an export

1. **Pin the keys.** Keep the signing keys from a first `GET /v1/audit/keys`, and refuse a key
   that was not among them later, unless it arrives through a channel the organisation trusts or
   through a rotation: a published key whose `rotated_from` is a pinned key and whose
   `rotation_signature` checks with it is pinned in turn, and the pinned key's `until` becomes its
   `since`; rotations are followed in order. Each key is rotated once: a rotation is refused when
   a pinned key already names the same `rotated_from`, or when the retiring key's `until` is
   already another time than the next key's `since`. A head signed outside its key's `since` and
   `until` is refused.
2. Start from 32 zero bytes, or from the last head already checked.
3. For each entry in order: `seq` follows the previous one, `prev` is the hash so far, and the
   entry's hash is the hash of its bytes.
4. The last entry's hash and `seq` are the signed head's, and the signature checks with the pinned
   key its id names.
5. **Refuse a rollback.** Keep the last head checked. A head with a lower `seq`, or the same `seq`
   and another hash, is refused: the chain was rewritten.

## Test vectors

`vectors/audit.json`:

- `chains`: an organisation's chain of five entries (a file written with its hash, a key's loan
  with its purpose, a refusal and an erasure among them) and the account's own chain of two, each
  with its hashes, its signed head, the head's bytes and signature;
- `other_account`: the organisation chain's first entry as another account's, with its other hash;
- `public_key`: the uncompressed point, in hex, that checks both heads. The signing key is a test
  key (`test-audit-1`); it signs nothing else.
- `rotation`: `test-audit-1` rotated to `test-audit-2`: the next key as `GET /v1/audit/keys`
  publishes it (its public key in hex here), the rotation's bytes and its signature, which checks
  with `public_key`.

# Signed documents: the licence and the release

moitus gives a self-hosted installation two documents it checks without calling moitus, so an
installation with no internet access works: its **licence** and each **release** it installs or
updates to. Both are signed by moitus, each with a key in that key's algorithm (README.md,
"Signatures"), and carried in the same envelope; the keys that check them are built into `moitus`,
the installation's command.

## The envelope

A signed document is one JSON object, in a file of its own:

```json
{
  "format": "moitus-signed/1",
  "kind": "licence",
  "key_id": "moitus-licence-1",
  "payload": "<base64url, no padding: the document's JSON, as signed>",
  "signature": "<base64url, no padding: in the form of the key's algorithm>"
}
```

| Field | |
|---|---|
| `format` | `moitus-signed/1` |
| `kind` | `licence` or `release` |
| `key_id` | the key that signed it: 1 to 64 characters of `a-z`, `0-9`, `.`, `_`, `-` |
| `payload` | the document's bytes, exactly as signed: UTF-8 JSON, at most 1 MiB |
| `signature` | by that key, in its algorithm (README.md, "Signatures"), of the bytes below |

```
signed bytes = binding("signed-document", kind, key_id, SHA-256(payload))
```

with `binding` as binding.md defines it, and SHA-256(payload) the 32 bytes of the decoded
payload's digest, so a payload of any size the envelope allows is one field. The kind is signed, so a
licence's signature never checks as a release's; each key signs one kind only.

**Reading strictly.** Every implementation reads the same bytes the same way:

- JSON: one object; a key twice in any object is refused before anything is decoded (a reader
  that keeps the last of two keys would read what another reader does not).
- base64url: the URL-safe alphabet, no padding, no other character, and the unused low bits of
  the last character zero, so each value has exactly one encoding.
- The signature: in the form of its key's algorithm, and checked in that algorithm alone
  (README.md, "Signatures"): the envelope names no algorithm. The public keys are moitus's own,
  each with its algorithm, built into `moitus`, never read from a file.

A reader checks the envelope before it reads the payload, in this order, and refuses at the first
that fails with the names of README.md:

1. `unknown_format`: not this envelope: a `format` other than `moitus-signed/1`, or a `kind` other
   than the one it expects (either missing or of another type included);
2. `malformed`: any other field missing, of another type or out of range (a `key_id` of other
   characters, base64url that is not strict, a payload over 1 MiB), any field the envelope does
   not define, a key twice;
3. `does_not_open`: a key the installation retired (below), or a key it does not know for that
   kind;
4. `malformed`: a signature not of its key's algorithm's form (an Ed25519 signature of another
   length than 64 bytes; an ECDSA one that is not strict DER);
5. `does_not_open`: a signature that does not check with that key.

Only then does it read the payload, which carries its own `format` and is refused the same way:
`unknown_format` for another payload format, `malformed` for a field missing, of another type or
out of range, or one it does not define. A field is never ignored.

## The keys

moitus's keys that sign licences and releases are kept in a key store and never out of it. Each
`moitus` release carries the public keys it trusts, each with its id, its algorithm and the one
kind it checks. A new key, of the same algorithm or another, is first shipped in a release (signed
by the key before it), and only then used: an installation takes a new key only from a release it
checked.

**Retiring a key.** A release names in `retired_keys` every key moitus no longer signs with, of
either kind: a retired id is never used again. An installation keeps every retired id it has
read, in its own database, for good: a rollback to a version whose `moitus` still trusts the key
does not trust it again, and the installation refuses whatever that key signed, a release naming
it included (`does_not_open`). A key thought exposed is retired by the next release, signed by
another key.

## The licence

```json
{
  "format": "moitus-licence/1",
  "id": "lic_4h8k2m6q9x3c7v1w5t2b",
  "licensee": "Example Hospital Group",
  "installation": "ins_7m2kq9x4c8v1w6tb3hzd",
  "regions": ["us"],
  "issued_at": "2026-12-01T00:00:00.000Z",
  "starts_at": "2026-12-01T00:00:00.000Z",
  "ends_at": "2027-12-01T00:00:00.000Z"
}
```

| Field | |
|---|---|
| `id` | the licence's id: `lic_` and 20 characters of `0-9a-z` |
| `licensee` | the company it is issued to, as it is named: 1 to 200 characters, no control characters |
| `installation` | the installation it covers: `ins_` and 20 characters of `0-9a-z`, the `installation` of its configuration file (install/README.md) |
| `regions` | the regions it covers: 1 to 16 region names (binding.md), each once |
| `issued_at`, `starts_at`, `ends_at` | UTC, RFC 3339 with milliseconds; `starts_at` before `ends_at` |

**What it allows, at a time T, in a region:** a licence that checks, names this installation and
the region, with `starts_at` ≤ T < `ends_at`, is **in force**. Without one in force (none, one that
does not check, of another installation or region, not started or ended), the installation
refuses only what adds to it: creating an organisation (`POST /v1/organisations`) and a bucket
(`POST /v1/buckets`, S3 `CreateBucket`), with `403 licence_ended`. Everything else keeps working:
reading, writing to what exists, sealing and opening, erasing, exporting, the audit log. A licence
never closes what is stored.

A new licence is a new file: the installation reads it again when it changes.

The licence is a commercial control, not a security boundary: it binds to an installation id the
operator writes in the configuration file, not to anything the machine proves, and nothing an
installation protects depends on it.

## The release

A release is a directory moitus publishes: `release.json` (this document, signed, of kind
`release`), the notes, and each image's list of components (an SBOM, CycloneDX JSON) under `sbom/`.
The images themselves are in moitus's registry, named by digest.

```json
{
  "format": "moitus-release/1",
  "version": "1.1.0",
  "released_at": "2027-02-01T00:00:00.000Z",
  "updates_from": "1.0.0",
  "rolls_back_to": "1.0.0",
  "images": [
    {"program": "api", "image": "ghcr.io/moitus-security/moitus-api@sha256:<64 hex>",
     "sbom": "sbom/api.cdx.json", "sbom_sha256": "<64 hex>"}
  ],
  "migrations": [
    {"database": "audit", "name": "0001_audit.sql", "sha256": "<64 hex>"}
  ],
  "retired_keys": [],
  "notes": "<the release notes, Markdown>"
}
```

| Field | |
|---|---|
| `version` | `MAJOR.MINOR.PATCH`, each 0 to 65535, no leading zeros; compared number by number |
| `released_at` | UTC, RFC 3339 with milliseconds |
| `updates_from` | the earliest version this release updates from directly, skipping any between; an installation on an earlier one updates first to a release that covers it |
| `rolls_back_to` | the earliest version an installation updated to this release may roll back to: its migrations only added to what that version reads (install/README.md, "Updating") |
| `images` | one per program, each program once: `vault`, `api`, `s3`, `moitus`, `front`; the image by its digest, and its SBOM's path in the release directory and SHA-256 (lowercase hex) |
| `migrations` | every migration of every database this release carries, released before or now, in the order they run within each database: the database (`global`, `cell`, `audit`, `vault`, `registry`), the file's name (`NNNN_name.sql`, numbered from 0001 without a gap in each database) and its bytes' SHA-256 |
| `retired_keys` | the ids of every key moitus has retired, in the order retired (above); empty until the first |
| `notes` | at most 64 KiB of Markdown, shown to the operator as text, never rendered as HTML |

`updates_from` ≤ `rolls_back_to` < `version`, except for a first release, whose three versions are
equal.

**Migrations are never edited.** An installation keeps the name and SHA-256 of every migration it
ran; it refuses a release that lists one of them with another SHA-256, or that leaves one out.

**Only forward, or back to what ran.** `moitus update` takes only a release whose `version` is
above the running one's, and whose `updates_from` is at or below it. Going back is a rollback
alone: to a version at or above the running release's `rolls_back_to`, and only to a release
whose file's SHA-256 the installation's chain already records (`installation.install` or
`installation.update`, formats/audit.md); never a release the installation has not run.

## Test vectors

`vectors/signed.json`: the test keys (`keys`: id, kind, algorithm, public key), a licence key in
each algorithm among them; licences that check (`licences`), one signed by each licence key, each
with the times and regions at which it is in force or not (`at`); releases that check (`releases`),
one of them retiring a key and one with its notes at their longest (64 KiB), so its payload is over
65,535 bytes; and envelopes and payloads every reader refuses, each with its name (`invalid`): among
them a key twice, base64url with unused bits set, an Ed25519 signature with S + L, one of 64 bytes
under an ECDSA key's id, one of 63 bytes under a key the reader does not know; an ECDSA signature
with n − s, as r and s side by side, with a byte after its DER, with a needless leading zero, with a
third INTEGER, with its length in the long form, with r zero, s zero, r + n, s of n, an r without
its 0x00 so that it reads as negative, and one under an Ed25519 key's id; notes over 64 KiB, and a
file signed by a retired key. Every key in the vectors is a test key and signs nothing real; Ed25519
and ECDSA as RFC 6979 signs are deterministic, so the vectors' signatures are the same on every run.

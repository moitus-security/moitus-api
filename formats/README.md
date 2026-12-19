# Formats

What moitus and its libraries write, byte by byte. A moitus server and every library produce and
read exactly these, and pass the test vectors in `vectors/`.

| Document | What it defines |
|---|---|
| [binding.md](binding.md) | The binding: who and where a key or a sealed thing belongs to, as one canonical value |
| [value.md](value.md) | A sealed value: a field of a record, sealed for a subject or an organisation |
| [file.md](file.md) | A sealed file: a header and segments, so a file is sealed and opened as it streams |
| [index.md](index.md) | The blind index: finding a row by an exact value without unsealing it |
| [audit.md](audit.md) | The audit log's chain and its signed head, so an organisation can check its export |
| [signed.md](signed.md) | The licence and the release, signed by moitus, checked by an installation with no call to moitus |

## Rules every format follows

- **Closed by default.** Every format starts with its own magic and version. Anything else (another
  magic, a version this reader does not know, a length out of range) is refused, never read as
  something else and never served as stored.
- **Bound to where it belongs.** Every key is wrapped, and every value and file sealed, with its
  binding (region, environment, account, organisation, subject) authenticated, so it opens only
  where it was sealed.
- **A refusal is named.** A reader refuses with one of three names, which the API and the
  libraries pass on:
  - `unknown_format`: not this format, or a version this reader does not know;
  - `malformed`: this format, but a length or a value out of range;
  - `does_not_open`: well formed, but it does not open with this key and this binding: changed,
    moved, cut, or sealed for someone else. Nothing of it is returned.
- **Integers** are unsigned and big-endian. **Text** is UTF-8. **Bytes in JSON** are base64url
  without padding in the API, except hashes, which are lowercase hex as `sha256sum` prints them;
  in the vectors, every byte string is lowercase hex.
- **Algorithms:** AES-256-GCM, HKDF-SHA256 (RFC 5869), HMAC-SHA256 and SHA-256 in what is
  sealed (value.md, file.md, index.md): each format names them by its magic and version, and
  another cipher is another version. A signature is in its key's algorithm (below,
  "Signatures"). Nothing else in version 1.

## Signatures

What moitus signs (an audit chain's head and a signing key's rotation, audit.md; a licence and a
release, signed.md; the head of an organisation's registry of subjects and erasures, which its home
region's vault signs for the installation's other regions) names the key that signed it, by its id,
and never an algorithm: the key carries its algorithm. Every list of keys a reader trusts or pins
gives each key's `algorithm` beside its id and public key (the keys built into `moitus`, signed.md;
the keys a region publishes for its audit heads, audit.md; the registry keys an operator pins in
each region for another region), and the key's public bytes and every signature it makes take that
algorithm's form. A new algorithm, a post-quantum one among them, comes as a new key in these lists,
never as a new format.

| `algorithm` | Public key | Signature of the bytes M |
|---|---|---|
| `ed25519` | 32 bytes (RFC 8032): the canonical encoding of a point (y below p, the same bytes when encoded again) not of small order ([8]A is not the identity) | Ed25519 of M: 64 bytes, checked as RFC 8032, section 5.1.7, says: R a canonical encoding of a point, and S below the group's order L |
| `ecdsa-p256-sha256` | the 65-byte uncompressed point on P-256 (SEC 1, 2.3.3) | ECDSA P-256 of SHA-256(M), in strict DER: the `SEQUENCE { r INTEGER, s INTEGER }` and nothing else, nothing before or after it, the same bytes when encoded again as DER. It checks only with r and s from 1 to n − 1 and s at most (n − 1) / 2, n the curve's order: a high s does not check, and a signer that gets one gives n − s |

So each signature has exactly one encoding. A reader:

- checks a signature in its key's algorithm alone, never in one a document or a signature names;
- refuses a key of an algorithm it does not implement, or whose public bytes are not of its
  algorithm's form, and everything that key signed;
- refuses a signature not of its key's algorithm's form (`malformed` where the format names its
  refusals), and one that does not check (`does_not_open`): an Ed25519 signature with S + L, an
  ECDSA one with n − s in the place of s.

Every reader of version 1 implements both.

## Keys

| Key | Held | Seals |
|---|---|---|
| Root key | one per region, in that region's key store (an HSM or cloud KMS); never leaves it | organisation keys and hold keys, nothing else |
| Organisation key | one per organisation and region it uses, in that region's vault, sealed under its root key | the organisation's subject keys and index secret there, and data keys with no subject |
| Subject key | one per subject and region where it has data, sealed under its organisation's key there | the subject's data keys |
| Hold key | one per object version kept after its subject or organisation was erased, sealed under the region's root key | that version's data key, until its retention or hold ends |
| Index secret | in the vault, sealed under the organisation's key | nothing: index keys are derived from it (index.md) |
| Data key | wrapped in the vault; lent for minutes (a lease), when its use is `lent` | nothing itself: a value key and a file secret are derived from it |
| Index key | derived; lent for minutes | blind indexes of one field |

- **Regions.** Keys never leave their region: an organisation that keeps a bucket in another
  region than its home region has a key there, and so does each subject with data there. Erasing a
  subject or an organisation destroys its keys in every region.
- **Versions.** Organisation keys, subject keys and index secrets have versions: rotation adds a
  version and re-wraps every key below the old one before the old one is destroyed; the data is
  never re-sealed. Erasure destroys every version.
- **Erasure under retention.** Erasing a subject or an organisation destroys its keys that day. An
  object version under retention or a legal hold first has its data key re-wrapped under a hold key
  of its own (binding.md, `hold-key`), sealed under the region's root key, so that the organisation's
  keys can go too, and the version can still be read, and only read, until its date or its hold
  ends; then the hold key is destroyed and the version deleted.
- **Keys across regions.** A region other than the organisation's home region makes a subject's key
  there, on first use, only once the home region confirms the subject is registered and not erased
  (asked at that moment, or from the list of registered and erased subjects the home region signs
  and sends to every region the organisation uses); when it cannot confirm, it refuses
  (`503 unavailable`) and makes nothing. An erasure's tombstone goes to every region the
  organisation uses, whether or not the subject has a key there, and each region's restore applies
  the home region's erasures again before it answers.
- **Data keys** have an id (16 random bytes) and no versions. Sealed values and files carry the id,
  and moitus finds the data key, its binding and the version that wraps it by that id. So a sealed
  value never changes when keys rotate, and opens for nobody once its subject or organisation is
  erased.
- **A data key's use** is bound into its wrapping (binding.md): `lent` (lent to the account's
  callers, `POST /v1/data-keys`), `storage` (sealing the objects moitus stores) or `audit` (sealing
  names in the audit log). moitus lends only `lent` keys: a caller never opens a stored object or
  an audit entry with a key it borrowed.
- **One data key, two keys.** A data key never seals anything itself. A value is sealed under its
  value key, a file under keys derived from its file secret:

  ```
  value key   = HKDF-SHA256(secret = data key, salt = none, info = "moitus-value/1", length = 32)
  file secret = HKDF-SHA256(secret = data key, salt = none, info = "moitus-file/1", length = 32)
  ```

- **Field names** starting with `moitus.` are moitus's own (`moitus.audit.object`), and refused
  from callers.
- **What moitus keeps about a stored object** that could confirm its content (its ETag, its
  checksums, its SHA-256 as it arrived) is kept sealed, bound to the object version's place
  (binding.md, `object`), and opened only to answer a caller who may read or list it.

How the vault wraps one key under another is the vault's own: no library reads it. The binding it
authenticates is public (binding.md), so the vault, the storage and every library bind the same
fields the same way.

## The vectors

`vectors/*.json` are written by `reference/` (`go run ./formats/reference` from the repository's
root), a plain transcription of these documents that exists only to produce them;
`go test ./...` checks that the committed vectors are what it produces. Go tests read them from
the package `github.com/moitus-security/moitus-api/formats/vectors` (`vectors.Files`, the same
files embedded), pinned to a version of this repository; other languages read the files. An
implementation is written against the documents and tested against the vectors, never against
`reference/`. Every
key in the vectors is a test key and seals nothing real.

| File | Holds |
|---|---|
| `binding.json` | the binding bytes for every context |
| `value.json` | sealed values that open (`valid`), and ones that must be refused with the named error (`invalid`) |
| `file.json` | sealed streams (`valid`), parts sealed apart from their header, one of them twice (`parts`), and ones to refuse (`invalid`) |
| `index.json` | index keys and indexes, before and after the index secret rotates |
| `audit.json` | chains of entries and their signed heads, with the key that checks them; a key's rotation to a key of another algorithm, a head that key signed, and rotations every checker refuses; chains after restores; exports every checker refuses (`refused`); an installation's chain |
| `signed.json` | the test keys, each with its algorithm; licences, each in force or not at given times and regions, signed in each algorithm; releases; envelopes and payloads every reader refuses |

# The binding

Every key moitus wraps and every value and file it or a library seals is bound to where it
belongs: the region, the environment, the account, the organisation and, when there is one, the
subject. The binding is one canonical value, the same bytes in the vault, the storage, the API and
every library. Each field is length-prefixed, so two different sets of fields never give the same
bytes (an account `ab` with an organisation `c` is not an account `a` with an organisation `bc`),
and no field is ever joined to another as a string.

## Encoding

```
lp(x)    = uint16(len(x)) || x                       a field: its length in bytes, then its bytes
binding  = lp("moitus-binding/1") || lp(context) || lp(field 1) || lp(field 2) || ...
```

A field is at most 65,535 bytes. A text field is its UTF-8 bytes; an integer field is its 4 or 8
bytes, big-endian, written as a field like any other (so `lp(uint32(3))` is `00 04 00 00 00 03`).
An absent subject is the empty field `00 00`: a subject id is never empty.

## Contexts

Every context lists its fields in this order, all of them, always:

| Context | Fields after the context | Where it is used |
|---|---|---|
| `organisation-key` | region, environment, account, organisation, key version (uint32) | the vault, sealing an organisation's key under the root key |
| `subject-key` | region, environment, account, organisation, subject, key version (uint32) | the vault, sealing a subject's key under its organisation's key |
| `index-secret` | region, environment, account, organisation, key version (uint32) | the vault, sealing an organisation's index secret |
| `data-key` | region, environment, account, organisation, subject (or empty), use (`lent`, `storage` or `audit`), data key id (16 bytes) | the vault, wrapping a data key under its subject's key, or its organisation's when it has no subject |
| `value` | region, environment, account, organisation, subject (or empty), field | a sealed value (value.md) |
| `file` | region, environment, account, organisation, subject (or empty) | a sealed file (file.md) |
| `file-part` | part number (uint32) | deriving a part's key (file.md) |
| `index` | region, environment, account, organisation, field, index secret version (uint32) | deriving a field's index key (index.md) |
| `object` | region, environment, account, organisation, bucket, object key, version id | moitus's storage, sealing what it keeps about one object version (its ETag, checksums and SHA-256) |
| `hold-key` | region, environment, account, organisation, bucket, object key, version id | the vault, sealing under the region's root key the key that holds one object version after its subject or organisation is erased |
| `audit-entry`, `audit-head`, `audit-key-rotation` | as audit.md lists them | the audit chain and its signing keys (audit.md) |
| `signed-document` | kind, key id, payload | a licence or a release, signed by moitus (signed.md) |

When the vault wraps one key under another, its additional data is the wrapped key's own header
(which carries the version of the key that wraps it) followed by the binding of the key being
wrapped. So every key carries both versions: its own, in its binding, and its wrapper's, in its
header.

## The fields

| Field | What it is |
|---|---|
| region | the region's name: `us`, later `eu`; 1 to 16 characters of `a-z`, `0-9`, `-` |
| environment | `test` or `live` (an access key's environment: they never share data or keys) |
| account | the account's id, `acc_` and 20 characters of `0-9a-z` |
| organisation | the organisation's id, `org_` and 20 characters of `0-9a-z` |
| subject | the subject's id, which moitus issues when the subject is registered: `sub_` and 20 characters of `0-9a-z`; or empty |
| field | the name the account gives a kind of value (`patients.phone`): 1 to 128 characters of `A-Z`, `a-z`, `0-9`, `.`, `_`, `-`; a name starting with `moitus.` is moitus's own, and moitus and every library refuse it from a caller |
| bucket, object key, version id | an object version's place, as S3 names it |
| use | a data key's use: `lent`, `storage` or `audit` (README, "Keys") |
| key version | 1 and up |

## Test vectors

`vectors/binding.json`: one case per context and per data key use, and a case showing that the same
characters split differently between two fields bind differently.

The audit chain binds the region and the account too (audit.md), so an entry or a head of one
account, organisation or region never checks as another's.

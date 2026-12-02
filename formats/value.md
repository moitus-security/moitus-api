# Sealed values

A sealed value is one field of a record (a phone number, a diagnosis), sealed for a subject, or
for an organisation when it names no subject. The account keeps it in its own database; moitus
keeps the keys. moitus's API seals and opens values (`/v1/values/seal`, `/v1/values/open`), and
the libraries seal and open them on the account's side with a borrowed data key: both write and
read this one format, so either opens what the other sealed.

## Layout

```
"MV" 01                     magic and version 1                         3 bytes
uint8 len || region         the region it was sealed in                 1 + 1 to 16 bytes
key id                      the data key's id                           16 bytes
nonce                       random                                      12 bytes
ciphertext || tag           AES-256-GCM                                 len(value) + 16 bytes
```

Everything before the nonce is the **header**. The additional data is the value's binding
(binding.md, context `value`: region, environment, account, organisation, subject or empty,
field) followed by the header:

```
value key         = HKDF-SHA256(data key, salt = none, info = "moitus-value/1", 32)   (README, "Keys")
ciphertext || tag = AES-256-GCM(value key, nonce, value, binding("value", ...) || header)
```

A value of n bytes seals to 48 + len(region) + n bytes: 50 + n in `us`.

**Text form.** Where a value is kept as text (a `text` column, JSON), it is the sealed bytes in
base64url without padding. A sealed value's text always starts with `TVYB` (`MV` and version 1).

## Sealing

1. Borrow a data key for the subject (`POST /v1/data-keys`, for up to 1,000 subjects at once). The
   answer gives each key, its id, its binding's fields, and the lease: when it ends and how many
   values it may seal.
2. For each value: 12 random bytes from a cryptographically secure source as the nonce, then seal
   as above with the field the account names.
3. Stop using the key when the lease ends or when it has sealed its count, whichever comes first,
   and borrow another. The count is always far below 2^32, the limit for random nonces under one
   key, and is never exceeded.

A library seals and opens a value on the account's side with no limit but memory and GCM's own
(just under 64 GiB). Bytes too large to hold in memory are sealed as a stream (file.md) instead.
Through moitus's API, a value is at most 1 MiB and a request at most 8 MiB.

## Opening

The caller always names the field and the subject it expects (none, for an organisation's own
value), from the row the value was read from.

1. Refuse `unknown_format` unless the value starts with `MV` and version 1; refuse `malformed` when
   the region's length is 0 or above 16, or the value is shorter than its header, nonce and tag.
2. Ask moitus for the data key by its id (`POST /v1/data-keys/open`), at the address of the
   value's region. moitus lends it only to a caller of the key's own organisation and environment,
   only when its use is `lent`, and answers with the key's binding.
3. If the binding's subject is not the one expected: `wrong_subject`, and nothing is opened.
4. Open with the binding, the expected subject and the field. If it fails: `does_not_open`, and
   nothing of the value is returned.

## Keys a library keeps

- A data key, borrowed to seal or to open, is kept in memory only, and forgotten when its lease
  ends.
- A library can open without its keys in memory, so that each open is a loan of its own, recorded
  in the audit log with its purpose and object id (`POST /v1/data-keys/open`).
- When moitus answers that a subject or organisation is erased (`erased`), or the library erases
  one itself, it forgets every key it holds for it at once, in that process.

## What the format guarantees, and what it does not

- A value opens only with its field, subject, organisation, account, environment and region: moved
  to another column, another subject's row or another organisation, it does not open, and the
  caller is told why (`wrong_subject`, `does_not_open`).
- Once its subject or organisation is erased, moitus refuses its data key (`erased`), so it opens
  for nobody. A key already borrowed by another process lives until its lease ends: at most the
  lease limit (`/v1/data-keys`).
- The value's length shows, give or take nothing: a library may pad values before sealing when
  their length says too much.
- An older sealed value of the same field and subject still opens: the format proves where a value
  belongs, not that it is the latest. The account's database decides which is current.

## Test vectors

`vectors/value.json`: `valid` values (data key, key id, nonce, binding, field, plaintext, the
additional data, the sealed bytes and their text form) and `invalid` ones, each with the error a
reader must refuse it with. The data key is the one moitus lends; the value key is derived from it.

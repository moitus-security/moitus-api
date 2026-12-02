# The blind index

A blind index lets the account find a row by an exact value (every record with this phone number)
without unsealing any: beside each sealed value, the account keeps a keyed hash of it, and searches
by the hash of the value it looks for.

## Keys

- Each organisation has an **index secret** in the vault, sealed under its organisation's key,
  apart from every data key. It has versions: rotating it adds a version.
- Each field has its own **index key** for each version of the secret:

  ```
  index key = HKDF-SHA256(secret = index secret (that version), salt = none,
                          info = binding("index", region, environment, account, organisation, field, uint32 version),
                          length = 32)
  ```

- A library borrows the index keys of the fields it needs (`POST /v1/index-keys`), each with its
  version, and keeps them in memory only. Nobody is ever given the index secret.

## The index

```
index = uint32 version || HMAC-SHA256(index key, value)            36 bytes
```

Its text form is base64url without padding (48 characters). The value is hashed exactly as given:
an account that wants `Desk@Example.com` and `desk@example.com` to match normalises the value before
it seals and before it hashes, the same way every time.

The index key is an HMAC-SHA256 key like any other, and an account may also hash parts of a value
(the trigrams of a name, for a partial search), always with the version in front. **Parts are never
hashed under the whole value's field**: they have a field of their own (`patients.name.trigrams`
beside `patients.name`), so their index key is another, and a short value's index never equals a
part's. A library's helper for parts takes the parts' field and refuses the whole value's. Each
part hashed says more about the value (below).

## Rotation

When the index secret rotates, new indexes carry the new version. Rows with the old version still
match only the old version's index, so the account recomputes them (it holds the values sealed
beside them) and searches both versions until it has. moitus destroys the old version when the
account says it has finished, or at the latest when the installation's limit for it ends.

## What it reveals

The documentation says this plainly, to every account:

- **Equality.** Rows with the same index hold the same value in that field. Anyone who reads the
  account's database sees which rows share a value, and how many share it.
- **Guessable values.** A value with few possibilities (a phone number, a birth date, a postcode)
  can be found by whoever holds the field's index key, by hashing every possibility. Parts of a
  value (trigrams) have far fewer possibilities still. The index key is lent only to the account's
  own callers with the `fields` scope, and every loan is in the audit log. **A lent index key works
  until the secret rotates**, not only for its lease: whoever copies one can test guesses against
  that version's indexes for as long as they exist.
- **Erasure.** Erasing a subject destroys the subject's key, so its sealed values never open again,
  but the index rows in the account's database stay as they are, and while the organisation exists
  its index keys still match them. **The account deletes a subject's index rows when it erases the
  subject.** Erasing an organisation destroys its index secret, every version, and with it every
  index key.

## Test vectors

`vectors/index.json`: index secret, binding, field, version, index key, value and index, including
the same value in another field, in another organisation and after a rotation, each with another
index, and a trigram.

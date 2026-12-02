# Sealed files

A sealed file is a header followed by segments of a fixed size, each sealed on its own. A file is
sealed as it arrives and opened as it is read, with memory bounded by one segment, and a byte range
opens only the segments it covers. moitus seals every file it stores this way; a library seals a
file on the account's side the same way before it uploads it, and moitus seals that again like any
file.

## Header

```
"MF" 01                     magic and version 1                         3 bytes
uint8 len || region         the region it was sealed in                 1 + 1 to 16 bytes
key id                      the data key's id                           16 bytes
uint32 segment size         plaintext bytes per segment                 4 bytes
salt                        random                                      32 bytes
```

The segment size is a power of two from 4,096 to 1,048,576 bytes; moitus writes 65,536. Anything
else is `malformed`.

## Keys

Each file has its own key, and each upload of each part a key of its own under it, so one borrowed
data key seals many files, and a part sent again (S3 lets a client upload a part number twice)
never reuses a nonce:

```
file secret = HKDF-SHA256(secret = data key, salt = none, info = "moitus-file/1", length = 32)
file key    = HKDF-SHA256(secret = file secret, salt = the header's salt,
                          info = binding("file", region, environment, account, organisation, subject or empty) || header,
                          length = 32)
part key    = HKDF-SHA256(secret = file key, salt = the part's salt,
                          info = binding("file-part", uint32 part number),
                          length = 32)
```

- Every byte of the header is in the file key's derivation: change one and no segment opens.
- **A part's salt** is 16 random bytes, drawn anew every time a part is sealed, even when the same
  part number is sealed again. A reader takes it from where the part was recorded (below), never
  from whoever hands it the part's bytes.

## Parts and segments

A file is one or more **parts**, numbered from 1 to 10,000 (as S3 numbers the parts of a multipart
upload); a file written in one go is part 1. Each part is a run of segments, numbered from 0 within
the part:

- every segment holds exactly the segment size of plaintext, except the part's last one, which
  holds from 1 byte to the segment size (0 bytes only when the part is empty);
- segment i of part p is sealed with AES-256-GCM under the part's key, with no additional data and
  the nonce

  ```
  uint32 p || uint32 i || flags || 00 00 00            12 bytes
  ```

  where `flags` is `01` for the part's last segment and `00` otherwise;
- a sealed segment is its ciphertext and its 16-byte tag: the segment size plus 16 bytes, the last
  one shorter.

So a segment opens only at its own place: moved to another position or another part, or a part cut
after a whole segment, it does not open (`does_not_open`).

## The stream, and moitus's own storage

- **A stream** (what a library writes, and what it uploads) is the header, part 1's salt, then
  part 1's segments. Opening it reads segments of the segment size plus 16 bytes; the last read is
  the last segment, which must be flagged as last. A stream cut, extended or reordered does not
  open.
- **moitus's own storage** keeps a file's header in its database, beside the file's record (its
  parts, each with its salt and size, and the header's SHA-256), and the parts' segments in the
  bucket, so the parts of a multipart upload are sealed in any order, as they arrive. A part
  uploaded again gets a new salt, and replaces the earlier record. On every read, the header must
  match the one recorded for the current version of the object, and each part opens only with its
  recorded salt, so bytes put back from an older version, an earlier upload of a part, or another
  object are refused, never served.

## Byte ranges

For a range from byte a to byte b of the plaintext, a reader finds the part and the segment of a
and of b from the parts' sizes, reads only those segments, opens each whole, and returns the bytes
asked for. A segment is never returned until it has opened.

## Limits

A part holds at most 2^32 segments. With moitus's 65,536-byte segments, a part holds up to 256 TiB,
far above S3's 5 GiB per part.

## Test vectors

`vectors/file.json`:

- `valid`: streams of 0, 1, 4,095, 4,096, 4,097 and 8,292 bytes with 4,096-byte segments: the data
  key, key id, salt, binding, plaintext, header, file key, part salt, part key and the stream;
- `parts`: parts 1, 2 and 5 of one file of an organisation (no subject), each sealed apart with its
  own salt and the header kept beside them, and part 2 sealed a second time with other bytes,
  under another salt and so another key;
- `invalid`: streams to refuse, each with its error (cut, reordered, a segment from another file,
  another stream's part salt, another subject, a changed byte, an unknown version, a bad segment
  size, a header alone).

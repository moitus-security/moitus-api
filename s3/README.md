# The S3 API

moitus answers the part of the Amazon S3 API that applications use to keep files: buckets, objects,
multipart uploads, presigned URLs, object lock and lifecycle. An application that keeps files in
Amazon S3, Cloudflare R2, Google Cloud Storage's XML API, MinIO, Backblaze or Wasabi moves to
moitus by changing its endpoint and its access keys. Every operation is tested with the official
AWS libraries (Go, JavaScript, Python, Java).

What moitus answers, operation by operation: [operations.md](operations.md). Everything else is
refused with `501 NotImplemented`, never ignored.

## Addresses

Each region has its own address: `https://s3.<region>.moitus.com` in moitus Cloud (`us` today),
and the installation's own in a self-hosted moitus.

- **Path style:** `https://s3.us.moitus.com/<bucket>/<key>`.
- **Virtual-hosted style:** `https://<bucket>.s3.us.moitus.com/<key>`.

Only HTTPS. A bucket answers only at its region's address; at another region's, the request is
refused with `301 PermanentRedirect`, its `<Endpoint>` naming the right address, and only to a
caller whose signature checks and who may see the bucket.

## Signing

Requests are signed with AWS Signature Version 4, by an access key's id and secret (created in
moitus Control or through `POST /v1/access-keys`):

- in the `Authorization` header, or in the query string (presigned URLs);
- the payload as `UNSIGNED-PAYLOAD`, its SHA-256, or in `aws-chunked` encoding
  (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`, `STREAMING-UNSIGNED-PAYLOAD-TRAILER`,
  `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`), each chunk's signature and the trailer checked;
- the service is `s3`. The region in the credential scope is the client's to choose (`us-east-1`,
  `auto` or the moitus region): the address decides where the data lives, so a client configured
  for `us-east-1` works unchanged;
- `host` is always signed, and so is every `x-amz-*` header the request carries: one that is not is
  refused (`403 AccessDenied`, "There were headers present in the request which were not
  signed"), as S3 does;
- in a presigned URL for a write, the subject (`x-amz-meta-moitus-subject`) and the lock
  (`x-amz-object-lock-mode`, `-retain-until-date`, `-legal-hold`) are taken only from what the
  signature covers: whoever holds the URL cannot choose another subject or lock the object;
- a request whose date is more than 15 minutes from moitus's clock is refused
  (`403 RequestTimeTooSkewed`);
- anonymous requests are refused (`403 AccessDenied`): no bucket or object is ever public. The one
  unsigned request answered is a browser's CORS preflight (`OPTIONS` with `Origin` and
  `Access-Control-Request-Method`), from the bucket's CORS rules alone and never with anything the
  bucket holds: a preflight no rule allows, for a bucket that exists or not, is refused with the
  same `403 AccessDenied`.

moitus keeps each secret sealed under an authentication key held by the region's key store, and
opens it only to check a signature: never plain in its database or its backups. Its own logs never
record a query string (where presigned URLs carry their signature), an `Authorization` header or
an object key: they record the request id.

**Presigned URLs** last at most `X-Amz-Expires` seconds, and never longer than the installation's
limit (900 seconds by default, a setting of at most 3,600): a longer one is refused
(`400 AuthorizationQueryParametersError`). Each use of one is in the audit log.

## Access keys

Each access key belongs to an account or to one of its organisations, is `test` or `live`, and has
scopes. The S3 API needs the `files` scope; a bucket's configuration writes (`CreateBucket`,
`DeleteBucket`, and putting its versioning, object lock, lifecycle or CORS), a version's retention
and legal hold (`PutObjectRetention`, `PutObjectLegalHold`), and a legal hold at a write
(`x-amz-object-lock-legal-hold: ON`) need `admin` as well, and are refused without it
(`403 AccessDenied`). A retention date at a write needs only `files`: it is bounded by the
installation's maximum retention, and a legal hold has no date to bound. A key may also be limited to some buckets. A key sees
only its own environment's buckets, and only its organisation's (an account's key, every
organisation of the account). An access key id is `MOL` (live) or `MOT` (test) and 17 more
characters of `A-Z` and `2-7`: 20 in all, as S3 libraries expect.

## Buckets

- **Names** follow S3's rules, without dots: 3 to 63 characters of `a-z`, `0-9` and `-`, starting
  and ending with a letter or digit. A name is unique in its region, across every account and both
  environments, as virtual-hosted addresses need.
- **Region:** a bucket chooses its own region, which may differ from its organisation's home
  region; the organisation's and its subjects' keys for it are made and kept in the bucket's
  region, and its files and keys never leave it. `CreateBucket` is sent to the address of the
  region wanted: a `LocationConstraint` that names another region is refused
  (`400 InvalidLocationConstraint`), and absent it means the address's region. A region that does
  not fit the countries the organisation serves is refused (`400 InvalidLocationConstraint`, the
  reason in the message): such a bucket is created with `POST /v1/buckets`, which asks for
  confirmation.
- **Organisation:** a bucket belongs to one organisation. `CreateBucket` with an organisation's
  key creates it there. With an account's key it works only when the account has one
  organisation; otherwise it is refused (`400 InvalidRequest`) and the bucket is created with
  `POST /v1/buckets`, which names the organisation.
- **Licence:** a self-hosted installation with no licence in force refuses `CreateBucket`
  (`403 AccessDenied`, its message starting `licence_ended:`); every other operation keeps working
  (formats/signed.md, "The licence").
- **Versioning and object lock** are chosen when the bucket is created
  (`x-amz-bucket-object-lock-enabled: true` turns both on, and neither can be turned off).

## The subject of a file

Every object is sealed under its subject's key, or under its organisation's when it names no
subject. The subject is named:

- **by metadata** (the default): `x-amz-meta-moitus-subject: <subject id>`, which every S3 library
  sends as user metadata;
- or **by the bucket's rule**, set with `PATCH /v1/buckets/{bucket}`: `prefix` takes the first
  `/`-separated part of the object's key as the subject; with it, a metadata header, when sent,
  must name the same subject.

A bucket may require a subject (`subject_required`): an object without one is refused. The subject
must have been registered (`POST /v1/subjects`, which answers its id, `sub_` and 20 characters)
before the first object sealed for it. With the `prefix` rule, an object's key starts with the
subject's id: `sub_8k2m5q9x3c7v1w4t6bzd/calls/c-7f3a.wav`.

| Case | Answer |
|---|---|
| no subject is named | sealed under the organisation's key (or refused when the bucket requires one: `400 SubjectRequired`) |
| the subject was never registered | `400 NoSuchSubject` |
| the subject was erased | `410 SubjectErased` (and its objects are gone: see "Erasure") |
| metadata and rule name different subjects | `400 SubjectMismatch` |

`CopyObject` keeps the source's subject, unless `x-amz-metadata-directive: REPLACE` names another
one in the same organisation, in which case the copy is sealed for the new subject. A copy between
organisations is refused (`403 AccessDenied`).

## Sealing

- moitus seals every object as it arrives, in segments (`formats/file.md`), under a data key of its
  own wrapped by the subject's or the organisation's key, and opens it as it is read. Nothing is
  ever kept plain. Responses carry `x-amz-server-side-encryption: AES256`.
- `x-amz-server-side-encryption: AES256` on a request is accepted (it is what moitus does anyway).
  `aws:kms`, `aws:kms:dsse` and customer keys (`x-amz-server-side-encryption-customer-*`) are
  refused (`400 InvalidArgument`): the keys are moitus's.
- A file sealed by a moitus library before its upload is, to moitus, a file like any other, and is
  sealed again.
- **User metadata** (`x-amz-meta-*`, except `moitus-subject`) and `Content-Disposition` are sealed
  with the object. The key, size, `Content-Type` and dates are not: moitus needs them to list and
  to answer ranges.
- **Object keys are treated as personal data**: in the audit log they are sealed; when a subject is
  erased its objects, keys included, are deleted. They should not hold personal data in the first
  place: name files by opaque ids.
- **ETag and checksums, as S3 computes them, sealed at rest.** They are answered unchanged, so the
  checks S3 libraries make keep working, but moitus's database and backups never show which files
  are equal or confirm a known document:
  - `Content-MD5` and the checksums (`x-amz-checksum-crc32`, `-crc32c`, `-crc64nvme`, `-sha1`,
    `-sha256`) are checked over the file as it arrives;
  - the **ETag** is the MD5 of the file for an object put in one request, and for a multipart
    upload the MD5 of the parts' MD5s followed by `-` and the number of parts, as S3 gives it. It
    is kept sealed under the organisation's key, bound to the bucket, key and version
    (`formats/binding.md`, `object`), and opened to answer `PutObject`, `HeadObject`, `GetObject`,
    `CopyObject`, `CompleteMultipartUpload` and listings;
  - the **checksums** and the file's **SHA-256** (proof of integrity, also in the audit log,
    sealed) are kept sealed with the object, and opened only to answer `GetObject`, `HeadObject`
    (with `x-amz-checksum-mode: ENABLED`) or `GetObjectAttributes` to a caller who may read the
    object.

  What is left, as on S3: the organisation's own callers who can list a bucket see which of its
  files are equal. A file that must not show even that is sealed by a library first.
  Each of these is tested with the official AWS libraries: an ETag checked after a single and a
  multipart upload, a checksum validated on upload and on download, and the ETag in a listing.
- **Reading:** an object opens only at its own place, from the bytes recorded for its current
  version. Bytes that were changed, moved, or put back from an older version or another object are
  refused (`500 ObjectDamaged`), never served. A segment is sent only once it has opened: if one
  fails part-way through a response, the connection is closed before the response's length, and
  the client sees the download fail.

## Erasure

Erasing a subject (`POST /v1/erasures`) is done at once: its keys are destroyed that day in every
region, its objects never open again, and they are deleted, keys and versions included, each
deletion in the audit log. Nothing new is stored or sealed for it (`410 SubjectErased`).

A delete marker is its key's subject's too: the subject of the version it hides or, when it hides
none, the one the bucket's `prefix` rule names. It is deleted with the subject, so no key of an
erased subject stays, and a delete that would add one for an erased subject answers
`410 SubjectErased`. A key that keeps versions after an erasure (another subject's, or one under
retention or a legal hold) has the newest of them as its latest; a key the erased subject had
deleted stays deleted.

An object version under retention or a legal hold is the one exception: before the subject's key
is destroyed, the version's data key is re-wrapped under a hold key of its own, sealed under the
region's root key, so it can still be read (`GetObject`, `HeadObject`), and nothing else, until its
date or its hold ends. Then the hold key is destroyed and the version deleted. Reading any other
object of the subject answers `410 SubjectErased`.

Erasing an organisation does the same for each of its subjects and the organisation's own keys,
and deletes its buckets once nothing in them is held: the hold keys are under the region's root
key, so the organisation's keys still go that day.

In a bucket outside the organisation's home region, a subject's first object there needs the home
region to confirm the subject is registered and not erased; when it cannot, the write is refused
(`503 ServiceUnavailable`) and nothing is made.

## Retention, legal hold and lifecycle

- **Object lock** only in `COMPLIANCE` mode: until its date, nobody, the account included, changes
  or deletes the object version, and the date can only move later. `GOVERNANCE` is refused
  (`400 InvalidRequest`): moitus has no way around a retention.
- **Legal hold** (`ON`, `OFF`) keeps an object version past its retention date until it is lifted.
- **Lifecycle:** expiration by days or by date, by prefix, of current and noncurrent versions, and
  the abort of incomplete multipart uploads. It never deletes a version under retention or a legal
  hold. Each deletion it makes is in the audit log (`object.expire`, its caller `lifecycle`). A
  rule that is `Disabled` is kept and never applied. A delete marker with no version left behind
  it is deleted only by a rule's `ExpiredObjectDeleteMarker`. Transitions between storage classes
  are refused (`501 NotImplemented`).
- Deleting a locked version is refused (`403 AccessDenied`). Deleting a locked object without a
  version id adds a delete marker, as S3 does.

## Errors

Errors are S3's XML: `<Error><Code>…</Code><Message>…</Message><Resource>…</Resource>
<RequestId>…</RequestId></Error>`, with S3's codes and statuses where S3 has one. moitus's own:

| Status | Code | When |
|---|---|---|
| 400 | `NoSuchSubject` | the subject named was never registered in the organisation |
| 400 | `SubjectRequired` | the bucket requires a subject and none was named |
| 400 | `SubjectMismatch` | the metadata and the bucket's rule name different subjects |
| 410 | `SubjectErased` | the subject, or its organisation, was erased |
| 500 | `ObjectDamaged` | the stored bytes are not the ones moitus recorded, or do not open |

`<RequestId>` and `x-amz-request-id` are the request's id in the audit log.

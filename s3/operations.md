# S3 operations

What moitus answers, as S3 answers it, with the differences named. An operation not in the first
two tables is refused with `501 NotImplemented`. A request parameter or header moitus does not
handle is refused (`400 InvalidArgument` or `501 NotImplemented`), never ignored, except where a
table says so.

## Buckets

| Operation | Notes |
|---|---|
| `ListBuckets` | the buckets the key may see (its organisation's, or every organisation's of its account), in its environment; `prefix`, `max-buckets` and `continuation-token` work |
| `CreateBucket` | the region is the address's, and may differ from the organisation's home region; `LocationConstraint` must name it or be absent; a region that does not fit the countries the organisation serves is refused (`POST /v1/buckets` confirms it); `x-amz-bucket-object-lock-enabled: true` turns on versioning and object lock for good; `x-amz-acl` only `private`; ownership controls only `BucketOwnerEnforced` |
| `HeadBucket` | answers `x-amz-bucket-region` |
| `DeleteBucket` | only an empty bucket, with no version and no incomplete upload |
| `GetBucketLocation` | the bucket's moitus region |
| `GetBucketVersioning`, `PutBucketVersioning` | `Enabled` turns it on; `Suspended` is refused on a bucket with object lock; MFA delete is refused |
| `GetObjectLockConfiguration`, `PutObjectLockConfiguration` | a default retention in `COMPLIANCE` mode, in days or years; only on a bucket created with object lock |
| `GetBucketLifecycleConfiguration`, `PutBucketLifecycleConfiguration`, `DeleteBucketLifecycle` | `Expiration` (`Days`, `Date`, `ExpiredObjectDeleteMarker`), `NoncurrentVersionExpiration`, `AbortIncompleteMultipartUpload`, filtered by `Prefix`; a rule whose `Status` is `Disabled` is kept, answered and never applied; `Transition`, tag or size filters and `NewerNoncurrentVersions` are refused. Unlike S3, a delete marker with no version left behind it is deleted only by `ExpiredObjectDeleteMarker`, never by a `Days` or `Date` expiration |
| `GetBucketCors`, `PutBucketCors`, `DeleteBucketCors` | so an app in a browser uploads and plays files through presigned URLs: origins named exactly (no `*`), methods `GET`, `HEAD`, `PUT`, `POST` (for multipart), headers (a name, or one with a single `*`), `ExposeHeader`, `MaxAgeSeconds` and a rule's `ID`; a preflight (`OPTIONS`) is answered unsigned from these rules alone, and a refused one is `403 AccessDenied` whether the bucket exists or not; a signed response carries the CORS headers of the rule that allows its `Origin` |
| `GetBucketEncryption` | always `AES256`, applied by moitus; `PutBucketEncryption` and `DeleteBucketEncryption` are refused |

## Objects

| Operation | Notes |
|---|---|
| `PutObject` | up to 5 GiB; the subject by metadata or the bucket's rule; checksums and `Content-MD5` checked; `If-None-Match: *` and `If-Match` as S3 (conditional writes); `x-amz-object-lock-mode` (only `COMPLIANCE`), `-retain-until-date` and `-legal-hold` (`ON` needs `admin`); `x-amz-acl` only `private`; `x-amz-storage-class` only `STANDARD`; tags refused |
| `GetObject` | one byte range (`bytes=a-b`, `bytes=a-`, `bytes=-n`); several ranges are refused (`400 InvalidArgument`); `partNumber`; `versionId`; `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`; `response-content-type`, `-disposition`, `-cache-control`, `-expires`, `-language`, `-encoding` in presigned URLs; `x-amz-checksum-mode: ENABLED` |
| `HeadObject` | as `GetObject`, without the body; the object's user metadata, opened |
| `DeleteObject` | with or without `versionId`; a locked version is refused (`403 AccessDenied`) |
| `DeleteObjects` | up to 1,000 keys, each answered on its own; `Content-MD5` or a checksum required, as S3 requires |
| `CopyObject` | within one organisation and one region (a copy to a bucket in another region is refused, `400 InvalidRequest`: keys never leave their region); up to 5 GiB; `x-amz-metadata-directive` `COPY` or `REPLACE` (a new subject in the same organisation is sealed for it); `x-amz-copy-source-if-*`; the lock as for `PutObject` |
| `ListObjectsV2` | `prefix`, `delimiter`, `max-keys` (up to 1,000), `start-after`, `continuation-token`, `fetch-owner`, `encoding-type=url` |
| `ListObjects` | the first version of the listing, for the tools that still use it: `prefix`, `delimiter`, `marker`, `max-keys`, `encoding-type=url` |
| `ListObjectVersions` | `prefix`, `delimiter`, `key-marker`, `version-id-marker`, `max-keys`, `encoding-type=url` |
| `GetObjectRetention`, `PutObjectRetention` | `COMPLIANCE` only; a date can only move later; `x-amz-bypass-governance-retention` is refused; putting it needs `admin` |
| `GetObjectLegalHold`, `PutObjectLegalHold` | `ON` or `OFF`; putting it needs `admin` |
| `GetObjectAttributes` | `ETag`, `Checksum`, `ObjectParts`, `ObjectSize`, `StorageClass`; the ETag and checksums opened from their seal |

## Multipart uploads

| Operation | Notes |
|---|---|
| `CreateMultipartUpload` | the subject, metadata, lock and checksum algorithm are given here, as for `PutObject` |
| `UploadPart` | parts 1 to 10,000, each 5 MiB to 5 GiB except the last; each sealed as it arrives, in any order; a part number sent again replaces the earlier one and is sealed under a new key (formats/file.md) |
| `UploadPartCopy` | from an object of the same organisation and region; `x-amz-copy-source-range` |
| `CompleteMultipartUpload` | the parts named, in ascending order, with their ETags and checksums; up to 5 TiB |
| `AbortMultipartUpload` | its sealed parts are deleted |
| `ListParts`, `ListMultipartUploads` | as S3 |

## Refused

Each of these is refused with `501 NotImplemented`, unless named otherwise:

- access control beyond the access key: bucket policies, ACLs (`Get`/`PutBucketAcl`,
  `Get`/`PutObjectAcl`), public access blocks, ownership controls other than `BucketOwnerEnforced`;
- tags (`*Tagging`), and `x-amz-tagging` on a write;
- encryption chosen by the client: `PutBucketEncryption`, `DeleteBucketEncryption`, SSE-KMS and
  SSE-C (`400 InvalidArgument`);
- storage classes other than `STANDARD` (`400 InvalidStorageClass`), `RestoreObject`, transitions;
- browser form uploads (`POST` object), `SelectObjectContent`, torrents;
- website hosting, logging, notifications, replication, inventory, analytics, metrics,
  intelligent tiering, accelerate, requester pays;
- directory buckets (S3 Express One Zone) and everything of the `s3control` API;
- `GOVERNANCE` retention (`400 InvalidRequest`).

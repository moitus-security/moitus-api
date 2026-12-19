# moitus's API

Everything moitus does is in its own API, version 1, described in [openapi.yaml](openapi.yaml)
(OpenAPI 3.1). moitus Control uses only it. Files themselves go through the S3 API (`s3/`); this
API manages them and everything else.

## Addresses

Each region answers at its own address: `https://api.<region>.moitus.com/v1/...` in moitus Cloud
(`api.us.moitus.com` today), the installation's own in a self-hosted moitus. Keys and data never
leave their region, so each request goes where what it touches lives:

| What | Answered at |
|---|---|
| the account, its organisations, its access keys | every region's address |
| registering subjects, erasing, the erasure records | the organisation's home region |
| a bucket and its objects | the bucket's region |
| data keys, index keys, sealing and opening values | the region whose keys seal them (a value names its region) |
| the audit log | each region, for its own chains |

At the wrong address, `421 wrong_region` names the right one, and only to a caller that
authenticated and may see what it asked for. An organisation has a key in each region it uses, and
a subject in each region where it has data; erasing either destroys its keys in every region.

## Authentication

Every request but `GET /v1/health` and `GET /v1/audit/keys` is signed with an access key, with AWS
Signature Version 4, as the S3 API is (`s3/README.md`, "Signing"), for the service `moitus`: the
secret never travels. AWS's signers and moitus's libraries sign any request.

- `Authorization: AWS4-HMAC-SHA256 Credential=<access key id>/<date>/<region>/moitus/aws4_request,
  SignedHeaders=…, Signature=…`, with `x-amz-date`;
- `x-amz-content-sha256` is the body's SHA-256, always (no unsigned payload);
- `host` and every `x-amz-*` and `moitus-*` header present are signed, or the request is refused;
- a request dated more than 15 minutes from moitus's clock is refused;
- the signature is never taken from the query string.

A request without a valid signature, or with a revoked or expired key, is refused
(`401 unauthorised`) and recorded in the installation's security log; nobody's audit chain holds
it, since it is nobody's yet. **Secrets** are kept sealed under an authentication key held by the
region's key store, opened only to check a signature: never plain in moitus's database or its
backups.

- **Environment.** A key is `test` or `live`, and sees only its environment's data: test and live
  share no bucket, subject, key or value.
- **Scopes.** A key has one or more:

  | Scope | Allows |
  |---|---|
  | `files` | the S3 API (its bucket configuration writes need `admin` too), and reading objects' records |
  | `fields` | borrowing data keys and index keys, sealing and opening values |
  | `admin` | organisations, subjects (it holds `subjects`), buckets (through the S3 API too: creating, deleting, and writing a bucket's versioning, object lock, lifecycle and CORS), retention and legal hold (through the S3 API too, a legal hold at a write included), access keys |
  | `subjects` | registering, listing and reading subjects |
  | `audit` | reading and exporting the audit log, listing and reading subjects and erasures |
  | `erase` | erasing a subject or an organisation |

  Every signed key, whatever its scopes, also reads its account (`GET /v1/account`) and the
  organisations it may act in (`GET /v1/organisations`, and each by its id): their metadata
  (names, regions, countries served, limits), never a subject, a key or a value. A request outside
  the key's scopes is refused (`403 forbidden`). A key creates only keys with scopes it has (a key
  with `admin` holds `subjects`, and so may give it), in its own organisation and environment. A
  program that only registers subjects holds `subjects` and no `admin`: besides its subjects it
  reads only that metadata and what anyone reads (`/v1/health`, `/v1/audit/keys`).
- **Organisation.** A key belongs to an account or to one organisation. An organisation's key acts
  in its own organisation. An account's key acts as any of its organisations by naming it in the
  header `Moitus-Organisation: org_…`; every act is recorded in that organisation's audit log with
  the account as `acting_as`. A request about an organisation that names none, or names one the key
  may not act in, is refused (`400 invalid_request` and `403 forbidden`).

## Requests and responses

- JSON in and out (`application/json`), UTF-8. A field the operation does not define is refused
  (`400 invalid_request`): nothing is silently ignored. A client ignores response fields it does
  not know, which version 1 may add.
- Bytes are base64url without padding. Times are RFC 3339 in UTC.
- Every response carries `Moitus-Request-Id`, the id the audit log records the request under. A
  request may name its own in the header `Moitus-Request-Id`: 8 to 64 characters of `A`–`Z`,
  `a`–`z`, `0`–`9`, `.`, `_` and `-`. moitus then answers with it and records it as the
  `request_id` of every audit entry the request writes. Any other value is ignored, and moitus
  makes one. The id is written plain in the audit log: it is the caller's own reference (its own
  request id), opaque, never a name, an email or another personal value. Like every `moitus-*`
  header present, it is signed.
- **moitus's own logs** never record a query string, an `Authorization` header, a secret, an object
  key or a value: they record the request id, and the audit log says the rest.
- **Lists** take `limit` (1 to 1,000, 100 by default) and `cursor`, and answer `items` and
  `next_cursor` (absent at the end).
- **Batches** (sealing, opening, borrowing keys) take up to 1,000 items and answer each item in
  order, each with its result or its own `error`, so one refused item never hides the others.

## Errors

A refusal is an RFC 9457 problem (`application/problem+json`):

```json
{
  "type": "https://moitus.com/docs/errors/erased",
  "title": "The subject was erased",
  "status": 410,
  "code": "erased",
  "detail": "Subject sub_8k2m5q9x3c7v1w4t6bzd was erased on 2026-12-02T09:06:00Z.",
  "request_id": "req_01JE…"
}
```

`code` is stable: a client branches on it, never on `title` or `detail`. A client treats a code it
does not know by its status. An item of a batch refused on its own carries `{"code", "detail"}` in
its `error`.

| Status | Code | When |
|---|---|---|
| 400 | `invalid_request` | the request is not what the operation takes: `errors` lists each field and what is wrong with it |
| 401 | `unauthorised` | no access key, or not a valid one |
| 403 | `forbidden` | the key's scopes, environment, organisation or buckets do not allow it |
| 403 | `licence_ended` | creating an organisation or a bucket, in a self-hosted installation with no licence in force (formats/signed.md, "The licence"); everything else keeps working |
| 404 | `not_found` | no such resource, or not one this key may see |
| 409 | `already_exists` | a bucket's name is taken in the region |
| 409 | `region_confirmation_required` | an organisation's home region, or a bucket's region, does not fit the countries the organisation serves; `reasons` says why |
| 409 | `bucket_not_empty` | a bucket with objects, versions or uploads cannot be deleted |
| 409 | `locked` | retention or a legal hold keeps the object as it is |
| 410 | `erased` | the subject or organisation was erased, or is being erased |
| 421 | `wrong_region` | what was asked for lives in another region: `region` and `address` name it |
| 422 | `no_subject` | the subject was never registered in the organisation |
| 422 | `unknown_format` | not a sealed value, or a version moitus does not know (formats/README.md) |
| 422 | `malformed` | a sealed value whose lengths are out of range |
| 422 | `does_not_open` | a sealed value that does not open here: changed, moved, or sealed for another field, subject or organisation |
| 422 | `wrong_subject` | a sealed value that opens, but for another subject than the one the request expects |
| 429 | `rate_limited` | too many requests: `Retry-After` says when to try again |
| 500 | `server_error` | moitus failed; the request id finds it in moitus's logs |
| 503 | `unavailable` | a part of moitus does not answer (the vault, the database, the storage); try again |

## Leases

A borrowed data key or index key is lent for a lease: it ends at `expires_at`, and a data key seals
at most `max_seals` values. The installation sets both (5 minutes and 1,000,000 by default); version
1 never lends a key for more than 60 minutes or more than 16,777,216 seals. A library forgets the
key when its lease ends (formats/value.md, "Keys a library keeps"). An erasure ends every lease at
the latest when it would end anyway, and no new one is lent. An index key's lease says how long a
library keeps it; the key itself works until its index secret rotates (formats/index.md).

Each loan may carry a `purpose` (a short word, `support`) and, per item, an `object_id` (the
caller's id for what it opens the key for). Both are written to the audit entry of that loan, the
object id sealed with the names.

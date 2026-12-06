# moitus API

The contract of [moitus](https://moitus.com), secure storage for companies: what every moitus
server answers and what every moitus library is built against. A server and a library never depend
on each other; both are tested against this repository.

| Folder | What it holds |
|---|---|
| [`openapi/`](openapi/) | moitus's own API (`/v1`), as OpenAPI 3.1: accounts, organisations, subjects, buckets, access keys, data keys, sealed values, erasure, retention, the audit log; its conventions and errors |
| [`s3/`](s3/) | the operations of the Amazon S3 API that moitus answers, how it answers each, and what it refuses |
| [`formats/`](formats/) | the binding, sealed values, sealed files, the blind index, the audit chain, the licence and the release, byte by byte, with test vectors every implementation must pass |
| [`install/`](install/) | a self-hosted installation's configuration file: its keys, the JSON Schema, an example and the files every reader accepts and refuses |

## Versions

What is published here never changes. A client written against a published version keeps working
for as long as moitus serves that version.

- **moitus's API** is versioned in its path (`/v1`). Within a version, moitus only adds what a
  client written for it cannot notice: a new operation, a new optional request field, a new
  response field, a new value of an enum a client is told to expect more of (audit event types).
  Anything else (a field removed, renamed or made required, a meaning changed, a refusal where
  there was none) is a new version, `/v2`, served beside `/v1`.
- **Error codes** never change meaning. A new code is added only with a status a client already
  handles, and a client treats a code it does not know by its status.
- **The S3 API** follows S3. moitus may answer more of it over time; what it answers is never
  answered differently.
- **Formats** carry their version in their first bytes. A published format version is never
  changed: a new one gets a new version, and every reader keeps reading the old ones. moitus starts
  writing a new format only once an installation can no longer roll back to a release that cannot
  read it.
- **Test vectors** are never edited once published; new cases are added beside them.
- This repository is tagged `v1.0.0` when version 1 is first published; later tags only add.

## Checking it

- `go test ./...`: the committed vectors are what `formats/reference` produces from the
  documents (`go run ./formats/reference` writes them; Go 1.27, standard library only).
- `install/vectors/config.json`, the configuration files every reader accepts and refuses, are
  written by hand, never edited once published, and agree with `install/config.schema.json`;
  `go test ./...` checks they are whole, and the core's reader runs them.
- Every moitus server and library runs the vectors in its own tests, and its S3 layer is tested
  with the official AWS libraries.

## Status

Version 1 is agreed. moitus's core and its libraries are built against it; no version is released
until moitus's first release.

Licensed under the [Apache License 2.0](LICENSE).

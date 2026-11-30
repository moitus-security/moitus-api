# moitus API

The contract of [moitus](https://moitus.com), secure storage for companies: what every moitus
server answers and what every moitus library is built against. A server and a library never depend
on each other; both are tested against this repository.

| Folder | What it holds |
|---|---|
| `openapi/` | moitus's own API (`/v1`), as OpenAPI 3.1 |
| `s3/` | the operations of the Amazon S3 API that moitus answers, and how it answers each |
| `formats/` | the sealed-value format, with test vectors every implementation must pass |

Each version of each API stays as it is once it is published; a change that would break it is a
new version beside it.

Being written: the first version comes before any code that implements it.

Licensed under the [Apache License 2.0](LICENSE).

// Package vectors holds the test vectors of formats/*.md, as the JSON files beside it, so a Go
// implementation's tests read them from a pinned version of this repository:
//
//	b, err := vectors.Files.ReadFile("value.json")
//
// It holds nothing else: no implementation of any format.
package vectors

import "embed"

// Files are binding.json, value.json, file.json, index.json, audit.json and signed.json
// (formats/README.md).
//
//go:embed *.json
var Files embed.FS

// Package vectors holds the configuration files of install/README.md every reader accepts and
// refuses, as the JSON file beside it, so a Go implementation's tests read them from a pinned
// version of this repository:
//
//	b, err := vectors.Files.ReadFile("config.json")
//
// It holds nothing else: no reader of the configuration.
package vectors

import "embed"

// Files is config.json: valid files, each with its bytes' SHA-256 (as the installation's chain
// records it), and invalid ones, each with where it is refused (at).
//
//go:embed *.json
var Files embed.FS

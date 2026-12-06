package vectors

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The cases are JSON, the first valid file is the example, each valid file's sha256 is its bytes',
// and no two cases are the same file.
func TestTheConfigurationCasesAreWhole(t *testing.T) {
	b, err := Files.ReadFile("config.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Valid, Invalid []struct{ Description, At, File, SHA256 string }
	}
	if err := json.Unmarshal(b, &v); err != nil || len(v.Valid) == 0 || len(v.Invalid) == 0 {
		t.Fatalf("%d valid, %d invalid: %v", len(v.Valid), len(v.Invalid), err)
	}
	example, err := os.ReadFile("../example.yaml")
	if err != nil || v.Valid[0].File != string(example) {
		t.Errorf("the first valid file is not example.yaml: %v", err)
	}
	for _, c := range v.Valid {
		if sum := sha256.Sum256([]byte(c.File)); c.SHA256 != hex.EncodeToString(sum[:]) {
			t.Errorf("%q: its sha256 is not its file's", c.Description)
		}
	}
	seen := map[string]string{}
	for _, c := range append(v.Valid, v.Invalid...) {
		if other, ok := seen[c.File]; ok {
			t.Errorf("%q is the same file as %q", c.Description, other)
		}
		seen[c.File] = c.Description
	}
}

package vectors

import (
	"encoding/json"
	"testing"
)

// Every file formats/README.md lists is here, and is JSON.
func TestEveryVectorFileIsHere(t *testing.T) {
	for _, name := range []string{"binding.json", "value.json", "file.json", "index.json", "audit.json", "signed.json"} {
		b, err := Files.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if !json.Valid(b) {
			t.Errorf("%s is not JSON", name)
		}
	}
	entries, _ := Files.ReadDir(".")
	if len(entries) != 6 {
		t.Errorf("%d files embedded, not 6", len(entries))
	}
}

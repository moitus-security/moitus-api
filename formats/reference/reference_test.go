package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The committed vectors are what the documents' formats produce. The head's signature is random,
// so it is checked, not compared.
func TestTheVectorsAreTheFormats(t *testing.T) {
	for name, v := range all() {
		got, err := os.ReadFile(filepath.Join("..", "vectors", name))
		if err != nil {
			t.Fatal(err)
		}
		want := encode(v)
		if name == "audit.json" {
			var a auditVectors
			if err := json.Unmarshal(got, &a); err != nil {
				t.Fatal(err)
			}
			fresh := v.(auditVectors)
			for i := range a.Chains {
				checkHead(t, a.PublicKey, a.Chains[i].Head)
				fresh.Chains[i].Head.Signature = a.Chains[i].Head.Signature
			}
			checkSignature(t, a.PublicKey, a.Rotation.Bytes, a.Rotation.Signature, "the rotation")
			fresh.Rotation.Signature = a.Rotation.Signature
			if a.OtherAccount.Entry.Hash == a.Chains[0].Entries[0].Hash {
				t.Error("the same entry in another account hashes the same")
			}
			want = encode(fresh)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("formats/vectors/%s differs from what the formats produce: run go run ./formats/reference", name)
		}
	}
}

func checkHead(t *testing.T, publicKey string, head headJSON) {
	checkSignature(t, publicKey, head.Bytes, head.Signature, "the audit head")
}

func checkSignature(t *testing.T, publicKey, bytesHex, signatureHex, what string) {
	t.Helper()
	pub, _ := hex.DecodeString(publicKey)
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := hex.DecodeString(bytesHex)
	sig, _ := hex.DecodeString(signatureHex)
	d := sha256.Sum256(b)
	if !ecdsa.VerifyASN1(key, d[:], sig) {
		t.Errorf("%s's signature does not verify", what)
	}
}

// Every sealed value and stream in the valid vectors opens back to its plaintext.
func TestTheValidVectorsOpen(t *testing.T) {
	for _, c := range values().Valid {
		key, _ := hex.DecodeString(c.DataKey)
		s, _ := hex.DecodeString(c.Sealed)
		o := Owner{c.Owner.Region, c.Owner.Environment, c.Owner.Account, c.Owner.Organisation, c.Owner.Subject}
		p, err := openValue(key, o, c.Field, s)
		if err != nil || hex.EncodeToString(p) != c.Plaintext {
			t.Errorf("value %q: %v", c.Description, err)
		}
	}
	for _, c := range files().Valid {
		key, _ := hex.DecodeString(c.DataKey)
		s, _ := hex.DecodeString(c.Stream)
		o := Owner{c.Owner.Region, c.Owner.Environment, c.Owner.Account, c.Owner.Organisation, c.Owner.Subject}
		p, err := openStream(key, o, s)
		if err != nil || hex.EncodeToString(p) != c.Plaintext {
			t.Errorf("file %q: %v", c.Description, err)
		}
	}
	for _, c := range files().Parts {
		k, _ := hex.DecodeString(c.FileKey)
		for _, p := range c.Parts {
			s, _ := hex.DecodeString(p.Sealed)
			salt, _ := hex.DecodeString(p.Salt)
			got, err := openPart(partKey(k, salt, p.Number), int(c.SegmentSize), p.Number, s)
			if err != nil || hex.EncodeToString(got) != p.Plaintext {
				t.Errorf("%s: %v", p.Description, err)
			}
			if _, err := openPart(partKey(k, salt, p.Number+1), int(c.SegmentSize), p.Number+1, s); err == nil {
				t.Errorf("%s opens as part %d", p.Description, p.Number+1)
			}
		}
	}
}

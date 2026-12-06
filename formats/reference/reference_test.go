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
			for i := range a.Restored {
				checkHead(t, a.PublicKey, a.Restored[i].Head)
				checkHead(t, a.PublicKey, a.Restored[i].Before)
				fresh.Restored[i].Head.Signature = a.Restored[i].Head.Signature
				fresh.Restored[i].Before.Signature = a.Restored[i].Before.Signature
			}
			for i := range a.Refused {
				checkHead(t, a.PublicKey, a.Refused[i].Head)
				fresh.Refused[i].Head.Signature = a.Refused[i].Head.Signature
				if l := a.Refused[i].Last; l != nil {
					checkHead(t, a.PublicKey, *l)
					last := *fresh.Refused[i].Last
					last.Signature = l.Signature
					fresh.Refused[i].Last = &last
				}
			}
			checkHead(t, a.PublicKey, a.Installation.Chain.Head)
			fresh.Installation.Chain.Head.Signature = a.Installation.Chain.Head.Signature
			for i := range a.Installation.Refused {
				checkHead(t, a.PublicKey, a.Installation.Refused[i].Head)
				fresh.Installation.Refused[i].Head.Signature = a.Installation.Refused[i].Head.Signature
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

// Each restore vector is what audit.md describes: the chain checks from entry 1, its
// audit.restored entries' counts rise to the head's, each names the chain's own hash at R, and the
// head before it is of the line it cut.
func TestTheRestoreVectorsAreRestores(t *testing.T) {
	for _, c := range audit().Restored {
		prev := make([]byte, 32)
		hashes := map[uint64]string{0: hx(prev)}
		var count uint64
		for _, e := range c.Entries {
			if e.Prev != hx(prev) {
				t.Errorf("%s: entry %d's prev", c.Description, e.Seq)
			}
			prev = entryHash(e, prev)
			hashes[e.Seq] = hx(prev)
			if (e.Type == "audit.restored") != (e.Restored != nil) {
				t.Errorf("%s: entry %d is %s with restored %v", c.Description, e.Seq, e.Type, e.Restored)
			}
			if r := e.Restored; r != nil {
				if r.Restores <= count || r.CheckedSeq > r.RestoredSeq || r.RestoredSeq >= r.SignedSeq ||
					r.RestoredSeq >= e.Seq || hashes[r.RestoredSeq] != r.RestoredHash {
					t.Errorf("%s: entry %d's restored fields %+v", c.Description, e.Seq, *r)
				}
				if c.Before.Seq == r.SignedSeq && c.Before.Hash != r.SignedHash {
					t.Errorf("%s: the head before is not the one the restore cut", c.Description)
				}
				count = r.Restores
			}
		}
		if c.Head.Hash != hx(prev) || c.Head.Restores != count || c.Before.Restores >= count {
			t.Errorf("%s: the head %+v", c.Description, c.Head)
		}
		withoutRestored := c.Entries[len(c.Entries)-1]
		if withoutRestored.Restored != nil {
			withoutRestored.Restored = nil
			if bytes.Equal(entryBytes(withoutRestored, nil), entryBytes(c.Entries[len(c.Entries)-1], nil)) {
				t.Errorf("%s: the restored fields are not in the entry's bytes", c.Description)
			}
		}
	}
}

func testKey(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	pub, _ := hex.DecodeString(audit().PublicKey)
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// The reference checker takes every chain from entry 1, and every restored chain from the head
// before its restore, from where moitus starts the export (audit.md, "Checking an export", 6).
func TestTheReferenceChecksTheChainsAndTheirRestores(t *testing.T) {
	key, a := testKey(t), audit()
	for _, c := range a.Chains {
		if err := checkExport(key, nil, c.Entries, c.Head); err != nil {
			t.Errorf("%s: %v", c.Description, err)
		}
	}
	for _, c := range a.Restored {
		if err := checkExport(key, nil, c.Entries, c.Head); err != nil {
			t.Errorf("%s, from 1: %v", c.Description, err)
		}
	}
	for _, c := range []struct {
		what  string
		last  headJSON
		from  int
		chain restoreJSON
	}{
		{"a head of the lost entries, from R+1", a.Restored[0].Before, 3, a.Restored[0]},
		{"the account's head before an empty backup, from 1", a.Restored[1].Before, 0, a.Restored[1]},
		{"a head of count 1 after the second restore's R, from its R+1", a.Restored[2].Before, 4, a.Restored[2]},
		{"a head of count 0, whose audit.restored entry was lost, from 1", a.Chains[0].Head, 0, a.Restored[2]},
	} {
		if err := checkExport(key, &c.last, c.chain.Entries[c.from:], c.chain.Head); err != nil {
			t.Errorf("%s: %v", c.what, err)
		}
	}
}

// Every refused vector is refused by the reference checker, for its own reason.
func TestTheReferenceRefusesEachRefusedCase(t *testing.T) {
	key := testKey(t)
	for _, c := range audit().Refused {
		if err := checkExport(key, c.Last, c.Entries, c.Head); err != c.want {
			t.Errorf("%s: %v, not %v", c.Description, err, c.want)
		}
	}
}

// The installation's chain checks; its refused exports are refused because of their installation
// fields.
func TestTheReferenceChecksTheInstallationsChain(t *testing.T) {
	key, in := testKey(t), audit().Installation
	if err := checkExport(key, nil, in.Chain.Entries, in.Chain.Head); err != nil {
		t.Errorf("the installation's chain: %v", err)
	}
	for _, c := range in.Refused {
		if err := checkExport(key, c.Last, c.Entries, c.Head); err != c.want {
			t.Errorf("%s: %v, not %v", c.Description, err, c.want)
		}
	}
}

// Every signed vector reads as signed.md says: each licence opens, is the licence given, and is
// in force exactly at the times and places it says; each release opens and reads; every invalid
// file is refused with its own name; and no two invalid cases are the same file.
func TestTheSignedVectorsReadAsTheContractSays(t *testing.T) {
	v := signed()
	for _, c := range v.Licences {
		l, err := readLicenceFile(v.Keys, nil, []byte(c.File))
		if err != nil || l.ID != c.Licence.ID || l.EndsAt != c.Licence.EndsAt {
			t.Fatalf("%s: %+v %v", c.Description, l, err)
		}
		for _, at := range c.At {
			when, _ := timeOf(at.At)
			if l.inForce(at.Installation, at.Region, when) != at.InForce {
				t.Errorf("%s at %s in %s for %s: in force %v", c.Description, at.At, at.Region, at.Installation, !at.InForce)
			}
		}
	}
	for _, c := range v.Releases {
		if r, err := readReleaseFile(v.Keys, nil, []byte(c.File)); err != nil || r.Version != c.Release.Version || c.SHA256 != fileSHA256(c.File) {
			t.Errorf("%s: %+v %v", c.Description, r, err)
		}
	}
	seen := map[string]string{}
	for _, c := range v.Invalid {
		var err error
		if c.Kind == "licence" {
			_, err = readLicenceFile(v.Keys, c.Retired, []byte(c.File))
		} else {
			_, err = readReleaseFile(v.Keys, c.Retired, []byte(c.File))
		}
		if err == nil || err.Error() != c.Error {
			t.Errorf("%s: %v, not %s", c.Description, err, c.Error)
		}
		if other, ok := seen[c.File]; ok {
			t.Errorf("%s is the same file as %s", c.Description, other)
		}
		seen[c.File] = c.Description
	}
}

// An export after a restore that starts anywhere but where audit.md says is refused: the first
// entry's prev is then confirmed by nothing.
func TestAnExportAfterARestoreStartsWhereTheContractSays(t *testing.T) {
	key, c := testKey(t), audit().Restored[0]
	for _, from := range []int{2, 4} {
		if err := checkExport(key, &c.Before, c.Entries[from:], c.Head); err != errChain {
			t.Errorf("from entry %d: %v", from+1, err)
		}
	}
}

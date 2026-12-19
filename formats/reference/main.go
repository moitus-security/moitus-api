// Writes formats/vectors/*.json: go run ./formats/reference (from the repository's root).
package main

import (
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	installvectors "github.com/moitus-security/moitus-api/install/vectors"
)

// fixed makes the vectors' "random" inputs from a label, so every run writes the same bytes.
func fixed(label string, n int) []byte {
	var out []byte
	for i := 0; len(out) < n; i++ {
		h := sha256.Sum256([]byte(fmt.Sprintf("moitus test vector %d: %s", i, label)))
		out = append(out, h[:]...)
	}
	return out[:n]
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

var (
	b64 = base64.RawURLEncoding
	hx  = hex.EncodeToString
)

var acme = Owner{
	Region: "us", Environment: "live",
	Account: "acc_7m2kq9x4c8v1w6tb3hzd", Organisation: "org_5r8n2f6j1p9s4y7kc3ga",
	Subject: "sub_8k2m5q9x3c7v1w4t6bzd",
}

func noSubject(o Owner) Owner { o.Subject = ""; return o }

type ownerJSON struct {
	Region       string `json:"region"`
	Environment  string `json:"environment"`
	Account      string `json:"account"`
	Organisation string `json:"organisation"`
	Subject      string `json:"subject"`
}

func oj(o Owner) ownerJSON {
	return ownerJSON{o.Region, o.Environment, o.Account, o.Organisation, o.Subject}
}

// ---- binding.json ----

type bindingCase struct {
	Description string    `json:"description"`
	Context     string    `json:"context"`
	Owner       ownerJSON `json:"owner"`
	KeyVersion  uint32    `json:"key_version,omitempty"`
	Use         string    `json:"use,omitempty"`
	KeyID       string    `json:"key_id,omitempty"`
	Field       string    `json:"field,omitempty"`
	Bucket      string    `json:"bucket,omitempty"`
	ObjectKey   string    `json:"object_key,omitempty"`
	VersionID   string    `json:"version_id,omitempty"`
	Binding     string    `json:"binding"`
}

func bindings() []bindingCase {
	keyID := fixed("data key id", 16)
	split := acme
	split.Account, split.Organisation = "acc_7m2kq9x4c8v1w6tb3hzdorg_5", "r8n2f6j1p9s4y7kc3ga"
	return []bindingCase{
		{"an organisation's key, version 1", "organisation-key", oj(noSubject(acme)), 1, "", "", "", "", "", "", hx(organisationKeyBinding(noSubject(acme), 1))},
		{"a subject's key, version 3", "subject-key", oj(acme), 3, "", "", "", "", "", "", hx(subjectKeyBinding(acme, 3))},
		{"an organisation's index secret, version 1", "index-secret", oj(noSubject(acme)), 1, "", "", "", "", "", "", hx(indexSecretBinding(noSubject(acme), 1))},
		{"a data key of a subject, lent", "data-key", oj(acme), 0, useLent, hx(keyID), "", "", "", "", hx(dataKeyBinding(acme, useLent, keyID))},
		{"the same data key id sealing a stored object binds differently", "data-key", oj(acme), 0, useStorage, hx(keyID), "", "", "", "", hx(dataKeyBinding(acme, useStorage, keyID))},
		{"a data key sealing audit names", "data-key", oj(acme), 0, useAudit, hx(keyID), "", "", "", "", hx(dataKeyBinding(acme, useAudit, keyID))},
		{"a data key of the organisation (no subject), lent", "data-key", oj(noSubject(acme)), 0, useLent, hx(keyID), "", "", "", "", hx(dataKeyBinding(noSubject(acme), useLent, keyID))},
		{"a value of a subject", "value", oj(acme), 0, "", "", "patients.phone", "", "", "", hx(valueBinding(acme, "patients.phone"))},
		{"a value of the organisation (no subject)", "value", oj(noSubject(acme)), 0, "", "", "settings.contact", "", "", "", hx(valueBinding(noSubject(acme), "settings.contact"))},
		{"a file of a subject", "file", oj(acme), 0, "", "", "", "", "", "", hx(fileBinding(acme))},
		{"a file in test, not live", "file", oj(Owner{acme.Region, "test", acme.Account, acme.Organisation, acme.Subject}), 0, "", "", "", "", "", "", hx(fileBinding(Owner{acme.Region, "test", acme.Account, acme.Organisation, acme.Subject}))},
		{"a field's index key, from version 1 of the index secret", "index", oj(noSubject(acme)), 1, "", "", "patients.phone", "", "", "", hx(indexBinding(noSubject(acme), "patients.phone", 1))},
		{"the same characters split differently between account and organisation bind differently", "file", oj(split), 0, "", "", "", "", "", "", hx(fileBinding(split))},
		{"what moitus keeps sealed about one object version", "object", oj(noSubject(acme)), 0, "", "", "", "acme-calls", "calls/2026/12/c-7f3a.wav", "v3", hx(objectBinding(noSubject(acme), "acme-calls", "calls/2026/12/c-7f3a.wav", "v3"))},
		{"the key holding one object version after its subject or organisation is erased, sealed under the region's root key", "hold-key", oj(noSubject(acme)), 0, "", "", "", "acme-calls", "calls/2026/12/c-7f3a.wav", "v3", hx(holdKeyBinding(noSubject(acme), "acme-calls", "calls/2026/12/c-7f3a.wav", "v3"))},
	}
}

// ---- value.json ----

type valueCase struct {
	Description string    `json:"description"`
	DataKey     string    `json:"data_key"`
	KeyID       string    `json:"key_id"`
	ValueKey    string    `json:"value_key"`
	Nonce       string    `json:"nonce"`
	Owner       ownerJSON `json:"owner"`
	Field       string    `json:"field"`
	Plaintext   string    `json:"plaintext"`
	AAD         string    `json:"aad"`
	Sealed      string    `json:"sealed"`
	SealedText  string    `json:"sealed_text"`
}

type valueRefusal struct {
	Description string    `json:"description"`
	DataKey     string    `json:"data_key"`
	Owner       ownerJSON `json:"owner"`
	Field       string    `json:"field"`
	Sealed      string    `json:"sealed"`
	Error       string    `json:"error"`
}

type valueVectors struct {
	Valid   []valueCase    `json:"valid"`
	Invalid []valueRefusal `json:"invalid"`
}

func values() valueVectors {
	key, keyID := fixed("data key", 32), fixed("data key id", 16)
	var v valueVectors
	add := func(desc string, o Owner, field string, plain []byte, nonceLabel string) []byte {
		nonce := fixed(nonceLabel, 12)
		sealed := sealValue(key, keyID, nonce, o, field, plain)
		aad := append(valueBinding(o, field), valueHeader(o.Region, keyID)...)
		v.Valid = append(v.Valid, valueCase{desc, hx(key), hx(keyID), hx(valueKey(key)), hx(nonce), oj(o), field, hx(plain), hx(aad), hx(sealed), b64.EncodeToString(sealed)})
		return sealed
	}
	phone := add("a phone number of a subject", acme, "patients.phone", []byte("+1 555 0100"), "nonce 1")
	add("an empty value", acme, "patients.note", nil, "nonce 2")
	add("a value of the organisation (no subject)", noSubject(acme), "settings.contact", []byte("support desk"), "nonce 3")
	add("UTF-8 is sealed as its bytes", acme, "patients.name", []byte("Zoë Ñúñez"), "nonce 4")

	bad := func(desc string, o Owner, field string, sealed []byte, err error) {
		v.Invalid = append(v.Invalid, valueRefusal{Description: desc, DataKey: hx(key), Owner: oj(o), Field: field, Sealed: hx(sealed), Error: err.Error()})
	}
	flip := func(b []byte, i int) []byte { c := append([]byte{}, b...); c[i] ^= 1; return c }
	other := acme
	other.Subject = "sub_2d6f9h3j7l1n5p8r4tvx"
	bad("another field", acme, "patients.email", phone, errDoesNotOpen)
	bad("copied into another subject's row, and opened as that subject's", other, "patients.phone", phone, errDoesNotOpen)
	bad("opened as the organisation's own value", noSubject(acme), "patients.phone", phone, errDoesNotOpen)
	bad("another organisation", Owner{acme.Region, acme.Environment, acme.Account, "org_0h6t3w9b2m5x8q1r4kzv", acme.Subject}, "patients.phone", phone, errDoesNotOpen)
	bad("test, not live", Owner{acme.Region, "test", acme.Account, acme.Organisation, acme.Subject}, "patients.phone", phone, errDoesNotOpen)
	bad("a bit changed in the ciphertext", acme, "patients.phone", flip(phone, len(phone)-20), errDoesNotOpen)
	bad("a bit changed in the tag", acme, "patients.phone", flip(phone, len(phone)-1), errDoesNotOpen)
	bad("a bit changed in the data key id", acme, "patients.phone", flip(phone, 7), errDoesNotOpen)
	bad("a region the value was not sealed in", Owner{"eu", acme.Environment, acme.Account, acme.Organisation, acme.Subject}, "patients.phone", phone, errDoesNotOpen)
	bad("an unknown version", acme, "patients.phone", flip(phone, 2), errUnknownFormat)
	bad("not a sealed value", acme, "patients.phone", []byte("+1 555 0100"), errUnknownFormat)
	bad("empty", acme, "patients.phone", []byte{}, errUnknownFormat)
	bad("cut short", acme, "patients.phone", phone[:3+1+2+16+12+15], errMalformed)
	bad("a region of no length", acme, "patients.phone", append([]byte{'M', 'V', 1, 0}, phone[6:]...), errMalformed)
	for _, c := range v.Invalid {
		s, _ := hex.DecodeString(c.Sealed)
		o := Owner{c.Owner.Region, c.Owner.Environment, c.Owner.Account, c.Owner.Organisation, c.Owner.Subject}
		if _, err := openValue(key, o, c.Field, s); err == nil || err.Error() != c.Error {
			panic(fmt.Sprintf("value %q: got %v, want %s", c.Description, err, c.Error))
		}
	}
	return v
}

// ---- index.json ----

type indexCase struct {
	Description string    `json:"description"`
	IndexSecret string    `json:"index_secret"`
	Owner       ownerJSON `json:"owner"`
	Field       string    `json:"field"`
	Version     uint32    `json:"version"`
	IndexKey    string    `json:"index_key"`
	Value       string    `json:"value"`
	Index       string    `json:"index"`
	IndexText   string    `json:"index_text"`
}

func indexes() []indexCase {
	secret := fixed("index secret", 32)
	org := noSubject(acme)
	var out []indexCase
	add := func(desc string, o Owner, field string, version uint32, value []byte) {
		s := secret
		if version != 1 {
			s = fixed(fmt.Sprintf("index secret %d", version), 32)
		}
		k := indexKey(s, o, field, version)
		i := blindIndex(k, version, value)
		out = append(out, indexCase{desc, hx(s), oj(o), field, version, hx(k), hx(value), hx(i), b64.EncodeToString(i)})
	}
	add("a phone number", org, "patients.phone", 1, []byte("+15550100"))
	add("the same value in another field has another index", org, "callers.phone", 1, []byte("+15550100"))
	add("the same value and field in another organisation has another index", Owner{org.Region, org.Environment, org.Account, "org_0h6t3w9b2m5x8q1r4kzv", ""}, "patients.phone", 1, []byte("+15550100"))
	add("the same value after the index secret rotated to version 2", org, "patients.phone", 2, []byte("+15550100"))
	add("a trigram of a value, for partial search", org, "patients.name.trigrams", 1, []byte("zoe"))
	add("an empty value", org, "patients.phone", 1, nil)
	return out
}

// ---- file.json ----

type fileCase struct {
	Description string    `json:"description"`
	DataKey     string    `json:"data_key"`
	KeyID       string    `json:"key_id"`
	Salt        string    `json:"salt"`
	SegmentSize uint32    `json:"segment_size"`
	Owner       ownerJSON `json:"owner"`
	Plaintext   string    `json:"plaintext"`
	Header      string    `json:"header"`
	FileKey     string    `json:"file_key"`
	PartSalt    string    `json:"part_salt"`
	PartKey     string    `json:"part_key"`
	Stream      string    `json:"stream"`
}

type fileRefusal struct {
	Description string    `json:"description"`
	DataKey     string    `json:"data_key"`
	Owner       ownerJSON `json:"owner"`
	Stream      string    `json:"stream"`
	Error       string    `json:"error"`
}

type partCase struct {
	Description string `json:"description"`
	Number      uint32 `json:"number"`
	Salt        string `json:"salt"`
	Key         string `json:"key"`
	Plaintext   string `json:"plaintext"`
	Sealed      string `json:"sealed"`
}

type partsCase struct {
	Description string     `json:"description"`
	DataKey     string     `json:"data_key"`
	KeyID       string     `json:"key_id"`
	Salt        string     `json:"salt"`
	SegmentSize uint32     `json:"segment_size"`
	Owner       ownerJSON  `json:"owner"`
	Header      string     `json:"header"`
	FileKey     string     `json:"file_key"`
	Parts       []partCase `json:"parts"`
}

type fileVectors struct {
	Valid   []fileCase    `json:"valid"`
	Parts   []partsCase   `json:"parts"`
	Invalid []fileRefusal `json:"invalid"`
}

func files() fileVectors {
	key, keyID := fixed("data key", 32), fixed("data key id", 16)
	const seg = 4096
	var v fileVectors
	streams := map[int][]byte{}
	for _, n := range []int{0, 1, seg - 1, seg, seg + 1, 2*seg + 100} {
		salt := fixed(fmt.Sprintf("salt %d", n), 32)
		h := fileHeader(acme.Region, keyID, seg, salt)
		k := fileKey(key, acme, h)
		partSalt := fixed(fmt.Sprintf("part salt %d", n), 16)
		pk := partKey(k, partSalt, 1)
		plain := pattern(n)
		stream := append(append(append([]byte{}, h...), partSalt...), sealPart(pk, seg, 1, plain)...)
		streams[n] = stream
		v.Valid = append(v.Valid, fileCase{fmt.Sprintf("%d bytes", n), hx(key), hx(keyID), hx(salt), seg, oj(acme), hx(plain), hx(h), hx(k), hx(partSalt), hx(pk), hx(stream)})
	}

	salt := fixed("salt parts", 32)
	h := fileHeader(acme.Region, keyID, seg, salt)
	k := fileKey(key, noSubject(acme), h)
	pc := partsCase{"parts 1, 2 and 5 of a file of the organisation, kept apart from their header, part 2 uploaded twice", hx(key), hx(keyID), hx(salt), seg, oj(noSubject(acme)), hx(h), hx(k), nil}
	for _, p := range []struct {
		desc string
		n    uint32
		size int
		salt string
	}{
		{"part 1", 1, seg + 10, "part salt 1"},
		{"part 2", 2, seg, "part salt 2"},
		{"part 2 uploaded again, other bytes: a new salt, so a new key and no nonce reused", 2, seg, "part salt 2 again"},
		{"part 5", 5, 7, "part salt 5"},
	} {
		plain := pattern(p.size)
		if p.salt == "part salt 2 again" {
			plain = fixed("other bytes", p.size)
		}
		ps := fixed(p.salt, 16)
		pk := partKey(k, ps, p.n)
		pc.Parts = append(pc.Parts, partCase{p.desc, p.n, hx(ps), hx(pk), hx(plain), hx(sealPart(pk, seg, p.n, plain))})
	}
	v.Parts = append(v.Parts, pc)

	bad := func(desc string, o Owner, stream []byte, err error) {
		v.Invalid = append(v.Invalid, fileRefusal{Description: desc, DataKey: hx(key), Owner: oj(o), Stream: hx(stream), Error: err.Error()})
		if _, got := openStream(key, o, stream); got == nil || got.Error() != err.Error() {
			panic(fmt.Sprintf("file %q: got %v, want %s", desc, got, err))
		}
	}
	two := streams[seg+1]
	hl := len(fileHeader(acme.Region, keyID, seg, salt)) + 16 // the header and part 1's salt
	flip := func(b []byte, i int) []byte { c := append([]byte{}, b...); c[i] ^= 1; return c }
	other := acme
	other.Subject = "sub_2d6f9h3j7l1n5p8r4tvx"
	bad("cut after a whole segment: the last one is missing", acme, two[:hl+seg+16], errDoesNotOpen)
	bad("cut inside the last segment", acme, streams[2*seg+100][:len(streams[2*seg+100])-3], errDoesNotOpen)
	bad("cut to less than a tag", acme, two[:len(two)-3], errMalformed)
	bad("the segments in another order", acme, append(append(append([]byte{}, two[:hl]...), two[hl+seg+16:]...), two[hl:hl+seg+16]...), errDoesNotOpen)
	bad("a segment from another file", acme, append(append([]byte{}, two[:hl+seg+16]...), streams[1][hl:]...), errDoesNotOpen)
	bad("another subject", other, streams[seg], errDoesNotOpen)
	swapped := append([]byte{}, streams[seg]...)
	copy(swapped[hl-16:hl], streams[seg+1][hl-16:hl])
	bad("another stream's part salt", acme, swapped, errDoesNotOpen)
	bad("a bit changed in the header's salt", acme, flip(streams[seg], hl-17), errDoesNotOpen)
	bad("a bit changed in the part's salt", acme, flip(streams[seg], hl-1), errDoesNotOpen)
	bad("a bit changed in a segment", acme, flip(streams[seg], hl+100), errDoesNotOpen)
	bad("an unknown version", acme, flip(streams[1], 2), errUnknownFormat)
	bad("not a sealed file", acme, []byte("plain bytes, never sealed"), errUnknownFormat)
	bigger := append([]byte{}, streams[1]...)
	copy(bigger[3+1+2+16:], u32(3000))
	bad("a segment size that is not a power of two", acme, bigger, errMalformed)
	copy(bigger[3+1+2+16:], u32(1<<21))
	bad("a segment size above 1 MiB", acme, bigger, errMalformed)
	bad("a header and a salt with no segment", acme, streams[1][:hl], errMalformed)
	bad("a header with no part salt", acme, streams[1][:hl-16], errMalformed)
	return v
}

// ---- audit.json ----

type headJSON struct {
	Region       string `json:"region"`
	Account      string `json:"account"`
	Organisation string `json:"organisation"`
	Environment  string `json:"environment"`
	Seq          uint64 `json:"seq"`
	Hash         string `json:"hash"`
	Restores     uint64 `json:"restores"`
	SignedAt     string `json:"signed_at"`
	KeyID        string `json:"key_id"`
	Bytes        string `json:"bytes"`
	Signature    string `json:"signature"`
}

type chainJSON struct {
	Description string   `json:"description"`
	Entries     []Entry  `json:"entries"`
	Head        headJSON `json:"head"`
}

// keyJSON is a key that signs heads, as GET /v1/audit/keys publishes it (its public key in hex here).
type keyJSON struct {
	ID          string `json:"id"`
	Algorithm   string `json:"algorithm"`
	PublicKey   string `json:"public_key"`
	Since       string `json:"since"`
	RotatedFrom string `json:"rotated_from,omitempty"`
}

type auditVectors struct {
	Key    keyJSON     `json:"key"`
	Chains []chainJSON `json:"chains"`
	// The organisation chain's first entry, as another account's: another hash.
	OtherAccount struct {
		Entry Entry `json:"entry"`
	} `json:"other_account"`
	Rotation     rotationJSON     `json:"rotation"`
	Restored     []restoreJSON    `json:"restored"`
	Refused      []refusedJSON    `json:"refused"`
	Installation installationJSON `json:"installation"`
}

// An installation's chain, and exports of it every checker refuses.
type installationJSON struct {
	Chain   chainJSON     `json:"chain"`
	Refused []refusedJSON `json:"refused"`
}

// An export every checker refuses: the last head checked (or none), the export's entries from
// where it starts, and its signed head. want is the reference checker's refusal.
type refusedJSON struct {
	Description string    `json:"description"`
	Last        *headJSON `json:"last"`
	Entries     []Entry   `json:"entries"`
	Head        headJSON  `json:"head"`
	want        error
}

// A chain after a restore, in full from entry 1, and the head signed over the line the restore
// cut, which the chain's head supersedes.
type restoreJSON struct {
	Description string   `json:"description"`
	Entries     []Entry  `json:"entries"`
	Head        headJSON `json:"head"`
	Before      headJSON `json:"before"`
}

// A rotation: the next key, the bytes the retiring key signed and its signature. Refused are
// rotations every checker refuses; head is a head the next key signed.
type rotationJSON struct {
	Key       keyJSON               `json:"key"`
	Bytes     string                `json:"bytes"`
	Signature string                `json:"signature"`
	Head      headJSON              `json:"head"`
	Refused   []refusedRotationJSON `json:"refused"`
}

type refusedRotationJSON struct {
	Description string  `json:"description"`
	Key         keyJSON `json:"key"`
	Bytes       string  `json:"bytes"`
	Signature   string  `json:"signature"`
}

// The audit vectors' keys, published here so their signatures can be checked: they sign nothing
// else. The first is ECDSA P-256; the next, which it rotates to, Ed25519.
var (
	auditKey     = newTestSigner(algP256, "audit signing key")
	nextAuditKey = newTestSigner(algEd25519, "audit signing key 2")
	firstKey     = keyJSON{ID: "test-audit-1", Algorithm: algP256, PublicKey: hx(auditKey.public()), Since: "2026-12-01T00:00:00.000Z"}
	nextKey      = keyJSON{ID: "test-audit-2", Algorithm: algEd25519, PublicKey: hx(nextAuditKey.public()),
		Since: "2026-12-03T00:00:00.000Z", RotatedFrom: "test-audit-1"}
)

// rotated is next's rotation from test-audit-1: the bytes it covers, as the format writes them,
// and test-audit-1's signature of them.
func rotated(next keyJSON) (string, string) {
	public, _ := hex.DecodeString(next.PublicKey)
	b := rotationBytes(next.RotatedFrom, next.ID, next.Algorithm, public, next.Since)
	return hx(b), hx(auditKey.sign(b))
}

func rotation(organisation chainJSON) rotationJSON {
	r := rotationJSON{Key: nextKey}
	r.Bytes, r.Signature = rotated(nextKey)
	head := organisation.Head
	head.SignedAt, head.KeyID = "2026-12-03T10:00:00.000Z", nextKey.ID
	r.Head = signHead(head, nextAuditKey)

	// Signed over the bytes without the next key's algorithm: a checker that leaves it out of
	// the bytes would take the key as of any algorithm.
	public, _ := hex.DecodeString(nextKey.PublicKey)
	unbound := binding("audit-key-rotation", []byte(nextKey.RotatedFrom), []byte(nextKey.ID), public, []byte(nextKey.Since))
	none := nextKey
	none.Algorithm = "none"
	long := nextKey
	long.PublicKey += "00"
	signedFor := func(desc string, k keyJSON) refusedRotationJSON {
		b, sig := rotated(k)
		return refusedRotationJSON{desc, k, b, sig}
	}
	withKey := func(algorithm, public string) keyJSON {
		k := nextKey
		k.Algorithm, k.PublicKey = algorithm, public
		return k
	}
	firstPublic, _ := hex.DecodeString(firstKey.PublicKey)
	offCurve := append([]byte(nil), firstPublic...)
	offCurve[64] ^= 1
	republished := firstKey
	republished.Algorithm = algEd25519
	r.Refused = []refusedRotationJSON{
		{"a rotation signed over bytes that do not name the next key's algorithm", nextKey, hx(unbound), hx(auditKey.sign(unbound))},
		signedFor("a rotation to a key of an algorithm no checker implements, none", none),
		signedFor("a rotation to an Ed25519 key of 33 bytes", long),
		signedFor("a rotation to the Ed25519 identity, a key of small order", withKey(algEd25519, "01"+strings.Repeat("00", 31))),
		signedFor("a rotation to an Ed25519 key in a non-canonical encoding, y + p", withKey(algEd25519, "f0"+strings.Repeat("ff", 30)+"7f")),
		signedFor("a rotation to a P-256 key in its compressed form", withKey(algP256, hx(elliptic.MarshalCompressed(elliptic.P256(), auditKey.ec.X, auditKey.ec.Y)))),
		signedFor("a rotation to a P-256 point off the curve", withKey(algP256, hx(offCurve))),
		signedFor("a rotation to the P-256 point at infinity", withKey(algP256, "00")),
		{"the pinned key published again under another algorithm", republished, "", ""},
	}
	return r
}

func chain(desc string, account, organisation string, es []Entry, restores uint64, signedAt string, priv testSigner) chainJSON {
	prev := make([]byte, 32)
	for i := range es {
		es[i].Region, es[i].Account, es[i].Organisation, es[i].Environment = acme.Region, account, organisation, acme.Environment
		es[i].Prev = hx(prev)
		prev = entryHash(es[i], prev)
		es[i].Hash = hx(prev)
	}
	head := headJSON{Region: acme.Region, Account: account, Organisation: organisation, Environment: acme.Environment,
		Seq: es[len(es)-1].Seq, Hash: hx(prev), Restores: restores, SignedAt: signedAt, KeyID: "test-audit-1"}
	return chainJSON{desc, es, signHead(head, priv)}
}

// signHead writes a head's bytes and signs them.
func signHead(head headJSON, priv testSigner) headJSON {
	b := headBytes(head.Region, head.Account, head.Organisation, head.Environment, head.Seq, unhex32(head.Hash), head.Restores, head.SignedAt, head.KeyID)
	head.Bytes = hx(b)
	head.Signature = hx(priv.sign(b))
	return head
}

func audit() auditVectors {
	nameKey, nameKeyID := fixed("data key", 32), fixed("data key id", 16)
	sealed := func(nonce, name string, sha []byte) string {
		return b64.EncodeToString(sealValue(nameKey, nameKeyID, fixed(nonce, 12), acme, "moitus.audit.object", auditObject(name, sha)))
	}
	recording := sealed("nonce recording", "calls/2026/12/c-7f3a.wav", fixed("recording", 32))
	priv := auditKey
	organisation := chain("an organisation's chain in one region", acme.Account, acme.Organisation, []Entry{
		{Seq: 1, At: "2026-12-02T09:00:00.000Z", Type: "subject.create", Result: "ok", Caller: "MOLQ4X7K2W6E3R5T2Y6U", RequestID: "req_01", Subject: acme.Subject, KeyVersion: 1},
		{Seq: 2, At: "2026-12-02T09:00:01.250Z", Type: "object.write", Result: "ok", Caller: "MOLQ4X7K2W6E3R5T2Y6U", RequestID: "req_02", Subject: acme.Subject, KeyVersion: 1, Bucket: "acme-calls", Object: recording},
		{Seq: 3, At: "2026-12-02T09:03:00.000Z", Type: "data_key.open", Result: "ok", Caller: "MOLQ4X7K2W6E3R5T2Y6U", RequestID: "req_03", Subject: acme.Subject, KeyVersion: 1, Purpose: "support", Object: sealed("nonce case", "case-5521", nil)},
		{Seq: 4, At: "2026-12-02T09:05:00.000Z", Type: "object.read", Result: "refused", Error: "forbidden", Caller: "MOLD3F6G2H5J7K4L2M3N", RequestID: "req_04", Subject: acme.Subject, Bucket: "acme-calls", Object: recording},
		{Seq: 5, At: "2026-12-02T09:06:00.000Z", Type: "erasure.subject", Result: "ok", Caller: "MOLZ5C3V7B2N4M6K3J7H", ActingAs: acme.Account, RequestID: "req_05", Subject: acme.Subject, KeyVersion: 1},
	}, 0, "2026-12-02T10:00:00.000Z", priv)
	account := chain("the account's own chain: organisation empty", acme.Account, "", []Entry{
		{Seq: 1, At: "2026-12-02T08:00:00.000Z", Type: "organisation.create", Result: "ok", Caller: "MOLZ5C3V7B2N4M6K3J7H", RequestID: "req_a1"},
		{Seq: 2, At: "2026-12-02T08:01:00.000Z", Type: "access_key.create", Result: "ok", Caller: "MOLZ5C3V7B2N4M6K3J7H", RequestID: "req_a2"},
	}, 0, "2026-12-02T10:00:00.000Z", priv)
	v := auditVectors{Key: firstKey, Chains: []chainJSON{organisation, account}}
	other := organisation.Entries[0]
	other.Account = "acc_3q8w1e6r9t2y5u4i7o0p"
	other.Hash = hx(entryHash(other, make([]byte, 32)))
	v.OtherAccount.Entry = other
	v.Rotation = rotation(organisation)
	v.Restored = restores(organisation, account, priv)
	v.Refused = refused(organisation, v.Restored[0], priv)
	v.Installation = installation(priv)
	return v
}

// configSHA256 is the SHA-256 of install/vectors/config.json's i-th valid file, as it gives it.
func configSHA256(i int) string {
	raw, err := installvectors.Files.ReadFile("config.json")
	if err != nil {
		panic(err)
	}
	var v struct {
		Valid []struct{ File, SHA256 string }
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		panic(err)
	}
	if v.Valid[i].SHA256 != fileSHA256(v.Valid[i].File) {
		panic("config.json's SHA-256 is not its file's")
	}
	return v.Valid[i].SHA256
}

// installationChainOf chains an installation's entries in the us region and signs its head.
func installationChainOf(desc string, es []Entry, priv testSigner) chainJSON {
	prev := make([]byte, 32)
	for i := range es {
		es[i].Region, es[i].Account, es[i].Organisation, es[i].Environment = acme.Region, "", "", ""
		es[i].Prev = hx(prev)
		prev = entryHash(es[i], prev)
		es[i].Hash = hx(prev)
	}
	head := headJSON{Region: acme.Region, Seq: es[len(es)-1].Seq, Hash: hx(prev), SignedAt: "2027-02-02T10:00:00.000Z", KeyID: "test-audit-1"}
	return chainJSON{desc, es, signHead(head, priv)}
}

func installation(priv testSigner) installationJSON {
	sv := signed()
	first, next := sv.Releases[0].SHA256, sv.Releases[1].SHA256
	// An earlier licence at install, then the vectors' licence taken in; the example
	// configuration, then the one with a root key in a file applied.
	earlier, licence := hx(fixed("an earlier licence file", 32)), fileSHA256(sv.Licences[0].File)
	example, fileKey := configSHA256(0), configSHA256(1)
	entry := func(seq uint64, at, typ, result, errCode, caller, run, from, to, release, lic, config string) Entry {
		return Entry{Seq: seq, At: at, Type: typ, Result: result, Error: errCode, Caller: caller, RequestID: run,
			Installation: &Installation{FromVersion: from, ToVersion: to, ReleaseSHA256: release, LicenceSHA256: lic, ConfigSHA256: config}}
	}
	es := []Entry{
		entry(1, "2026-12-15T09:00:00.000Z", "installation.install", "ok", "", "operator:op-17", "run_01", "", "1.0.0", first, earlier, example),
		entry(2, "2026-12-15T09:05:00.000Z", "installation.licence", "ok", "", "operator:op-17", "run_02", "1.0.0", "1.0.0", first, licence, example),
		entry(3, "2027-01-10T09:00:00.000Z", "installation.configure", "ok", "", "operator:op-17", "run_03", "1.0.0", "1.0.0", first, licence, fileKey),
		entry(4, "2027-02-02T09:00:00.000Z", "installation.update", "failed", "watch", "operator:op-17", "run_04", "1.0.0", "1.1.0", first, licence, fileKey),
		entry(5, "2027-02-02T09:20:00.000Z", "installation.rollback", "ok", "", "moitus", "run_04", "1.1.0", "1.0.0", first, licence, fileKey),
		entry(6, "2027-02-02T09:40:00.000Z", "installation.update", "ok", "", "operator:op-17", "run_05", "1.0.0", "1.1.0", next, licence, fileKey),
	}
	c := installationChainOf("an installation's chain: installed, a licence taken in, a configuration applied, an update that failed and rolled back by itself, then an update",
		es, priv)
	onAnother := changed(c.Entries)
	onAnother[1].Type = "access_key.create"
	other := installationChainOf("installation fields on an entry of another type", onAnother, priv)
	inAccount := chain("an installation entry in an account's chain", acme.Account, "", []Entry{
		entry(1, "2026-12-15T09:00:00.000Z", "installation.install", "ok", "", "operator:op-17", "run_01", "", "1.0.0", first, earlier, example),
	}, 0, "2026-12-15T10:00:00.000Z", priv)
	return installationJSON{c, []refusedJSON{
		{other.Description, nil, other.Entries, other.Head, errInstallation},
		{inAccount.Description, nil, inAccount.Entries, inAccount.Head, errInstallation},
	}}
}

// changed copies a chain's entries, its audit.restored fields too, for change apart from it.
func changed(es []Entry) []Entry {
	out := make([]Entry, len(es))
	copy(out, es)
	for i := range out {
		if r := out[i].Restored; r != nil {
			c := *r
			out[i].Restored = &c
		}
		if in := out[i].Installation; in != nil {
			c := *in
			out[i].Installation = &c
		}
	}
	return out
}

func refused(organisation chainJSON, first restoreJSON, priv testSigner) []refusedJSON {
	restored := func(desc string, restores uint64, change func(*Restored), want error) refusedJSON {
		es := changed(first.Entries)
		if change != nil {
			change(es[4].Restored)
		}
		c := chain(desc, acme.Account, acme.Organisation, es, restores, first.Head.SignedAt, priv)
		return refusedJSON{c.Description, nil, c.Entries, c.Head, want}
	}
	withoutFields := changed(first.Entries)
	withoutFields[4].Restored = nil
	without := chain("an audit.restored entry without restored", acme.Account, acme.Organisation, withoutFields, 0, first.Head.SignedAt, priv)
	onAnotherFields := changed(first.Entries)
	onAnotherFields[5].Restored = &Restored{Restores: 2, CheckedSeq: 2, RestoredSeq: 5, RestoredHash: first.Entries[4].Hash,
		SignedSeq: 6, SignedHash: first.Head.Hash}
	onAnother := chain("restored on an entry of another type", acme.Account, acme.Organisation, onAnotherFields, 2, first.Head.SignedAt, priv)
	lost := first.Before
	lost.Hash = first.Entries[4].Hash
	lost = signHead(lost, priv)
	sig, _ := hex.DecodeString(organisation.Head.Signature)
	r, sv := derParts(sig)
	highS, sideBySide, third := organisation.Head, organisation.Head, organisation.Head
	threeIntegers, _ := asn1.Marshal(struct{ R, S, X *big.Int }{r, sv, big.NewInt(1)})
	third.Signature = hx(threeIntegers)
	highS.Signature = hx(der(r, new(big.Int).Sub(elliptic.P256().Params().N, sv)))
	sideBySide.Signature = hx(append(r.FillBytes(make([]byte, 32)), sv.FillBytes(make([]byte, 32))...))
	return []refusedJSON{
		{"a head whose count is below the last head's", &first.Head, changed(organisation.Entries), organisation.Head, errRollback},
		restored("an audit.restored entry whose count does not rise", 0, func(r *Restored) { r.Restores = 0 }, errRestore),
		restored("a restored_hash that is not the chain's hash at R", 1, func(r *Restored) { r.RestoredHash = first.Entries[1].Hash }, errRestore),
		restored("checked_seq after restored_seq", 1, func(r *Restored) { r.CheckedSeq = 4 }, errRestore),
		restored("restored_seq not before signed_seq", 1, func(r *Restored) { r.SignedSeq = 3 }, errRestore),
		restored("a head whose count is not its last audit.restored entry's", 2, nil, errHead),
		{"a head of the lost line at signed_seq with another hash than signed_hash", &lost, changed(first.Entries[3:]), first.Head, errRollback},
		{without.Description, nil, without.Entries, without.Head, errRestore},
		{onAnother.Description, nil, onAnother.Entries, onAnother.Head, errRestore},
		{"a head whose ECDSA signature has n - s, the same signature but for its encoding", nil, changed(organisation.Entries), highS, errSignature},
		{"a head whose ECDSA signature is r and s side by side, not DER", nil, changed(organisation.Entries), sideBySide, errSignature},
		{"a head whose ECDSA signature has a third INTEGER inside its SEQUENCE", nil, changed(organisation.Entries), third, errSignature},
	}
}

// kept copies a chain's first n entries, to be chained again.
func kept(c chainJSON, n int) []Entry {
	es := make([]Entry, n)
	copy(es, c.Entries[:n])
	return es
}

func restoredEntry(seq uint64, at, requestID string, r Restored) Entry {
	return Entry{Seq: seq, At: at, Type: "audit.restored", Result: "ok", Caller: "operator:op-17", RequestID: requestID, Restored: &r}
}

func restores(organisation, account chainJSON, priv testSigner) []restoreJSON {
	zero := hx(make([]byte, 32))
	// The organisation's chain, restored from a backup taken at 09:04 that kept entries 1 to 3;
	// the vault had kept a head at 2 and signed up to 5. One entry was written before the
	// acceptance, and one after.
	once := append(kept(organisation, 3),
		Entry{Seq: 4, At: "2026-12-03T08:00:00.000Z", Type: "subject.create", Result: "ok", Caller: "MOLQ4X7K2W6E3R5T2Y6U", RequestID: "req_06", Subject: "sub_9x2c5v8b1n4m7k0j3h6g", KeyVersion: 1},
		restoredEntry(5, "2026-12-03T09:30:00.000Z", "rst_01", Restored{Restores: 1, CheckedSeq: 2, RestoredSeq: 3,
			RestoredHash: organisation.Entries[2].Hash, SignedSeq: 5, SignedHash: organisation.Head.Hash}),
		Entry{Seq: 6, At: "2026-12-03T09:31:00.000Z", Type: "object.read", Result: "ok", Caller: "MOLQ4X7K2W6E3R5T2Y6U", RequestID: "req_07", Subject: acme.Subject, Bucket: "acme-calls", Object: organisation.Entries[1].Object},
	)
	first := chain("the organisation's chain restored to entry 3 (B 2, S 5), one entry written before the acceptance and one after",
		acme.Account, acme.Organisation, once, 1, "2026-12-03T10:00:00.000Z", priv)
	// The account's chain, restored from an empty backup, with one entry written since.
	empty := chain("the account's chain restored from an empty backup (R 0)", acme.Account, "", []Entry{
		{Seq: 1, At: "2026-12-03T08:10:00.000Z", Type: "access_key.create", Result: "ok", Caller: "MOLZ5C3V7B2N4M6K3J7H", RequestID: "req_a3"},
		restoredEntry(2, "2026-12-03T09:40:00.000Z", "rst_02", Restored{Restores: 1, CheckedSeq: 0, RestoredSeq: 0,
			RestoredHash: zero, SignedSeq: 2, SignedHash: account.Head.Hash}),
	}, 1, "2026-12-03T10:00:00.000Z", priv)
	// The first restored again, to entry 4: its audit.restored entry is lost, and the count goes
	// from 0 to 2. B is still 2: the heads of count 1 are all after entry 4.
	twice := chain("the first restored again to entry 4 (B 2, S 6), losing its audit.restored entry",
		acme.Account, acme.Organisation, append(kept(first, 4),
			restoredEntry(5, "2026-12-04T09:30:00.000Z", "rst_03", Restored{Restores: 2, CheckedSeq: 2, RestoredSeq: 4,
				RestoredHash: first.Entries[3].Hash, SignedSeq: 6, SignedHash: first.Head.Hash}),
		), 2, "2026-12-04T10:00:00.000Z", priv)
	return []restoreJSON{
		{first.Description, first.Entries, first.Head, organisation.Head},
		{empty.Description, empty.Entries, empty.Head, account.Head},
		{twice.Description, twice.Entries, twice.Head, first.Head},
	}
}

func all() map[string]any {
	return map[string]any{
		"binding.json": map[string]any{"cases": bindings()},
		"value.json":   values(),
		"index.json":   map[string]any{"cases": indexes()},
		"file.json":    files(),
		"audit.json":   audit(),
		"signed.json":  signed(),
	}
}

func encode(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}

func main() {
	dir := filepath.Join("formats", "vectors")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		panic(err)
	}
	for name, v := range all() {
		if err := os.WriteFile(filepath.Join(dir, name), encode(v), 0o644); err != nil {
			panic(err)
		}
	}
}

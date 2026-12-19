// The formats of formats/*.md, written once as plainly as they read, to produce the test vectors
// in formats/vectors. It is not a library: implementations are written against the documents and
// checked against the vectors.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// Refusals, named as the documents name them.
var (
	errUnknownFormat = errors.New("unknown_format")
	errMalformed     = errors.New("malformed")
	errDoesNotOpen   = errors.New("does_not_open")
)

// lp is a field of a binding: its length as two bytes, big-endian, then its bytes.
func lp(b []byte) []byte {
	if len(b) > 0xffff {
		panic("field longer than 65535 bytes")
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
}

func u32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
func u64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

const bindingLabel = "moitus-binding/1"

// Owner is where a key or a sealed thing belongs.
type Owner struct {
	Region, Environment, Account, Organisation, Subject string
}

// binding is formats/binding.md: the label, the context, then each field, every one length-prefixed.
func binding(context string, fields ...[]byte) []byte {
	out := lp([]byte(bindingLabel))
	out = append(out, lp([]byte(context))...)
	for _, f := range fields {
		out = append(out, lp(f)...)
	}
	return out
}

func (o Owner) fields() [][]byte {
	return [][]byte{[]byte(o.Region), []byte(o.Environment), []byte(o.Account), []byte(o.Organisation)}
}

func organisationKeyBinding(o Owner, version uint32) []byte {
	return binding("organisation-key", append(o.fields(), u32(version))...)
}

func subjectKeyBinding(o Owner, version uint32) []byte {
	return binding("subject-key", append(o.fields(), []byte(o.Subject), u32(version))...)
}

func indexSecretBinding(o Owner, version uint32) []byte {
	return binding("index-secret", append(o.fields(), u32(version))...)
}

// A data key's use: lent to callers, sealing moitus's stored objects, or sealing audit names.
// Only a lent key is ever lent.
const (
	useLent    = "lent"
	useStorage = "storage"
	useAudit   = "audit"
)

func dataKeyBinding(o Owner, use string, keyID []byte) []byte {
	return binding("data-key", append(o.fields(), []byte(o.Subject), []byte(use), keyID)...)
}

func valueBinding(o Owner, field string) []byte {
	return binding("value", append(o.fields(), []byte(o.Subject), []byte(field))...)
}

func fileBinding(o Owner) []byte {
	return binding("file", append(o.fields(), []byte(o.Subject))...)
}

// objectBinding binds what moitus keeps sealed about one version of a stored object (its ETag,
// checksums and hash) to that version's place.
func objectBinding(o Owner, bucket, key, version string) []byte {
	return binding("object", append(o.fields(), []byte(bucket), []byte(key), []byte(version))...)
}

// holdKeyBinding binds the key that holds one object version after its subject is erased.
func holdKeyBinding(o Owner, bucket, key, version string) []byte {
	return binding("hold-key", append(o.fields(), []byte(bucket), []byte(key), []byte(version))...)
}

func indexBinding(o Owner, field string, version uint32) []byte {
	return binding("index", append(o.fields(), []byte(field), u32(version))...)
}

// ---- sealed values (formats/value.md) ----

var valueMagic = []byte{'M', 'V', 1}

// hk is HKDF-SHA256 to 32 bytes.
func hk(secret, salt []byte, info string) []byte {
	k, err := hkdf.Key(sha256.New, secret, salt, info, 32)
	if err != nil {
		panic(err)
	}
	return k
}

// A data key never seals anything itself: values and files each use a key derived from it.
func valueKey(dataKey []byte) []byte   { return hk(dataKey, nil, "moitus-value/1") }
func fileSecret(dataKey []byte) []byte { return hk(dataKey, nil, "moitus-file/1") }

func valueHeader(region string, keyID []byte) []byte {
	h := append([]byte{}, valueMagic...)
	h = append(h, byte(len(region)))
	h = append(h, region...)
	return append(h, keyID...)
}

func sealValue(dataKey, keyID, nonce []byte, o Owner, field string, plain []byte) []byte {
	header := valueHeader(o.Region, keyID)
	aad := append(valueBinding(o, field), header...)
	return gcm(valueKey(dataKey)).Seal(append(append([]byte{}, header...), nonce...), nonce, plain, aad)
}

// valueParts reads a sealed value's header: its region and data key id.
func valueParts(sealed []byte) (region string, keyID, rest []byte, err error) {
	if len(sealed) < 3 || !bytes.Equal(sealed[:2], valueMagic[:2]) || sealed[2] != 1 {
		return "", nil, nil, errUnknownFormat
	}
	p := sealed[3:]
	if len(p) < 1 || len(p) < 1+int(p[0]) || p[0] < 1 || p[0] > 16 {
		return "", nil, nil, errMalformed
	}
	region, p = string(p[1:1+p[0]]), p[1+p[0]:]
	if len(p) < 16+12+16 {
		return "", nil, nil, errMalformed
	}
	return region, p[:16], p[16:], nil
}

func openValue(dataKey []byte, o Owner, field string, sealed []byte) ([]byte, error) {
	region, keyID, rest, err := valueParts(sealed)
	if err != nil {
		return nil, err
	}
	if region != o.Region {
		return nil, errDoesNotOpen
	}
	header := valueHeader(region, keyID)
	plain, err := gcm(valueKey(dataKey)).Open(nil, rest[:12], rest[12:], append(valueBinding(o, field), header...))
	if err != nil {
		return nil, errDoesNotOpen
	}
	return plain, nil
}

// ---- the blind index (formats/index.md) ----

// indexKey derives a field's index key from version `version` of the organisation's index secret.
func indexKey(secret []byte, o Owner, field string, version uint32) []byte {
	return hk(secret, nil, string(indexBinding(o, field, version)))
}

// blindIndex is the index secret's version, then the value's HMAC under the field's index key.
func blindIndex(key []byte, version uint32, value []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(value)
	return m.Sum(u32(version))
}

// ---- sealed files (formats/file.md) ----

var fileMagic = []byte{'M', 'F', 1}

const (
	minSegment = 1 << 12
	maxSegment = 1 << 20
)

func fileHeader(region string, keyID []byte, segment uint32, salt []byte) []byte {
	h := append([]byte{}, fileMagic...)
	h = append(h, byte(len(region)))
	h = append(h, region...)
	h = append(h, keyID...)
	h = append(h, u32(segment)...)
	return append(h, salt...)
}

type header struct {
	region  string
	keyID   []byte
	segment uint32
	salt    []byte
	raw     []byte
}

func readFileHeader(b []byte) (header, error) {
	if len(b) < 3 || !bytes.Equal(b[:2], fileMagic[:2]) || b[2] != 1 {
		return header{}, errUnknownFormat
	}
	p := b[3:]
	if len(p) < 1 || p[0] < 1 || p[0] > 16 || len(p) < 1+int(p[0])+16+4+32 {
		return header{}, errMalformed
	}
	h := header{region: string(p[1 : 1+p[0]])}
	p = p[1+p[0]:]
	h.keyID, h.segment, h.salt = p[:16], binary.BigEndian.Uint32(p[16:20]), p[20:52]
	if h.segment < minSegment || h.segment > maxSegment || h.segment&(h.segment-1) != 0 {
		return header{}, errMalformed
	}
	h.raw = b[:len(b)-len(p)+52]
	return h, nil
}

func fileKey(dataKey []byte, o Owner, header []byte) []byte {
	return hk(fileSecret(dataKey), header[len(header)-32:], string(append(fileBinding(o), header...)))
}

// partKey is the key of one upload of one part: its salt is new at every upload, so a part sent
// again never reuses a nonce under the same key.
func partKey(fileKey, partSalt []byte, part uint32) []byte {
	return hk(fileKey, partSalt, string(binding("file-part", u32(part))))
}

func segmentNonce(part, index uint32, last bool) []byte {
	n := append(u32(part), u32(index)...)
	flags := byte(0)
	if last {
		flags = 1
	}
	return append(n, flags, 0, 0, 0)
}

// sealPart seals one part: segments of the header's size, the last one flagged.
func sealPart(key []byte, segment int, part uint32, plain []byte) []byte {
	aead := gcm(key)
	var out []byte
	for i := uint32(0); ; i++ {
		n := min(segment, len(plain))
		last := n == len(plain)
		out = aead.Seal(out, segmentNonce(part, i, last), plain[:n], nil)
		plain = plain[n:]
		if last {
			return out
		}
	}
}

// openPart opens one part, refusing it unless its last segment is flagged as last.
func openPart(key []byte, segment int, part uint32, sealed []byte) ([]byte, error) {
	aead := gcm(key)
	var out []byte
	for i := uint32(0); ; i++ {
		n := min(segment+16, len(sealed))
		if n < 16 {
			return nil, errMalformed
		}
		last := n == len(sealed)
		plain, err := aead.Open(nil, segmentNonce(part, i, last), sealed[:n], nil)
		if err != nil {
			return nil, errDoesNotOpen
		}
		out = append(out, plain...)
		sealed = sealed[n:]
		if last {
			return out, nil
		}
	}
}

// openStream opens a sealed stream: a header, part 1's salt, then part 1's segments.
func openStream(dataKey []byte, o Owner, stream []byte) ([]byte, error) {
	h, err := readFileHeader(stream)
	if err != nil {
		return nil, err
	}
	rest := stream[len(h.raw):]
	if len(rest) < 16 {
		return nil, errMalformed
	}
	if h.region != o.Region {
		return nil, errDoesNotOpen
	}
	return openPart(partKey(fileKey(dataKey, o, h.raw), rest[:16], 1), int(h.segment), 1, rest[16:])
}

// ---- the audit chain (formats/audit.md) ----

// Entry is one line of an organisation's audit log, as the export gives it.
type Entry struct {
	Seq          uint64 `json:"seq"`
	At           string `json:"at"`
	Region       string `json:"region"`
	Account      string `json:"account"`
	Organisation string `json:"organisation"`
	Environment  string `json:"environment"`
	Type         string `json:"type"`
	Result       string `json:"result"`
	Error        string `json:"error"`
	Caller       string `json:"caller"`
	ActingAs     string `json:"acting_as"`
	RequestID    string `json:"request_id"`
	Subject      string `json:"subject"`
	KeyVersion   uint32 `json:"key_version"`
	Purpose      string `json:"purpose"`
	Bucket       string `json:"bucket"`
	Object       string `json:"object"` // the sealed object (auditObject), in its text form, or ""
	// Only an audit.restored entry's: what the restore it records kept and lost.
	Restored *Restored `json:"restored,omitempty"`
	// Only an installation chain's entry of an installation.* type: the versions and the release.
	Installation *Installation `json:"installation,omitempty"`
	Prev         string        `json:"prev"` // the previous entry's hash, hex
	Hash         string        `json:"hash"` // this entry's hash, hex
}

// Restored is an audit.restored entry's own fields (formats/audit.md, "A restored chain").
type Restored struct {
	Restores     uint64 `json:"restores"`
	CheckedSeq   uint64 `json:"checked_seq"`
	RestoredSeq  uint64 `json:"restored_seq"`
	RestoredHash string `json:"restored_hash"` // hex, 32 bytes
	SignedSeq    uint64 `json:"signed_seq"`
	SignedHash   string `json:"signed_hash"` // hex, 32 bytes
}

// Installation is an installation entry's own fields (formats/audit.md, "The installation's
// chain").
type Installation struct {
	FromVersion   string `json:"from_version"`
	ToVersion     string `json:"to_version"`
	ReleaseSHA256 string `json:"release_sha256"` // hex, 32 bytes
	LicenceSHA256 string `json:"licence_sha256"` // hex, 32 bytes
	ConfigSHA256  string `json:"config_sha256"`  // hex, 32 bytes
}

// installationTypes are the types of the installation's chain's own entries.
var installationTypes = map[string]bool{"installation.install": true, "installation.update": true,
	"installation.rollback": true, "installation.licence": true, "installation.configure": true}

func entryBytes(e Entry, prev []byte) []byte {
	version := []byte{}
	if e.KeyVersion != 0 {
		version = u32(e.KeyVersion)
	}
	b := binding("audit-entry",
		prev, u64(e.Seq), []byte(e.At), []byte(e.Region), []byte(e.Account), []byte(e.Organisation), []byte(e.Environment),
		[]byte(e.Type), []byte(e.Result), []byte(e.Error), []byte(e.Caller), []byte(e.ActingAs),
		[]byte(e.RequestID), []byte(e.Subject), version, []byte(e.Purpose), []byte(e.Bucket),
		[]byte(e.Object))
	if r := e.Restored; r != nil {
		for _, f := range [][]byte{u64(r.Restores), u64(r.CheckedSeq), u64(r.RestoredSeq), unhex32(r.RestoredHash),
			u64(r.SignedSeq), unhex32(r.SignedHash)} {
			b = append(b, lp(f)...)
		}
	}
	if in := e.Installation; in != nil {
		for _, f := range [][]byte{[]byte(in.FromVersion), []byte(in.ToVersion), unhex32(in.ReleaseSHA256), unhex32(in.LicenceSHA256), unhex32(in.ConfigSHA256)} {
			b = append(b, lp(f)...)
		}
	}
	return b
}

func unhex32(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		panic(fmt.Sprintf("a hash of 32 bytes: %q", s))
	}
	return b
}

// auditObject is what an entry's object holds before it is sealed: the object's or field's name
// (or the caller's object id), and a file's SHA-256 as it arrived, or nothing.
func auditObject(name string, sha []byte) []byte {
	return append(lp([]byte(name)), lp(sha)...)
}

func entryHash(e Entry, prev []byte) []byte {
	h := sha256.Sum256(entryBytes(e, prev))
	return h[:]
}

func headBytes(region, account, organisation, environment string, seq uint64, hash []byte, restores uint64, signedAt, keyID string) []byte {
	return binding("audit-head", []byte(region), []byte(account), []byte(organisation), []byte(environment),
		u64(seq), hash, u64(restores), []byte(signedAt), []byte(keyID))
}

func rotationBytes(from, id, algorithm string, public []byte, since string) []byte {
	return binding("audit-key-rotation", []byte(from), []byte(id), []byte(algorithm), public, []byte(since))
}

func gcm(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(fmt.Sprintf("key: %v", err))
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return a
}

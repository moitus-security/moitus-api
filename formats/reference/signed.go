package main

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// signedBytes are the bytes a signed document's signature covers (formats/signed.md): its kind,
// its key and its payload's SHA-256.
func signedBytes(kind, keyID string, payload []byte) []byte {
	digest := sha256.Sum256(payload)
	return binding("signed-document", []byte(kind), []byte(keyID), digest[:])
}

// signedKey is a key moitus signs one kind of document with, in its algorithm.
type signedKey struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"` // hex, in its algorithm's form
	private   testSigner
}

func newSignedKey(id, kind, algorithm string) signedKey {
	s := newTestSigner(algorithm, "signing key "+id)
	return signedKey{ID: id, Kind: kind, Algorithm: algorithm, PublicKey: hx(s.public()), private: s}
}

// envelope is a signed document's file.
type envelope struct {
	Format    string `json:"format"`
	Kind      string `json:"kind"`
	KeyID     string `json:"key_id"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// seal signs a payload into its file: the envelope, as JSON, indented, with its line end.
func seal(k signedKey, kind string, payload []byte) string {
	sig := k.private.sign(signedBytes(kind, k.ID, payload))
	return string(encode(envelope{"moitus-signed/1", kind, k.ID, b64.EncodeToString(payload), b64.EncodeToString(sig)}))
}

var keyIDPattern = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)

// noDuplicates refuses JSON with a key twice in any object, before anything is decoded.
func noDuplicates(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return errMalformed
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				key, err := dec.Token()
				if err != nil {
					return errMalformed
				}
				k, _ := key.(string)
				if seen[k] {
					return errMalformed
				}
				seen[k] = true
				if err := walk(); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return errMalformed
			}
		case json.Delim('['):
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return errMalformed
			}
		}
		return nil
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errMalformed
	}
	return nil
}

// strictB64 is base64url with no padding and the unused bits zero: one encoding per value.
var strictB64 = b64.Strict()

// strict decodes one JSON object whose keys are exactly fields, each once, refusing anything
// else as malformed; a missing or extra key, or a value of another type.
func strict(raw []byte, into any, fields ...string) error {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		return errMalformed
	}
	if len(keys) != len(fields) {
		return errMalformed
	}
	for _, f := range fields {
		if _, ok := keys[f]; !ok {
			return errMalformed
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil || dec.More() {
		return errMalformed
	}
	return nil
}

// formatOf is a JSON object's "format", or "".
func formatOf(raw []byte) string {
	var f struct {
		Format any `json:"format"`
	}
	if json.Unmarshal(raw, &f) != nil {
		return ""
	}
	s, _ := f.Format.(string)
	return s
}

// openSigned checks a signed document's file against the keys it trusts and the ids the
// installation retired, expecting a kind, and answers its payload and the key that signed it.
func openSigned(keys []signedKey, retired []string, kind string, file []byte) ([]byte, string, error) {
	if err := noDuplicates(file); err != nil {
		return nil, "", err
	}
	var head struct {
		Format any `json:"format"`
		Kind   any `json:"kind"`
	}
	if json.Unmarshal(file, &head) != nil || head.Format != "moitus-signed/1" || head.Kind != kind {
		return nil, "", errUnknownFormat
	}
	var e envelope
	if err := strict(file, &e, "format", "kind", "key_id", "payload", "signature"); err != nil {
		return nil, "", err
	}
	payload, err := strictB64.DecodeString(e.Payload)
	if err != nil || len(payload) > 1<<20 || !keyIDPattern.MatchString(e.KeyID) {
		return nil, "", errMalformed
	}
	sig, err := strictB64.DecodeString(e.Signature)
	if err != nil {
		return nil, "", errMalformed
	}
	if slices.Contains(retired, e.KeyID) {
		return nil, "", errDoesNotOpen
	}
	for _, k := range keys {
		if k.ID != e.KeyID || k.Kind != kind {
			continue
		}
		public, _ := hex.DecodeString(k.PublicKey)
		switch verify(k.Algorithm, public, signedBytes(kind, e.KeyID, payload), sig) {
		case nil:
		case errForm:
			return nil, "", errMalformed
		default:
			return nil, "", errDoesNotOpen
		}
		if err := noDuplicates(payload); err != nil {
			return nil, "", err
		}
		return payload, e.KeyID, nil
	}
	return nil, "", errDoesNotOpen
}

// ---- the licence ----

type licence struct {
	Format       string   `json:"format"`
	ID           string   `json:"id"`
	Licensee     string   `json:"licensee"`
	Installation string   `json:"installation"`
	Regions      []string `json:"regions"`
	IssuedAt     string   `json:"issued_at"`
	StartsAt     string   `json:"starts_at"`
	EndsAt       string   `json:"ends_at"`
}

var (
	licenceIDPattern      = regexp.MustCompile(`^lic_[0-9a-z]{20}$`)
	installationIDPattern = regexp.MustCompile(`^ins_[0-9a-z]{20}$`)
	regionPattern         = regexp.MustCompile(`^[a-z0-9-]{1,16}$`)
	timePattern           = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$`)
	sha256Pattern         = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func timeOf(s string) (time.Time, bool) {
	if !timePattern.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse(TimeFormat, s)
	return t, err == nil
}

// TimeFormat is how the formats write a time: UTC, with milliseconds.
const TimeFormat = "2006-01-02T15:04:05.000Z"

func readLicence(payload []byte) (licence, error) {
	if formatOf(payload) != "moitus-licence/1" {
		return licence{}, errUnknownFormat
	}
	var l licence
	if err := strict(payload, &l, "format", "id", "licensee", "installation", "regions", "issued_at", "starts_at", "ends_at"); err != nil {
		return licence{}, err
	}
	_, issued := timeOf(l.IssuedAt)
	starts, okStart := timeOf(l.StartsAt)
	ends, okEnd := timeOf(l.EndsAt)
	if !licenceIDPattern.MatchString(l.ID) || !installationIDPattern.MatchString(l.Installation) || !issued || !okStart || !okEnd ||
		!starts.Before(ends) || len(l.Regions) < 1 || len(l.Regions) > 16 || !plainText(l.Licensee, 200) {
		return licence{}, errMalformed
	}
	seen := map[string]bool{}
	for _, r := range l.Regions {
		if !regionPattern.MatchString(r) || seen[r] {
			return licence{}, errMalformed
		}
		seen[r] = true
	}
	return l, nil
}

// plainText is 1 to n characters, none a control character.
func plainText(s string, n int) bool {
	count := 0
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
		count++
	}
	return count >= 1 && count <= n
}

// inForce: the licence covers this installation and region at.
func (l licence) inForce(installation, region string, at time.Time) bool {
	starts, _ := timeOf(l.StartsAt)
	ends, _ := timeOf(l.EndsAt)
	covers := false
	for _, r := range l.Regions {
		covers = covers || r == region
	}
	return l.Installation == installation && covers && !at.Before(starts) && at.Before(ends)
}

// ---- the release ----

type image struct {
	Program    string `json:"program"`
	Image      string `json:"image"`
	SBOM       string `json:"sbom"`
	SBOMSHA256 string `json:"sbom_sha256"`
}

type migration struct {
	Database string `json:"database"`
	Name     string `json:"name"`
	SHA256   string `json:"sha256"`
}

type release struct {
	Format      string      `json:"format"`
	Version     string      `json:"version"`
	ReleasedAt  string      `json:"released_at"`
	UpdatesFrom string      `json:"updates_from"`
	RollsBackTo string      `json:"rolls_back_to"`
	Images      []image     `json:"images"`
	Migrations  []migration `json:"migrations"`
	RetiredKeys []string    `json:"retired_keys"`
	Notes       string      `json:"notes"`
}

var (
	versionPattern   = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$`)
	imagePattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9./-]*@sha256:[0-9a-f]{64}$`)
	sbomPattern      = regexp.MustCompile(`^sbom/[a-z0-9-]+\.cdx\.json$`)
	migrationPattern = regexp.MustCompile(`^(\d{4})_[a-z0-9_]+\.sql$`)
	programs         = map[string]bool{"vault": true, "api": true, "s3": true, "moitus": true, "front": true}
	databases        = map[string]bool{"global": true, "cell": true, "audit": true, "vault": true, "registry": true}
)

// version is a release's version as three numbers, ok when it is one.
func version(s string) ([3]int, bool) {
	var v [3]int
	if !versionPattern.MatchString(s) {
		return v, false
	}
	for i, p := range strings.Split(s, ".") {
		n, _ := strconv.Atoi(p)
		if n > 65535 {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

func compare(a, b [3]int) int {
	for i := range a {
		if a[i] != b[i] {
			return a[i] - b[i]
		}
	}
	return 0
}

func readRelease(payload []byte) (release, error) {
	if formatOf(payload) != "moitus-release/1" {
		return release{}, errUnknownFormat
	}
	var r release
	if err := strict(payload, &r, "format", "version", "released_at", "updates_from", "rolls_back_to", "images", "migrations", "retired_keys", "notes"); err != nil {
		return release{}, err
	}
	v, okV := version(r.Version)
	from, okF := version(r.UpdatesFrom)
	back, okB := version(r.RollsBackTo)
	_, okT := timeOf(r.ReleasedAt)
	first := compare(from, v) == 0 && compare(back, v) == 0
	if !okV || !okF || !okB || !okT || len(r.Notes) > 64<<10 || !first && !(compare(from, back) <= 0 && compare(back, v) < 0) {
		return release{}, errMalformed
	}
	var lists struct {
		Images     []json.RawMessage `json:"images"`
		Migrations []json.RawMessage `json:"migrations"`
	}
	json.Unmarshal(payload, &lists)
	for _, raw := range lists.Images {
		if err := strict(raw, &image{}, "program", "image", "sbom", "sbom_sha256"); err != nil {
			return release{}, err
		}
	}
	for _, raw := range lists.Migrations {
		if err := strict(raw, &migration{}, "database", "name", "sha256"); err != nil {
			return release{}, err
		}
	}
	seen := map[string]bool{}
	for _, im := range r.Images {
		if !programs[im.Program] || seen[im.Program] ||
			!imagePattern.MatchString(im.Image) || !sbomPattern.MatchString(im.SBOM) || !sha256Pattern.MatchString(im.SBOMSHA256) {
			return release{}, errMalformed
		}
		seen[im.Program] = true
	}
	if len(seen) != len(programs) {
		return release{}, errMalformed
	}
	next := map[string]int{}
	for _, m := range r.Migrations {
		match := migrationPattern.FindStringSubmatch(m.Name)
		if !databases[m.Database] || match == nil || !sha256Pattern.MatchString(m.SHA256) {
			return release{}, errMalformed
		}
		n, _ := strconv.Atoi(match[1])
		if n != next[m.Database]+1 {
			return release{}, errMalformed
		}
		next[m.Database] = n
	}
	if r.RetiredKeys == nil {
		return release{}, errMalformed
	}
	retired := map[string]bool{}
	for _, id := range r.RetiredKeys {
		if !keyIDPattern.MatchString(id) || retired[id] {
			return release{}, errMalformed
		}
		retired[id] = true
	}
	return r, nil
}

// readReleaseFile is a release's file opened and read, as an installation reads it.
// A release signed by a key it retires is refused like any file that key signed.
func readReleaseFile(keys []signedKey, retired []string, file []byte) (release, error) {
	payload, by, err := openSigned(keys, retired, "release", file)
	if err != nil {
		return release{}, err
	}
	r, err := readRelease(payload)
	if err == nil && slices.Contains(r.RetiredKeys, by) {
		return release{}, errDoesNotOpen
	}
	return r, err
}

func readLicenceFile(keys []signedKey, retired []string, file []byte) (licence, error) {
	payload, _, err := openSigned(keys, retired, "licence", file)
	if err != nil {
		return licence{}, err
	}
	return readLicence(payload)
}

// ---- signed.json ----

type licenceAt struct {
	At           string `json:"at"`
	Installation string `json:"installation"`
	Region       string `json:"region"`
	InForce      bool   `json:"in_force"`
}

type licenceCase struct {
	Description string      `json:"description"`
	File        string      `json:"file"`
	Licence     licence     `json:"licence"`
	At          []licenceAt `json:"at"`
}

type releaseCase struct {
	Description string  `json:"description"`
	File        string  `json:"file"`
	SHA256      string  `json:"sha256"` // the file's, as the installation's chain names it
	Release     release `json:"release"`
}

type invalidCase struct {
	Description string   `json:"description"`
	Kind        string   `json:"kind"`              // the kind the reader expects
	Retired     []string `json:"retired,omitempty"` // the ids the installation retired
	File        string   `json:"file"`
	Error       string   `json:"error"`
}

type signedVectors struct {
	Keys     []signedKey   `json:"keys"`
	Licences []licenceCase `json:"licences"`
	Releases []releaseCase `json:"releases"`
	Invalid  []invalidCase `json:"invalid"`
}

var (
	licenceKey     = newSignedKey("test-licence-1", "licence", algEd25519)
	p256LicenceKey = newSignedKey("test-licence-2", "licence", algP256)
	releaseKey     = newSignedKey("test-release-1", "release", algEd25519)
	oldReleaseKey  = newSignedKey("test-release-0", "release", algEd25519) // retired by the third release
)

func payload(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func fileSHA256(file string) string {
	h := sha256.Sum256([]byte(file))
	return hx(h[:])
}

var exampleLicence = licence{Format: "moitus-licence/1", ID: "lic_4h8k2m6q9x3c7v1w5t2b", Licensee: "Example Hospital Group",
	Installation: "ins_7m2kq9x4c8v1w6tb3hzd", Regions: []string{"us"}, IssuedAt: "2026-12-01T00:00:00.000Z",
	StartsAt: "2026-12-01T00:00:00.000Z", EndsAt: "2027-12-01T00:00:00.000Z"}

func images(tag string) []image {
	var out []image
	for _, p := range []string{"vault", "api", "s3", "moitus", "front"} {
		out = append(out, image{Program: p, Image: "ghcr.io/moitus-security/moitus-" + p + "@sha256:" + hx(fixed(tag+" image "+p, 32)),
			SBOM: "sbom/" + p + ".cdx.json", SBOMSHA256: hx(fixed(tag+" sbom "+p, 32))})
	}
	return out
}

func migrations(audit int) []migration {
	out := []migration{}
	for _, db := range []string{"global", "cell", "audit", "vault", "registry"} {
		n := 1
		if db == "audit" {
			n = audit
		}
		for i := 1; i <= n; i++ {
			name := fmt.Sprintf("%04d_%s.sql", i, db)
			if i > 1 {
				name = fmt.Sprintf("%04d_%s_more.sql", i, db)
			}
			out = append(out, migration{db, name, hx(fixed("migration "+name, 32))})
		}
	}
	return out
}

var (
	firstRelease = release{Format: "moitus-release/1", Version: "1.0.0", ReleasedAt: "2026-12-15T00:00:00.000Z", UpdatesFrom: "1.0.0",
		RollsBackTo: "1.0.0", Images: images("1.0.0"), Migrations: migrations(1), RetiredKeys: []string{}, Notes: "The first release."}
	nextRelease = release{Format: "moitus-release/1", Version: "1.1.0", ReleasedAt: "2027-02-01T00:00:00.000Z", UpdatesFrom: "1.0.0",
		RollsBackTo: "1.0.0", Images: images("1.1.0"), Migrations: migrations(2), RetiredKeys: []string{}, Notes: "The audit database gains a table."}
	retiringRelease = release{Format: "moitus-release/1", Version: "1.2.0", ReleasedAt: "2027-04-01T00:00:00.000Z", UpdatesFrom: "1.0.0",
		RollsBackTo: "1.1.0", Images: images("1.2.0"), Migrations: migrations(2), RetiredKeys: []string{"test-release-0"},
		Notes: "test-release-0 is retired."}
	// longNotes are release notes at their longest, 64 KiB, so the payload is over 65,535 bytes.
	longNotes      = strings.Repeat("The longest release notes moitus signs.\n", 1639)[:64<<10]
	longestRelease = release{Format: "moitus-release/1", Version: "1.1.0", ReleasedAt: "2027-02-01T00:00:00.000Z", UpdatesFrom: "1.0.0",
		RollsBackTo: "1.0.0", Images: images("1.1.0"), Migrations: migrations(2), RetiredKeys: []string{}, Notes: longNotes}
)

func signed() signedVectors {
	v := signedVectors{Keys: []signedKey{licenceKey, p256LicenceKey, releaseKey, oldReleaseKey}}
	file := seal(licenceKey, "licence", payload(exampleLicence))
	at := []licenceAt{
		{"2026-11-30T23:59:59.999Z", exampleLicence.Installation, "us", false},
		{"2026-12-01T00:00:00.000Z", exampleLicence.Installation, "us", true},
		{"2027-11-30T23:59:59.999Z", exampleLicence.Installation, "us", true},
		{"2027-12-01T00:00:00.000Z", exampleLicence.Installation, "us", false},
		{"2027-01-01T00:00:00.000Z", exampleLicence.Installation, "eu", false},
		{"2027-01-01T00:00:00.000Z", "ins_000000000000000000aa", "us", false},
	}
	p256File := seal(p256LicenceKey, "licence", payload(exampleLicence))
	v.Licences = []licenceCase{
		{"a licence for one installation in one region, for a year", file, exampleLicence, at},
		{"the same licence signed by an ECDSA P-256 key", p256File, exampleLicence, at},
	}
	for _, r := range []struct {
		desc string
		rel  release
	}{{"a first release: it updates from and rolls back to itself", firstRelease},
		{"the next, with one migration more, updating from and rolling back to the first", nextRelease},
		{"a third, retiring an older key, rolling back to the second", retiringRelease},
		{"the second with its notes at their longest, 64 KiB: its payload is over 65,535 bytes", longestRelease}} {
		f := seal(releaseKey, "release", payload(r.rel))
		v.Releases = append(v.Releases, releaseCase{r.desc, f, fileSHA256(f), r.rel})
	}
	v.Invalid = invalid(file, p256File, v.Releases[0].File)
	return v
}

// invalid are the files every reader refuses, each with its name.
func invalid(licenceFile, p256File, releaseFile string) []invalidCase {
	var out []invalidCase
	add := func(desc, kind, file string, err error) {
		out = append(out, invalidCase{desc, kind, nil, file, err.Error()})
	}
	var e envelope
	json.Unmarshal([]byte(licenceFile), &e)
	envelopeWith := func(change func(map[string]any)) string {
		m := map[string]any{"format": e.Format, "kind": e.Kind, "key_id": e.KeyID, "payload": e.Payload, "signature": e.Signature}
		change(m)
		return string(encode(m))
	}
	add("another envelope format", "licence", envelopeWith(func(m map[string]any) { m["format"] = "moitus-signed/2" }), errUnknownFormat)
	add("a release where a licence is expected", "licence", releaseFile, errUnknownFormat)
	add("a field the envelope does not define", "licence", envelopeWith(func(m map[string]any) { m["comment"] = "x" }), errMalformed)
	add("a field missing", "licence", envelopeWith(func(m map[string]any) { delete(m, "signature") }), errMalformed)
	add("a key id of other characters", "licence", envelopeWith(func(m map[string]any) { m["key_id"] = "Test Licence 1" }), errMalformed)
	add("a payload in padded base64", "licence", envelopeWith(func(m map[string]any) { m["payload"] = e.Payload + "==" }), errMalformed)
	add("an Ed25519 signature of 63 bytes", "licence", envelopeWith(func(m map[string]any) {
		sig, _ := b64.DecodeString(e.Signature)
		m["signature"] = b64.EncodeToString(sig[:63])
	}), errMalformed)
	add("a key twice in the envelope", "licence", strings.Replace(licenceFile, `"kind": "licence",`, `"kind": "licence",
  "kind": "licence",`, 1), errMalformed)
	add("a signature in base64url with its unused bits set", "licence", envelopeWith(func(m map[string]any) {
		m["signature"] = setUnusedBits(e.Signature)
	}), errMalformed)
	add("an Ed25519 signature with S + L, the same signature but for its encoding", "licence", envelopeWith(func(m map[string]any) {
		sig, _ := b64.DecodeString(e.Signature)
		m["signature"] = b64.EncodeToString(plusL(sig))
	}), errDoesNotOpen)
	var p envelope
	json.Unmarshal([]byte(p256File), &p)
	p256With := func(change func([]byte) []byte) string {
		sig, _ := b64.DecodeString(p.Signature)
		m := map[string]any{"format": p.Format, "kind": p.Kind, "key_id": p.KeyID, "payload": p.Payload,
			"signature": b64.EncodeToString(change(sig))}
		return string(encode(m))
	}
	add("an ECDSA signature with n - s, the same signature but for its encoding", "licence", p256With(func(sig []byte) []byte {
		r, s := derParts(sig)
		return der(r, new(big.Int).Sub(elliptic.P256().Params().N, s))
	}), errDoesNotOpen)
	add("an ECDSA signature as r and s side by side, 64 bytes, not DER", "licence", p256With(func(sig []byte) []byte {
		r, s := derParts(sig)
		return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}), errMalformed)
	add("an ECDSA signature with a byte after its DER", "licence", p256With(func(sig []byte) []byte { return append(sig, 0) }), errMalformed)
	add("an ECDSA signature whose r has a needless leading zero byte", "licence", p256With(func(sig []byte) []byte {
		r := sig[4 : 4+sig[3]]
		long := append([]byte{0x02, byte(len(r) + 1), 0x00}, r...)
		rest := sig[4+sig[3]:]
		body := append(long, rest...)
		return append([]byte{0x30, byte(len(body))}, body...)
	}), errMalformed)
	add("an ECDSA signature under the id of an Ed25519 key", "licence", envelopeWith(func(m map[string]any) { m["signature"] = p.Signature }), errMalformed)
	add("a key it does not know", "licence", envelopeWith(func(m map[string]any) { m["key_id"] = "test-licence-9" }), errDoesNotOpen)
	add("an ECDSA signature with a third INTEGER inside its SEQUENCE", "licence", p256With(func(sig []byte) []byte {
		r, s := derParts(sig)
		b, _ := asn1.Marshal(struct{ R, S, X *big.Int }{r, s, big.NewInt(1)})
		return b
	}), errMalformed)
	add("an ECDSA signature whose SEQUENCE length is in the long form", "licence", p256With(func(sig []byte) []byte {
		return append([]byte{0x30, 0x81, sig[1]}, sig[2:]...)
	}), errMalformed)
	n := elliptic.P256().Params().N
	for _, c := range []struct {
		desc string
		with func(r, s *big.Int) (*big.Int, *big.Int)
	}{
		{"an ECDSA signature with r zero", func(r, s *big.Int) (*big.Int, *big.Int) { return big.NewInt(0), s }},
		{"an ECDSA signature with s zero", func(r, s *big.Int) (*big.Int, *big.Int) { return r, big.NewInt(0) }},
		{"an ECDSA signature with r + n", func(r, s *big.Int) (*big.Int, *big.Int) { return new(big.Int).Add(r, n), s }},
		{"an ECDSA signature with s of n", func(r, s *big.Int) (*big.Int, *big.Int) { return r, new(big.Int).Set(n) }},
	} {
		add(c.desc, "licence", p256With(func(sig []byte) []byte { return der(c.with(derParts(sig))) }), errDoesNotOpen)
	}
	add("an ECDSA signature whose r lacks its 0x00 pad, so reads as negative", "licence", unpadded(), errDoesNotOpen)
	edSig, _ := b64.DecodeString(e.Signature)
	add("an Ed25519 signature of 64 bytes under the id of an ECDSA key", "licence", envelopeWith(func(m map[string]any) {
		m["key_id"] = p256LicenceKey.ID
	}), errMalformed)
	add("an Ed25519 signature of 63 bytes under a key it does not know", "licence", envelopeWith(func(m map[string]any) {
		m["key_id"], m["signature"] = "test-licence-9", b64.EncodeToString(edSig[:63])
	}), errDoesNotOpen)
	add("a licence signed with the release key", "licence", seal(withKind(releaseKey, "licence"), "licence", payload(exampleLicence)), errDoesNotOpen)
	changed := exampleLicence
	changed.EndsAt = "2099-12-01T00:00:00.000Z"
	add("a payload changed after signing", "licence", envelopeWith(func(m map[string]any) { m["payload"] = b64.EncodeToString(payload(changed)) }), errDoesNotOpen)

	licenceWith := func(desc string, change func(map[string]any), err error) {
		m := map[string]any{}
		json.Unmarshal(payload(exampleLicence), &m)
		change(m)
		add(desc, "licence", seal(licenceKey, "licence", payload(m)), err)
	}
	add("a key twice in the licence", "licence", seal(licenceKey, "licence", bytes.Replace(payload(exampleLicence),
		[]byte(`"ends_at":`), []byte(`"ends_at":"2099-12-01T00:00:00.000Z","ends_at":`), 1)), errMalformed)
	licenceWith("another licence format", func(m map[string]any) { m["format"] = "moitus-licence/2" }, errUnknownFormat)
	licenceWith("a licence field it does not define", func(m map[string]any) { m["seats"] = 10 }, errMalformed)
	licenceWith("a licence without its end", func(m map[string]any) { delete(m, "ends_at") }, errMalformed)
	licenceWith("a licence that ends before it starts", func(m map[string]any) { m["ends_at"] = "2026-11-01T00:00:00.000Z" }, errMalformed)
	licenceWith("a time without milliseconds", func(m map[string]any) { m["starts_at"] = "2026-12-01T00:00:00Z" }, errMalformed)
	licenceWith("a region twice", func(m map[string]any) { m["regions"] = []string{"us", "us"} }, errMalformed)
	licenceWith("no region", func(m map[string]any) { m["regions"] = []string{} }, errMalformed)
	licenceWith("an installation id of another shape", func(m map[string]any) { m["installation"] = "ins_7m2kq9" }, errMalformed)
	licenceWith("a licensee with a line end", func(m map[string]any) { m["licensee"] = "Example\nHospital" }, errMalformed)

	releaseWith := func(desc string, change func(*release), err error) {
		r := nextRelease
		r.Images = append([]image(nil), nextRelease.Images...)
		r.Migrations = append([]migration(nil), nextRelease.Migrations...)
		change(&r)
		add(desc, "release", seal(releaseKey, "release", payload(r)), err)
	}
	releaseWith("another release format", func(r *release) { r.Format = "moitus-release/2" }, errUnknownFormat)
	releaseWith("a version with a leading zero", func(r *release) { r.Version = "1.01.0" }, errMalformed)
	releaseWith("updating from a later version than it rolls back to", func(r *release) { r.UpdatesFrom = "1.1.0" }, errMalformed)
	releaseWith("rolling back to its own version, not being a first release", func(r *release) { r.RollsBackTo = "1.1.0" }, errMalformed)
	add("an image without its SBOM", "release", seal(releaseKey, "release", bytes.Replace(payload(nextRelease),
		[]byte(`,"sbom_sha256":"`+nextRelease.Images[0].SBOMSHA256+`"`), nil, 1)), errMalformed)
	releaseWith("a program twice", func(r *release) { r.Images[4] = r.Images[0] }, errMalformed)
	releaseWith("a program missing", func(r *release) { r.Images = r.Images[:4] }, errMalformed)
	releaseWith("an image by tag, not digest", func(r *release) { r.Images[1].Image = "ghcr.io/moitus-security/moitus-api:1.1.0" }, errMalformed)
	releaseWith("a migration numbered with a gap", func(r *release) {
		for i := range r.Migrations {
			if r.Migrations[i].Name == "0002_audit_more.sql" {
				r.Migrations[i].Name = "0003_audit_more.sql"
			}
		}
	}, errMalformed)
	releaseWith("a database moitus does not have", func(r *release) { r.Migrations[0].Database = "files" }, errMalformed)
	releaseWith("a key retired twice", func(r *release) { r.RetiredKeys = []string{"test-release-0", "test-release-0"} }, errMalformed)
	releaseWith("notes over 64 KiB", func(r *release) { r.Notes = longNotes + "." }, errMalformed)
	out = append(out, invalidCase{"a release signed by a key the installation retired", "release", []string{"test-release-0"},
		seal(oldReleaseKey, "release", payload(nextRelease)), errDoesNotOpen.Error()})
	selfRetiring := retiringRelease
	selfRetiring.RetiredKeys = []string{"test-release-0", "test-release-1"}
	add("a release signed by a key it retires", "release", seal(releaseKey, "release", payload(selfRetiring)), errDoesNotOpen)
	return out
}

// unpadded is a licence signed by the ECDSA key whose r has its top bit set, its DER r written
// without the 0x00 that keeps it positive: read as DER, r is negative. The licence's id is
// counted until the deterministic signature has such an r.
func unpadded() string {
	for i := 0; ; i++ {
		l := exampleLicence
		l.ID = fmt.Sprintf("lic_%020d", i)
		file := seal(p256LicenceKey, "licence", payload(l))
		var e envelope
		json.Unmarshal([]byte(file), &e)
		sig, _ := b64.DecodeString(e.Signature)
		r, s := derParts(sig)
		if r.BitLen() < 256 {
			continue
		}
		rb := r.Bytes()
		body := append(append([]byte{0x02, byte(len(rb))}, rb...), der(big.NewInt(1), s)[5:]...)
		e.Signature = b64.EncodeToString(append([]byte{0x30, byte(len(body))}, body...))
		return string(encode(e))
	}
}

// setUnusedBits gives a base64url value whose last character has its unused low bits set: the
// same bytes to a lax reader, refused by a strict one.
func setUnusedBits(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, s[len(s)-1])
	return s[:len(s)-1] + string(alphabet[last|1])
}

// plusL is an Ed25519 signature with L added to S: it verifies for a reader that does not check S
// below L.
func plusL(sig []byte) []byte {
	l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	le := func(b []byte) []byte { r := slices.Clone(b); slices.Reverse(r); return r }
	s := new(big.Int).SetBytes(le(sig[32:]))
	s.Add(s, l)
	out := make([]byte, 32)
	s.FillBytes(out)
	return append(slices.Clone(sig[:32]), le(out)...)
}

func withKind(k signedKey, kind string) signedKey { k.Kind = kind; return k }

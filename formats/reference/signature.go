package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"math/big"

	"filippo.io/edwards25519"
)

// The algorithms a key may carry (formats/README.md, "Signatures").
const (
	algEd25519 = "ed25519"
	algP256    = "ecdsa-p256-sha256"
)

// What a signature's check finds.
var (
	errAlgorithm = errors.New("a key of an algorithm this reader does not implement, or not of its form")
	errForm      = errors.New("a signature not of its key's algorithm's form")
	errCheck     = errors.New("a signature that does not check")
)

// testSigner is a test key of either algorithm, made from a label.
type testSigner struct {
	algorithm string
	ed        ed25519.PrivateKey
	ec        *ecdsa.PrivateKey
}

func newTestSigner(algorithm, label string) testSigner {
	switch algorithm {
	case algEd25519:
		return testSigner{algorithm: algorithm, ed: ed25519.NewKeyFromSeed(fixed(label, 32))}
	case algP256:
		k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), fixed(label, 32))
		if err != nil {
			panic(err)
		}
		return testSigner{algorithm: algorithm, ec: k}
	}
	panic("no such algorithm: " + algorithm)
}

func (s testSigner) public() []byte {
	if s.ed != nil {
		return s.ed.Public().(ed25519.PublicKey)
	}
	b, err := s.ec.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	return b
}

// sign signs m in the signer's algorithm's form. ECDSA signs as RFC 6979 says (no randomness, so
// the vectors are the same on every run), and gives n − s for an s above (n − 1) / 2.
func (s testSigner) sign(m []byte) []byte {
	if s.ed != nil {
		return ed25519.Sign(s.ed, m)
	}
	d := sha256.Sum256(m)
	sig, err := s.ec.Sign(nil, d[:], crypto.SHA256)
	if err != nil {
		panic(err)
	}
	r, sv := derParts(sig)
	if sv.Cmp(halfN) > 0 {
		sig = der(r, new(big.Int).Sub(elliptic.P256().Params().N, sv))
	}
	return sig
}

// halfN is (n − 1) / 2, the highest s an ECDSA P-256 signature carries.
var halfN = new(big.Int).Rsh(elliptic.P256().Params().N, 1)

func der(r, s *big.Int) []byte {
	b, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		panic(err)
	}
	return b
}

func derParts(sig []byte) (*big.Int, *big.Int) {
	var v struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sig, &v); err != nil {
		panic(err)
	}
	return v.R, v.S
}

// publicOK: a public key of an algorithm this reader implements, in that algorithm's form.
func publicOK(algorithm string, public []byte) bool {
	switch algorithm {
	case algEd25519:
		// crypto/ed25519 takes any encoding of any point: refuse a y at or above p (an encoding
		// read again differs) and a point of small order, which checks forged signatures.
		p, err := new(edwards25519.Point).SetBytes(public)
		return err == nil && bytes.Equal(p.Bytes(), public) &&
			new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 0
	case algP256:
		_, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), public)
		return err == nil
	}
	return false
}

// verify checks sig, of the bytes m, with a public key of algorithm, as formats/README.md's
// "Signatures" says.
func verify(algorithm string, public, m, sig []byte) error {
	if !publicOK(algorithm, public) {
		return errAlgorithm
	}
	switch algorithm {
	case algEd25519:
		if len(sig) != ed25519.SignatureSize {
			return errForm
		}
		// crypto/ed25519 verifies as RFC 8032, 5.1.7: S below L, and R compared as encoded.
		if !ed25519.Verify(public, m, sig) {
			return errCheck
		}
		return nil
	default:
		key, _ := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), public)
		var v struct{ R, S *big.Int }
		rest, err := asn1.Unmarshal(sig, &v)
		if err != nil || len(rest) != 0 || string(der(v.R, v.S)) != string(sig) {
			return errForm
		}
		d := sha256.Sum256(m)
		if v.S.Cmp(halfN) > 0 || !ecdsa.VerifyASN1(key, d[:], sig) {
			return errCheck
		}
		return nil
	}
}

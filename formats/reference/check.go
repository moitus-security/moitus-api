package main

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// The reference checker's refusals.
var (
	errSignature    = errors.New("the head's signature does not check")
	errChain        = errors.New("the chain does not check")
	errRollback     = errors.New("rolled back")
	errRestore      = errors.New("an audit.restored entry does not check")
	errHead         = errors.New("the head is not the chain's")
	errInstallation = errors.New("an installation entry does not check")
)

// checkExport checks an export as formats/audit.md's "Checking an export" says, steps 2 to 6,
// with one key already pinned: es are the export's entries from where it starts, head its signed
// head, and last the last head checked, or nil.
func checkExport(key *ecdsa.PublicKey, last *headJSON, es []Entry, head headJSON) error {
	b := headBytes(head.Region, head.Account, head.Organisation, head.Environment, head.Seq, unhex32(head.Hash), head.Restores, head.SignedAt, head.KeyID)
	sig, _ := hex.DecodeString(head.Signature)
	d := sha256.Sum256(b)
	if !ecdsa.VerifyASN1(key, d[:], sig) {
		return errSignature
	}
	start := head.Seq + 1
	if len(es) > 0 {
		start = es[0].Seq
	}
	hash, count := make([]byte, 32), uint64(0)
	switch {
	case last == nil:
		if start != 1 {
			return errChain
		}
	case last.Restores > head.Restores:
		return errRollback
	case last.Restores == head.Restores:
		if start != last.Seq+1 {
			return errRollback
		}
		hash, count = unhex32(last.Hash), last.Restores
	default:
		var e *Entry
		for i := range es {
			if r := es[i].Restored; r != nil && r.Restores == last.Restores+1 {
				e = &es[i]
			}
		}
		switch {
		case e == nil: // lost to a later restore: only the last head's count is checked
			if start != 1 {
				return errChain
			}
		case last.Seq <= e.Restored.RestoredSeq:
			if start != last.Seq+1 {
				return errChain
			}
			hash, count = unhex32(last.Hash), last.Restores
		default: // the last head was of entries since lost
			if last.Seq > e.Restored.SignedSeq || last.Seq == e.Restored.SignedSeq && last.Hash != e.Restored.SignedHash {
				return errRollback
			}
			if start != e.Restored.RestoredSeq+1 {
				return errChain
			}
			hash, count = unhex32(es[0].Prev), last.Restores
		}
	}
	hashes := map[uint64]string{start - 1: hex.EncodeToString(hash)}
	var previous uint64
	for i, e := range es {
		if e.Seq != start+uint64(i) || e.Prev != hex.EncodeToString(hash) {
			return errChain
		}
		hash = entryHash(e, hash)
		if e.Hash != hex.EncodeToString(hash) {
			return errChain
		}
		if (e.Type == "audit.restored") != (e.Restored != nil) {
			return errRestore
		}
		installationChain := e.Account == "" && e.Organisation == "" && e.Environment == ""
		if installationTypes[e.Type] != (e.Installation != nil) || e.Installation != nil && !installationChain {
			return errInstallation
		}
		if r := e.Restored; r != nil {
			if r.Restores <= count || r.CheckedSeq > r.RestoredSeq || r.RestoredSeq >= r.SignedSeq || r.RestoredSeq >= e.Seq ||
				r.RestoredSeq+1 < start || r.RestoredSeq < previous || hashes[r.RestoredSeq] != r.RestoredHash {
				return errRestore
			}
			count, previous = r.Restores, e.Seq
		}
		hashes[e.Seq] = e.Hash
	}
	if head.Seq != start-1+uint64(len(es)) || head.Hash != hex.EncodeToString(hash) || head.Restores != count {
		return errHead
	}
	return nil
}

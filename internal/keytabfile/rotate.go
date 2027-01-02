package keytabfile

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// PrincipalKeyStatus describes the highest usable AES key version and its
// timestamp for one principal in a keytab, without exposing any key bytes.
type PrincipalKeyStatus struct {
	KVNO      uint32
	Timestamp time.Time
	Found     bool
}

// KeyStatus inspects kt for usable AES entries matching realm and components
// (case-insensitive) and returns the highest KVNO and newest timestamp among
// entries at that KVNO. If all entries at the highest KVNO have an unset
// (zero/epoch) timestamp, it falls back to the newest non-zero timestamp across
// all matching usable entries.
func KeyStatus(kt *keytab.Keytab, realm string, components []string) PrincipalKeyStatus {
	if kt == nil || realm == "" || len(components) == 0 {
		return PrincipalKeyStatus{}
	}
	var status PrincipalKeyStatus
	var fallbackTS time.Time
	for _, entry := range kt.Entries {
		if !Matches(entry.Principal.Realm, entry.Principal.Components, realm, components) {
			continue
		}
		meta := EntryMetadata{
			Realm:      entry.Principal.Realm,
			Components: entry.Principal.Components,
			Enctype:    entry.Key.KeyType,
			KeyLength:  len(entry.Key.KeyValue),
		}
		if !UsableKey(meta) {
			continue
		}
		ts := normalizedKeytabTime(entry.Timestamp)
		if ts.After(fallbackTS) {
			fallbackTS = ts
		}
		if !status.Found || entry.KVNO > status.KVNO {
			status.Found = true
			status.KVNO = entry.KVNO
			status.Timestamp = ts
			continue
		}
		if entry.KVNO == status.KVNO && ts.After(status.Timestamp) {
			status.Timestamp = ts
		}
	}
	if status.Found && status.Timestamp.IsZero() && !fallbackTS.IsZero() {
		status.Timestamp = fallbackTS
	}
	return status
}

func normalizedKeytabTime(ts time.Time) time.Time {
	if ts.IsZero() || ts.Unix() <= 0 {
		return time.Time{}
	}
	return ts.UTC()
}

// MergeRotatedKeys builds a new version-2 keytab from existing (which may be
// nil), preserving all unrelated principals untouched, retaining up to
// retainPreviousKVNOs distinct prior KVNOs for each target principal, and
// appending newKeys at newKVNO with timestamp now.
//
// All key bytes and component slices are deep-copied so callers may safely
// erase existing and newKeys immediately after calling MergeRotatedKeys.
func MergeRotatedKeys(
	existing *keytab.Keytab,
	realm string,
	targets [][]string,
	newKVNO uint32,
	newKeys []types.EncryptionKey,
	now time.Time,
	retainPreviousKVNOs int,
) (*keytab.Keytab, error) {
	realm = strings.ToUpper(strings.TrimSpace(realm))
	if err := validateMergeInputs(realm, targets, newKVNO, newKeys, retainPreviousKVNOs); err != nil {
		return nil, err
	}
	dedupTargets := deduplicateTargets(targets)
	ts := now.UTC().Truncate(time.Second)
	if ts.Unix() <= 0 {
		ts = time.Now().UTC().Truncate(time.Second)
	}

	out := keytab.New()
	matchedByTarget, nameTypes := partitionExistingEntries(out, existing, realm, dedupTargets)

	for idx, components := range dedupTargets {
		appendRetainedEntries(out, matchedByTarget[idx], newKVNO, retainPreviousKVNOs)
		principal := keytab.Principal{
			Realm:      realm,
			Components: slices.Clone(components),
			NameType:   nameTypes[idx],
		}
		for _, key := range newKeys {
			if err := out.AddKey(principal, newKVNO, key, ts); err != nil {
				Erase(out)
				return nil, fmt.Errorf("add rotated keytab entry: %w", err)
			}
		}
	}
	return out, nil
}

func partitionExistingEntries(
	out *keytab.Keytab,
	existing *keytab.Keytab,
	realm string,
	dedupTargets [][]string,
) ([][]keytab.Entry, []int32) {
	matchedByTarget := make([][]keytab.Entry, len(dedupTargets))
	nameTypes := make([]int32, len(dedupTargets))
	for i := range nameTypes {
		nameTypes[i] = nametype.KRB_NT_PRINCIPAL
	}
	if existing == nil {
		return matchedByTarget, nameTypes
	}
	for _, entry := range existing.Entries {
		idx := matchTargetIndex(entry.Principal.Realm, entry.Principal.Components, realm, dedupTargets)
		if idx < 0 {
			appendClonedEntry(out, entry)
			continue
		}
		matchedByTarget[idx] = append(matchedByTarget[idx], entry)
		if entry.Principal.NameType != 0 {
			nameTypes[idx] = entry.Principal.NameType
		}
	}
	return matchedByTarget, nameTypes
}

func validateMergeInputs(
	realm string,
	targets [][]string,
	newKVNO uint32,
	newKeys []types.EncryptionKey,
	retainPreviousKVNOs int,
) error {
	if !validPrincipalToken(realm) {
		return errors.New("keytab merge requires a valid realm")
	}
	if len(targets) == 0 {
		return errors.New("keytab merge requires at least one target principal")
	}
	for _, components := range targets {
		if len(components) == 0 || slices.Contains(components, "") {
			return errors.New("keytab merge target principal has an empty component")
		}
	}
	if newKVNO == 0 {
		return errors.New("keytab merge requires a non-zero KVNO")
	}
	if len(newKeys) == 0 {
		return errors.New("keytab merge requires at least one derived AES key")
	}
	if retainPreviousKVNOs < 0 {
		return errors.New("keytab merge retainPreviousKVNOs must be non-negative")
	}
	for _, key := range newKeys {
		meta := EntryMetadata{Enctype: key.KeyType, KeyLength: len(key.KeyValue)}
		if !UsableKey(meta) {
			return fmt.Errorf("keytab merge rejects unsupported or malformed enctype %d (len %d)", key.KeyType, len(key.KeyValue))
		}
	}
	return nil
}

func deduplicateTargets(targets [][]string) [][]string {
	out := make([][]string, 0, len(targets))
	for _, candidate := range targets {
		dup := false
		for _, existing := range out {
			if slices.EqualFunc(existing, candidate, strings.EqualFold) {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, slices.Clone(candidate))
		}
	}
	return out
}

func matchTargetIndex(entryRealm string, entryComponents []string, realm string, targets [][]string) int {
	for idx, target := range targets {
		if Matches(entryRealm, entryComponents, realm, target) {
			return idx
		}
	}
	return -1
}

func appendRetainedEntries(out *keytab.Keytab, entries []keytab.Entry, newKVNO uint32, retainPreviousKVNOs int) {
	if retainPreviousKVNOs == 0 || len(entries) == 0 {
		return
	}
	priorKVNOs := make([]uint32, 0, len(entries))
	for _, entry := range entries {
		if entry.KVNO == newKVNO {
			continue
		}
		if !slices.Contains(priorKVNOs, entry.KVNO) {
			priorKVNOs = append(priorKVNOs, entry.KVNO)
		}
	}
	slices.SortFunc(priorKVNOs, func(a, b uint32) int {
		if a > b {
			return -1
		}
		if a < b {
			return 1
		}
		return 0
	})
	if len(priorKVNOs) > retainPreviousKVNOs {
		priorKVNOs = priorKVNOs[:retainPreviousKVNOs]
	}
	for _, entry := range entries {
		if !slices.Contains(priorKVNOs, entry.KVNO) {
			continue
		}
		appendClonedEntry(out, entry)
	}
}

func appendClonedEntry(out *keytab.Keytab, entry keytab.Entry) {
	principal := keytab.Principal{
		Realm:      entry.Principal.Realm,
		Components: slices.Clone(entry.Principal.Components),
		NameType:   entry.Principal.NameType,
	}
	key := types.EncryptionKey{
		KeyType:  entry.Key.KeyType,
		KeyValue: slices.Clone(entry.Key.KeyValue),
	}
	// Preserve existing entries verbatim (including non-AES entries belonging to
	// unrelated principals) without re-validating legacy enctypes on untouched
	// principals.
	out.Entries = append(out.Entries, keytab.Entry{
		Principal: principal,
		Timestamp: entry.Timestamp,
		Key:       key,
		KVNO:      entry.KVNO,
	})
}

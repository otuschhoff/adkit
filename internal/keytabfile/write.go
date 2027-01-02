package keytabfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/otuschhoff/gokrb5/v9/keytab"
)

const tempSuffixBytes = 12

// WriteAtomic marshals kt, verifies round-trip decoding and size bounds, and
// atomically publishes it as an owner-private regular file at path.
// All intermediate marshaled key material is zeroed before returning.
func WriteAtomic(path string, kt *keytab.Keytab) error {
	if err := validateWritePath(path); err != nil {
		return err
	}
	if kt == nil || len(kt.Entries) == 0 {
		return errors.New("write keytab requires a non-empty keytab")
	}
	body, err := kt.Marshal()
	if err != nil {
		return fmt.Errorf("marshal keytab for atomic write: %w", err)
	}
	defer clear(body)
	if len(body) == 0 || int64(len(body)) > MaxBytes {
		return errors.New("marshaled keytab exceeds bounded private file size")
	}
	verify := keytab.New()
	if err := verify.Unmarshal(body); err != nil {
		Erase(verify)
		return fmt.Errorf("verify marshaled keytab before publish: %w", err)
	}
	Erase(verify)
	return writePrivateAtomic(path, body)
}

func validateWritePath(path string) error {
	if strings.TrimSpace(path) == "" || strings.ContainsRune(path, 0) {
		return errors.New("keytab write path must be non-empty without NUL bytes")
	}
	if !filepath.IsAbs(path) {
		return errors.New("keytab write path must be absolute")
	}
	return nil
}

func randomTempPath(path string) (string, error) {
	var raw [tempSuffixBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate temporary keytab suffix: %w", err)
	}
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	return filepath.Join(dir, "."+base+".rotate."+hex.EncodeToString(raw[:])+".tmp"), nil
}

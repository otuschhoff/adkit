package keytabfile

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func testAESKeys(seed byte) []types.EncryptionKey {
	return []types.EncryptionKey{
		{KeyType: etypeid.AES256_CTS_HMAC_SHA1_96, KeyValue: bytes.Repeat([]byte{seed}, 32)},
		{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: bytes.Repeat([]byte{seed + 1}, 16)},
	}
}

func TestKeyStatusSelectsHighestKVNOAndNewestTimestamp(t *testing.T) {
	t.Parallel()
	t1 := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)

	kt := keytab.New()
	if err := kt.AddEntry("svc$", "EXAMPLE.TEST", []byte("old-secret-1"), t1, 2, etypeid.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatal(err)
	}
	if err := kt.AddEntry("SVC$", "example.test", []byte("new-secret-2"), t2, 5, etypeid.AES128_CTS_HMAC_SHA1_96); err != nil {
		t.Fatal(err)
	}
	if err := kt.AddEntry("SVC$", "EXAMPLE.TEST", []byte("new-secret-2"), t3, 5, etypeid.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatal(err)
	}
	// RC4 key at higher KVNO must be ignored because it is not a usable AES key.
	kt.Entries = append(kt.Entries, keytab.Entry{
		Principal: keytab.Principal{Realm: "EXAMPLE.TEST", Components: []string{"SVC$"}},
		Timestamp: t3.Add(time.Hour),
		KVNO:      9,
		Key:       types.EncryptionKey{KeyType: etypeid.RC4_HMAC, KeyValue: bytes.Repeat([]byte{7}, 16)},
	})

	status := KeyStatus(kt, "EXAMPLE.TEST", []string{"SVC$"})
	if !status.Found || status.KVNO != 5 || !status.Timestamp.Equal(t3) {
		t.Fatalf("KeyStatus = %+v, want Found=true KVNO=5 Timestamp=%v", status, t3)
	}

	if missing := KeyStatus(kt, "EXAMPLE.TEST", []string{"OTHER$"}); missing.Found {
		t.Fatalf("missing principal unexpectedly found: %+v", missing)
	}
	if nilStatus := KeyStatus(nil, "EXAMPLE.TEST", []string{"SVC$"}); nilStatus.Found {
		t.Fatalf("nil keytab unexpectedly found: %+v", nilStatus)
	}
}

func TestKeyStatusFallsBackWhenHighestKVNOHasZeroTimestamp(t *testing.T) {
	t.Parallel()
	t1 := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	kt := keytab.New()
	if err := kt.AddEntry("app", "EXAMPLE.TEST", []byte("secret-1"), t1, 1, etypeid.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatal(err)
	}
	if err := kt.AddEntry("app", "EXAMPLE.TEST", []byte("secret-2"), time.Unix(0, 0), 2, etypeid.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatal(err)
	}
	status := KeyStatus(kt, "EXAMPLE.TEST", []string{"app"})
	if !status.Found || status.KVNO != 2 || !status.Timestamp.Equal(t1) {
		t.Fatalf("KeyStatus fallback = %+v, want KVNO=2 Timestamp=%v", status, t1)
	}
}

func TestMergeRotatedKeysRetainsPreviousKVNOsAndPreservesUnrelatedPrincipals(t *testing.T) {
	t.Parallel()
	t1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	t4 := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)

	existing := keytab.New()
	for _, item := range []struct {
		princ string
		kvno  uint32
		ts    time.Time
		pw    string
	}{
		{"SVC$", 1, t1, "pw-v1"},
		{"SVC$", 2, t2, "pw-v2"},
		{"SVC$", 3, t3, "pw-v3"},
		{"HTTP/app.example.test", 2, t2, "pw-v2"},
		{"HTTP/app.example.test", 3, t3, "pw-v3"},
		{"UNRELATED$", 7, t1, "unrelated-secret"},
	} {
		if err := existing.AddEntry(item.princ, "EXAMPLE.TEST", []byte(item.pw), item.ts, item.kvno, etypeid.AES256_CTS_HMAC_SHA1_96); err != nil {
			t.Fatal(err)
		}
	}

	newKeys := testAESKeys(0x42)
	merged, err := MergeRotatedKeys(
		existing,
		"EXAMPLE.TEST",
		[][]string{{"SVC$"}, {"HTTP", "app.example.test"}, {"svc$"}}, // duplicate target ignored
		4,
		newKeys,
		t4,
		1, // retain only KVNO 3; prune KVNO 1 and 2
	)
	if err != nil {
		t.Fatalf("MergeRotatedKeys: %v", err)
	}
	defer Erase(merged)

	// Erase inputs immediately to verify deep-copy isolation.
	Erase(existing)
	for i := range newKeys {
		clear(newKeys[i].KeyValue)
	}

	// Unrelated principal must be untouched.
	if _, err := merged.GetEntry(keytab.Principal{Realm: "EXAMPLE.TEST", Components: []string{"UNRELATED$"}}, 7, etypeid.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatalf("unrelated principal lost: %v", err)
	}

	for _, target := range [][]string{{"SVC$"}, {"HTTP", "app.example.test"}} {
		p := keytab.Principal{Realm: "EXAMPLE.TEST", Components: target}
		// KVNO 4 has both AES256 and AES128 with exact derived key bytes.
		e256, err := merged.GetEntry(p, 4, etypeid.AES256_CTS_HMAC_SHA1_96)
		if err != nil || !bytes.Equal(e256.Key.KeyValue, bytes.Repeat([]byte{0x42}, 32)) || !e256.Timestamp.Equal(t4) {
			t.Fatalf("target %v kvno 4 aes256 mismatch: %+v err=%v", target, e256, err)
		}
		e128, err := merged.GetEntry(p, 4, etypeid.AES128_CTS_HMAC_SHA1_96)
		if err != nil || !bytes.Equal(e128.Key.KeyValue, bytes.Repeat([]byte{0x43}, 16)) {
			t.Fatalf("target %v kvno 4 aes128 mismatch: %+v err=%v", target, e128, err)
		}
		// KVNO 3 retained.
		if _, err := merged.GetEntry(p, 3, etypeid.AES256_CTS_HMAC_SHA1_96); err != nil {
			t.Fatalf("target %v kvno 3 was not retained: %v", target, err)
		}
		// KVNO 1 and 2 pruned.
		for _, pruned := range []uint32{1, 2} {
			if _, err := merged.GetEntry(p, pruned, etypeid.AES256_CTS_HMAC_SHA1_96); !errors.Is(err, keytab.ErrKVNONotFound) {
				t.Fatalf("target %v kvno %d should be pruned, got err=%v", target, pruned, err)
			}
		}
	}
}

func TestMergeRotatedKeysZeroRetainDropsAllPreviousKVNOs(t *testing.T) {
	t.Parallel()
	existing := keytab.New()
	if err := existing.AddEntry("SVC$", "EXAMPLE.TEST", []byte("old"), time.Now(), 3, etypeid.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatal(err)
	}
	merged, err := MergeRotatedKeys(existing, "EXAMPLE.TEST", [][]string{{"SVC$"}}, 4, testAESKeys(0x11), time.Now(), 0)
	if err != nil {
		t.Fatalf("MergeRotatedKeys: %v", err)
	}
	defer Erase(merged)
	if len(merged.Entries) != 2 {
		t.Fatalf("got %d entries, want 2 (AES256 + AES128 at KVNO 4 only)", len(merged.Entries))
	}
	if _, err := merged.GetEntry(keytab.Principal{Realm: "EXAMPLE.TEST", Components: []string{"SVC$"}}, 3, etypeid.AES256_CTS_HMAC_SHA1_96); !errors.Is(err, keytab.ErrKVNONotFound) {
		t.Fatalf("old KVNO 3 unexpectedly retained: %v", err)
	}
}

func TestMergeRotatedKeysValidationErrors(t *testing.T) {
	t.Parallel()
	validKeys := testAESKeys(0x21)
	now := time.Now()
	for _, tc := range []struct {
		name   string
		realm  string
		target [][]string
		kvno   uint32
		keys   []types.EncryptionKey
		retain int
	}{
		{"empty realm", "", [][]string{{"SVC$"}}, 1, validKeys, 1},
		{"no targets", "EXAMPLE.TEST", nil, 1, validKeys, 1},
		{"empty target component", "EXAMPLE.TEST", [][]string{{"SVC$", ""}}, 1, validKeys, 1},
		{"zero kvno", "EXAMPLE.TEST", [][]string{{"SVC$"}}, 0, validKeys, 1},
		{"no keys", "EXAMPLE.TEST", [][]string{{"SVC$"}}, 1, nil, 1},
		{"negative retain", "EXAMPLE.TEST", [][]string{{"SVC$"}}, 1, validKeys, -1},
		{"weak rc4 key", "EXAMPLE.TEST", [][]string{{"SVC$"}}, 1, []types.EncryptionKey{{KeyType: etypeid.RC4_HMAC, KeyValue: make([]byte, 16)}}, 1},
		{"bad aes256 length", "EXAMPLE.TEST", [][]string{{"SVC$"}}, 1, []types.EncryptionKey{{KeyType: etypeid.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 16)}}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if kt, err := MergeRotatedKeys(nil, tc.realm, tc.target, tc.kvno, tc.keys, now, tc.retain); err == nil || kt != nil {
				t.Fatalf("expected error for %s, got kt=%v err=%v", tc.name, kt, err)
			}
		})
	}
}

func TestWriteAtomicCreatesAndReplacesPrivateKeytab(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "service.keytab")

	kt1 := keytab.New()
	if err := kt1.AddEntry("SVC$", "EXAMPLE.TEST", []byte("initial-secret"), time.Unix(1_700_000_000, 0), 1, etypeid.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(path, kt1); err != nil {
		t.Fatalf("WriteAtomic initial: %v", err)
	}
	loaded1, err := Load(path)
	if err != nil {
		t.Fatalf("Load initial: %v", err)
	}
	defer Erase(loaded1)
	if status := KeyStatus(loaded1, "EXAMPLE.TEST", []string{"SVC$"}); !status.Found || status.KVNO != 1 {
		t.Fatalf("initial status = %+v", status)
	}

	kt2 := keytab.New()
	if addErr := kt2.AddEntry("SVC$", "EXAMPLE.TEST", []byte("rotated-secret"), time.Unix(1_700_001_000, 0), 2, etypeid.AES256_CTS_HMAC_SHA1_96); addErr != nil {
		t.Fatal(addErr)
	}
	if writeErr := WriteAtomic(path, kt2); writeErr != nil {
		t.Fatalf("WriteAtomic replacement: %v", writeErr)
	}
	loaded2, err := Load(path)
	if err != nil {
		t.Fatalf("Load replacement: %v", err)
	}
	defer Erase(loaded2)
	if status := KeyStatus(loaded2, "EXAMPLE.TEST", []string{"SVC$"}); !status.Found || status.KVNO != 2 {
		t.Fatalf("replacement status = %+v", status)
	}

	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("keytab mode = %o, want 0600", info.Mode().Perm())
		}
	}
	// Ensure no stray temp files remain in dir.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "service.keytab" {
		t.Fatalf("unexpected files in dir after WriteAtomic: %v", entries)
	}
}

func TestWriteAtomicRejectsInvalidInputsAndSymlink(t *testing.T) {
	t.Parallel()
	kt := keytab.New()
	if err := kt.AddEntry("SVC$", "EXAMPLE.TEST", []byte("secret"), time.Now(), 1, etypeid.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic("relative.keytab", kt); err == nil {
		t.Fatal("accepted relative path")
	}
	if err := WriteAtomic(filepath.Join(t.TempDir(), "empty.keytab"), keytab.New()); err == nil {
		t.Fatal("accepted empty keytab")
	}
	if err := WriteAtomic(filepath.Join(t.TempDir(), "nil.keytab"), nil); err == nil {
		t.Fatal("accepted nil keytab")
	}
	if runtime.GOOS == "windows" {
		return
	}
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.keytab")
	if err := os.WriteFile(realFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.keytab")
	if err := os.Symlink(realFile, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(link, kt); err == nil {
		t.Fatal("accepted symlink target")
	}
	worldReadable := filepath.Join(dir, "public.keytab")
	// #nosec G306 -- Intentional world-readable fixture to verify WriteAtomic rejects non-private targets.
	if err := os.WriteFile(worldReadable, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(worldReadable, kt); err == nil {
		t.Fatal("accepted world-readable target")
	}
}

func TestAcquireLockMutualExclusionAndCancellation(t *testing.T) {
	t.Parallel()
	keytabPath := filepath.Join(t.TempDir(), "service.keytab")

	unlock1, err := AcquireLock(t.Context(), keytabPath)
	if err != nil {
		t.Fatalf("AcquireLock 1: %v", err)
	}

	// Second acquisition must block and honor context deadline.
	waitCtx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
	defer cancel()
	if unlock2, err := AcquireLock(waitCtx, keytabPath); !errors.Is(err, context.DeadlineExceeded) {
		if unlock2 != nil {
			_ = unlock2()
		}
		t.Fatalf("AcquireLock while held = %v, want DeadlineExceeded", err)
	}

	// Releasing lock 1 must unblock a waiting acquirer.
	acquired := make(chan error, 1)
	go func() {
		u, lockErr := AcquireLock(t.Context(), keytabPath)
		if lockErr == nil {
			lockErr = u()
		}
		acquired <- lockErr
	}()
	time.Sleep(15 * time.Millisecond)
	if err := unlock1(); err != nil {
		t.Fatalf("unlock1: %v", err)
	}
	// Idempotent double unlock must not fail.
	if err := unlock1(); err != nil {
		t.Fatalf("double unlock1: %v", err)
	}
	if err := <-acquired; err != nil {
		t.Fatalf("second acquirer failed: %v", err)
	}
}

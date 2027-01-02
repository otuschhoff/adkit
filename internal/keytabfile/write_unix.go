//go:build !windows

package keytabfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

const privateKeytabMode = 0o600

func writePrivateAtomic(path string, data []byte) error {
	if err := checkExistingTargetUnix(path); err != nil {
		return err
	}
	tmpPath, err := randomTempPath(path)
	if err != nil {
		return err
	}
	// #nosec G304 -- Caller-selected private keytab sibling temp file created exclusively with O_NOFOLLOW and 0600.
	file, err := os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, privateKeytabMode)
	if err != nil {
		return fmt.Errorf("create temporary keytab file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := verifyPrivateTempFileUnix(file); err != nil {
		_ = file.Close()
		return err
	}
	if err := writeAndSyncFile(file, data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close temporary keytab file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("atomically replace keytab file: %w", err)
	}
	cleanup = false
	syncParentDirUnix(filepath.Dir(path))
	return nil
}

func checkExistingTargetUnix(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect target keytab path: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("target keytab path must be a regular file, not a symlink or directory")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	uid := uint32(os.Geteuid()) // #nosec G115 -- Preserve unsigned uid_t bit pattern.
	if !ok || stat.Uid != uid || info.Mode().Perm()&0o077 != 0 || stat.Nlink != 1 {
		return errors.New("target keytab path must be an owned private regular file")
	}
	return nil
}

func verifyPrivateTempFileUnix(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat temporary keytab file: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	uid := uint32(os.Geteuid()) // #nosec G115 -- Preserve unsigned uid_t bit pattern.
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || !ok || stat.Uid != uid || stat.Nlink != 1 {
		return errors.New("temporary keytab file does not satisfy private file policy")
	}
	return nil
}

func writeAndSyncFile(file *os.File, data []byte) error {
	written := 0
	for written < len(data) {
		n, err := file.Write(data[written:])
		if err != nil {
			return fmt.Errorf("write temporary keytab file: %w", err)
		}
		if n <= 0 {
			return errors.New("short write to temporary keytab file")
		}
		written += n
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync temporary keytab file: %w", err)
	}
	return nil
}

func syncParentDirUnix(dir string) {
	// #nosec G304 -- Parent directory of caller-selected absolute keytab path.
	df, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	_ = df.Sync()
	_ = df.Close()
}

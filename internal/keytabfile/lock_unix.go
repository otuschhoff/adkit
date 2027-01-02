//go:build !windows

package keytabfile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	lockPollInitial = 5 * time.Millisecond
	lockPollMax     = 50 * time.Millisecond
	lockFileSuffix  = ".lock"
)

// AcquireLock acquires an exclusive advisory lock on a private sibling lock
// file (<keytabPath>.lock) to serialize keytab rotations across both goroutines
// and OS processes (including atomic rename replacement of keytabPath).
//
// The lock file is deliberately not unlinked on unlock because unlinking a
// POSIX flock target creates a second inode and breaks cross-process mutual
// exclusion.
func AcquireLock(ctx context.Context, keytabPath string) (func() error, error) {
	if ctx == nil {
		return nil, errors.New("keytab lock requires a non-nil context")
	}
	if err := validateWritePath(keytabPath); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start keytab lock acquisition: %w", err)
	}
	lockPath := filepath.Clean(keytabPath) + lockFileSuffix
	// #nosec G304 -- Sibling lock file for caller-selected absolute private keytab path; O_NOFOLLOW prevents symlink attacks.
	file, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, privateKeytabMode)
	if err != nil {
		return nil, fmt.Errorf("open keytab rotation lock file: %w", err)
	}
	if err := verifyLockFileUnix(file); err != nil {
		_ = file.Close()
		return nil, err
	}
	if err := waitFlockExclusive(ctx, int(file.Fd())); err != nil {
		_ = file.Close()
		return nil, err
	}
	var once sync.Once
	unlock := func() error {
		var closeErr error
		once.Do(func() {
			unlockErr := unix.Flock(int(file.Fd()), unix.LOCK_UN)
			closeErr = errors.Join(unlockErr, file.Close())
		})
		return closeErr
	}
	return unlock, nil
}

func verifyLockFileUnix(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat keytab rotation lock file: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	uid := uint32(os.Geteuid()) // #nosec G115 -- Preserve unsigned uid_t bit pattern.
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || !ok || stat.Uid != uid || stat.Nlink != 1 {
		return errors.New("keytab rotation lock file must be an owned private regular file")
	}
	return nil
}

func waitFlockExclusive(ctx context.Context, fd int) error {
	delay := lockPollInitial
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return fmt.Errorf("lock keytab rotation file: %w", err)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("wait for keytab rotation lock: %w", ctx.Err())
		case <-timer.C:
		}
		delay = min(delay*2, lockPollMax)
	}
}

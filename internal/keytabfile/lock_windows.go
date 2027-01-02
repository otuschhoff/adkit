//go:build windows

package keytabfile

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

const (
	lockPollInitial = 5 * time.Millisecond
	lockPollMax     = 50 * time.Millisecond
	lockFileSuffix  = ".lock"
)

// AcquireLock acquires an exclusive advisory lock on a private sibling lock
// file (<keytabPath>.lock) to serialize keytab rotations across both goroutines
// and OS processes on Windows.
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
	if err := validateWindowsWritePath(lockPath); err != nil {
		return nil, err
	}
	sa, err := ownerPrivateSecurityAttributes()
	if err != nil {
		return nil, err
	}
	lockPtr, err := windows.UTF16PtrFromString(lockPath)
	if err != nil {
		return nil, fmt.Errorf("encode keytab lock path: %w", err)
	}
	handle, err := windows.CreateFile(
		lockPtr,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		sa,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("open keytab rotation lock file: %w", err)
	}
	if err := waitLockFileEx(ctx, handle); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	var once sync.Once
	unlock := func() error {
		var closeErr error
		once.Do(func() {
			var ov windows.Overlapped
			unlockErr := windows.UnlockFileEx(handle, 0, 1, 0, &ov)
			closeErr = errors.Join(unlockErr, windows.CloseHandle(handle))
		})
		return closeErr
	}
	return unlock, nil
}

func waitLockFileEx(ctx context.Context, handle windows.Handle) error {
	delay := lockPollInitial
	for {
		var ov windows.Overlapped
		err := windows.LockFileEx(handle, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov)
		if err == nil {
			return nil
		}
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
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

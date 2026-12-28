package common

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
)

const lockRetryInterval = 100 * time.Millisecond

// WithFileLock runs fn while holding an exclusive lock on lockPath. It is not reentrant.
func WithFileLock(lockPath string, timeout time.Duration, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return fmt.Errorf("couldn't create the directory of %s: %w", lockPath, err)
	}
	fileLock := flock.New(lockPath)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	_, err := fileLock.TryLockContext(ctx, lockRetryInterval)
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("couldn't lock %s within %s, another otc-auth process may be using it", lockPath, timeout)
	}
	if err != nil {
		return fmt.Errorf("couldn't lock %s: %w", lockPath, err)
	}
	defer func() { _ = fileLock.Unlock() }()

	return fn()
}

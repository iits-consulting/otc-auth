package tokenstore

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"otc-auth/common"
)

// LockTimeout leaves room for two keychain calls and one call to the identity provider under the lock.
const LockTimeout = 15 * time.Second

// WithLock runs fn while holding a lock that all otc-auth processes of this user share.
// A stored refresh token belongs to a domain, whichever config directory is in use, and identity
// providers that rotate refresh tokens accept each one only once.
func WithLock(fn func() error) error {
	// No fallback to the temporary directory: other users could plant or hold a lock file there.
	dir, err := os.UserCacheDir()
	if err != nil {
		return fmt.Errorf("no place for the refresh token lock: %w", err)
	}
	return common.WithFileLock(filepath.Join(dir, service, "tokenstore.lock"), LockTimeout, fn)
}

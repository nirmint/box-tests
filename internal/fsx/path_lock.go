package fsx

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// WithUserPathLock serializes publication to a resolved path across local
// processes of this user. The 256 lock files are shared by all paths, and none
// is ever deleted: deleting a lock file races with a process waiting on it, and
// the bounded set keeps the folder small (F94, Q70).
func WithUserPathLock(path string, fn func() error) error {
	dir, err := pathLockDir()
	if err != nil {
		return err
	}
	return WithLock(filepath.Join(dir, pathLockName(path)), fn)
}

// TryUserProcessSlot reserves a numbered process slot across agents running as
// this user, even when their agent state folders differ.
func TryUserProcessSlot(name string) (func(), error) {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return nil, errors.New("invalid process slot")
	}
	dir, err := pathLockDir()
	if err != nil {
		return nil, err
	}
	return TryLock(filepath.Join(dir, "process-"+name+".lock"))
}

// pathLockDir is the user's lock folder, except in a test binary: tests never
// write lock files into the user's real cache (F94, Q70). They share one private
// folder in the system temp folder, made and checked like the real one.
func pathLockDir() (string, error) {
	if testing.Testing() {
		return testPathLockDir()
	}
	return userPathLockDir()
}

func testPathLockDir() (string, error) {
	name := "harness-core-test-locks"
	if uid := os.Geteuid(); uid >= 0 {
		name += "-" + strconv.Itoa(uid)
	}
	return privateLockDir(filepath.Join(os.TempDir(), name))
}

func pathLockName(path string) string {
	// On case-sensitive filesystems this may serialize two separate names.
	// On case-insensitive filesystems it keeps case variants under one lock.
	key := sha256.Sum256([]byte(strings.ToLower(path)))
	return hex.EncodeToString(key[:1])
}

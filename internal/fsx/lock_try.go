package fsx

import (
	"errors"
	"os"
	"path/filepath"
)

// ErrLocked means that another holder owns the requested lock.
var ErrLocked = errors.New("file is locked")

// TryLock acquires an exclusive OS lock without waiting. The caller releases it with the returned function.
// The file stays in place so overlapping callers always lock the same file. Process exit releases the lock.
func TryLock(path string) (release func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), DirPerm); err != nil {
		return nil, err
	}
	return tryLockFile(path, true)
}

// TryLockExisting takes the same lock as TryLock without creating the file or
// its parents. A missing file returns an error matching os.ErrNotExist.
func TryLockExisting(path string) (release func(), err error) {
	return tryLockFile(path, false)
}

//go:build !windows

package fsx

// Q70 F94 and F143 (HD-273, HD-334): the path lock folder was /tmp/.harness-core-path-locks-UID, where another
// account can make it first, a PrivateTmp service sees a different /tmp, and a tmp cleaner can empty it. It is now
// one private folder per user outside /tmp, with a plain fallback order and a plain error at the end of it.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLockFolderWhenHomeIsMissing(t *testing.T) {
	home := t.TempDir()
	oldHome := accountHome
	t.Cleanup(func() { accountHome = oldHome })
	accountHome = func() (string, error) { return home, nil }

	// No HOME and no XDG_CACHE_HOME (a service started without them): the account's own home folder.
	t.Setenv("HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	want := filepath.Join(home, ".cache", "harness-core", "locks")
	dir, err := userPathLockDir()
	if err != nil {
		t.Fatalf("no HOME and no XDG_CACHE_HOME: %v", err)
	}
	if dir != want {
		t.Fatalf("lock folder %q, want the account's home cache %q (never the shared /tmp)", dir, want)
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode().Perm() != DirPerm {
		t.Fatalf("lock folder not made private: %v %v", info, err)
	}

	// Relative values are not folders (XDG rule): they are skipped, not used from the working folder.
	t.Setenv("HOME", "relative-home")
	t.Setenv("XDG_CACHE_HOME", "relative-cache")
	if dir, err := userPathLockDir(); err != nil || dir != want {
		t.Fatalf("relative HOME and XDG_CACHE_HOME: %q %v, want %q", dir, err, want)
	}

	// The order: XDG_CACHE_HOME, then HOME/.cache, then the account's home.
	xdg, h := t.TempDir(), t.TempDir()
	t.Setenv("XDG_CACHE_HOME", xdg)
	t.Setenv("HOME", h)
	if dir, err := userPathLockDir(); err != nil || dir != filepath.Join(xdg, "harness-core", "locks") {
		t.Fatalf("XDG_CACHE_HOME set: %q %v", dir, err)
	}
	t.Setenv("XDG_CACHE_HOME", "")
	if dir, err := userPathLockDir(); err != nil || dir != filepath.Join(h, ".cache", "harness-core", "locks") {
		t.Fatalf("HOME set: %q %v", dir, err)
	}

	// Nothing left: a plain error that says what to set, never a silent fallback to the shared /tmp.
	t.Setenv("HOME", "")
	accountHome = func() (string, error) { return "", errors.New("no such account") }
	dir, err = userPathLockDir()
	if err == nil {
		t.Fatalf("no home anywhere gave the lock folder %q", dir)
	}
	if msg := err.Error(); !strings.Contains(msg, "HOME") || !strings.Contains(msg, "XDG_CACHE_HOME") || !strings.Contains(msg, "not written") {
		t.Fatalf("not a plain message: %q", msg)
	}

	// A home the account cannot write: a plain error too.
	locked := t.TempDir()
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	t.Setenv("HOME", locked)
	if dir, err := userPathLockDir(); err == nil {
		if os.Geteuid() != 0 {
			t.Fatalf("an unwritable home gave the lock folder %q", dir)
		}
	} else if !strings.Contains(err.Error(), "not written") {
		t.Fatalf("not a plain message: %q", err)
	}
}

func TestLockFolderRefusesUnsafeFolder(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	dir := filepath.Join(cache, "harness-core", "locks")
	got, err := userPathLockDir()
	if err != nil || got != dir {
		t.Fatalf("fresh lock folder: %q %v, want %q", got, err, dir)
	}

	// Wrong mode: refused with a plain error, and not quietly opened up or tightened.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = userPathLockDir()
	if err == nil || !strings.Contains(err.Error(), "0700") || !strings.Contains(err.Error(), dir) {
		t.Fatalf("a 0755 lock folder: %v", err)
	}
	if info, _ := os.Lstat(dir); info.Mode().Perm() != 0o755 {
		t.Fatalf("the refused folder was changed to %v", info.Mode().Perm())
	}
	if err := os.Chmod(dir, DirPerm); err != nil {
		t.Fatal(err)
	}

	// Another owner (faked: the tests run without root): refused.
	oldOwner := lockDirOwner
	t.Cleanup(func() { lockDirOwner = oldOwner })
	lockDirOwner = func(os.FileInfo) (int, bool) { return os.Geteuid() + 1, true }
	if _, err := userPathLockDir(); err == nil || !strings.Contains(err.Error(), "another account") {
		t.Fatalf("a lock folder of another account: %v", err)
	}
	lockDirOwner = func(os.FileInfo) (int, bool) { return 0, false }
	if _, err := userPathLockDir(); err == nil {
		t.Fatal("a lock folder with an unknown owner was used")
	}
	lockDirOwner = oldOwner

	// A link or a file in its place: refused, the link is not followed.
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), dir); err != nil {
		t.Fatal(err)
	}
	if _, err := userPathLockDir(); err == nil || !strings.Contains(err.Error(), "not a plain folder") {
		t.Fatalf("a link in place of the lock folder: %v", err)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, FilePerm); err != nil {
		t.Fatal(err)
	}
	if _, err := userPathLockDir(); err == nil || !strings.Contains(err.Error(), "not a plain folder") {
		t.Fatalf("a file in place of the lock folder: %v", err)
	}
}

func TestTestsUseATempLockFolder(t *testing.T) {
	cache, home := t.TempDir(), t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", home)
	target := filepath.Join(t.TempDir(), "notes.txt")
	ran := false
	if err := WithUserPathLock(target, func() error { ran = true; return nil }); err != nil || !ran {
		t.Fatalf("locked write in a test: ran=%v err=%v", ran, err)
	}
	dir, err := pathLockDir()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(dir, os.TempDir()+string(filepath.Separator)) {
		t.Fatalf("test lock folder %q is not in the temp folder %q", dir, os.TempDir())
	}
	for _, real := range []string{cache, home} {
		if entries, _ := os.ReadDir(real); len(entries) != 0 {
			t.Fatalf("a test wrote into the user's folders: %s has %d entries", real, len(entries))
		}
	}
	// The lock file stays: it is reused, never deleted (deleting races with a waiting process).
	lock := filepath.Join(dir, pathLockName(target)+".lock")
	before, err := os.Stat(lock)
	if err != nil {
		t.Fatalf("lock file %s was removed: %v", lock, err)
	}
	if err := WithUserPathLock(target, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if after, err := os.Stat(lock); err != nil || !os.SameFile(before, after) {
		t.Fatalf("lock file %s was replaced or removed: %v", lock, err)
	}
	// The test folder is checked like the real one: another owner is refused.
	oldOwner := lockDirOwner
	t.Cleanup(func() { lockDirOwner = oldOwner })
	lockDirOwner = func(os.FileInfo) (int, bool) { return os.Geteuid() + 1, true }
	if err := WithUserPathLock(target, func() error { t.Fatal("ran without a private lock folder"); return nil }); err == nil {
		t.Fatal("a test lock folder of another account was used")
	}
}

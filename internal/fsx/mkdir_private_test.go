package fsx

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The folders of the harness are for their owner alone, whoever made them and with whatever mode.
func TestMkdirPrivateRepairsTheMode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "b")
	mode := func() os.FileMode {
		t.Helper()
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode()
	}
	if err := MkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		return // a mode says nothing there
	}
	if got := mode(); got != os.ModeDir|DirPerm {
		t.Fatalf("new folder: %v", got)
	}
	for _, wrong := range []os.FileMode{0o755, 0o701, 0o500} {
		if err := os.Chmod(dir, wrong); err != nil {
			t.Fatal(err)
		}
		if err := MkdirPrivate(dir); err != nil {
			t.Fatal(err)
		}
		if got := mode(); got != os.ModeDir|DirPerm {
			t.Errorf("a folder with the mode %v has the mode %v", wrong, got)
		}
	}
}

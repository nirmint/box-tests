package fsx

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestResolveWalksLinksBeforeDotDot(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "root")
	target := filepath.Join(base, "target")
	for _, dir := range []string{root, filepath.Join(target, "child")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	existing := filepath.Join(target, "note.txt")
	if err := os.WriteFile(existing, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(filepath.Join(target, "child"), link); err != nil {
		t.Fatal(err)
	}
	homeEnv := "HOME"
	if runtime.GOOS == "windows" {
		homeEnv = "USERPROFILE"
	}
	t.Setenv(homeEnv, root)
	sep := string(filepath.Separator)
	missing := filepath.Join(target, "new", "note.txt")
	for _, tc := range []struct{ name, path, want string }{
		{"parent", link + sep + "..", target},
		{"existing file", link + sep + ".." + sep + "note.txt", existing},
		{"missing tail through link", link + sep + ".." + sep + "new" + sep + "note.txt", missing},
		{"home path", "~/link/../note.txt", existing},
		{"plain file", existing, existing},
		{"plain missing tail", missing, missing},
		{"missing component canceled", root + sep + "missing" + sep + ".." + sep + "link" + sep + ".." + sep + "note.txt", existing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Resolve(tc.path)
			if err != nil || got != tc.want {
				t.Fatalf("Resolve(%q) = %q, %v; want %q", tc.path, got, err, tc.want)
			}
		})
	}
}

func TestResolveFollowsDanglingLinkTarget(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	target := filepath.Join("missing", "folder")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	got, err := Resolve(filepath.Join(link, "note.txt"))
	if want := filepath.Join(root, target, "note.txt"); err != nil || got != want {
		t.Fatalf("Resolve through dangling link = %q, %v; want %q", got, err, want)
	}
}

func TestResolveFailsClosedOnLookupErrors(t *testing.T) {
	t.Run("permission denied", func(t *testing.T) {
		if os.Geteuid() <= 0 {
			t.Skip("requires an unprivileged Unix user")
		}
		dir := t.TempDir()
		child := filepath.Join(dir, "note.txt")
		if err := os.WriteFile(child, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Error(err)
			}
		})
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		if got, err := Resolve(child); got != "" || !errors.Is(err, os.ErrPermission) {
			t.Fatalf("Resolve returned %q, %v; want permission error", got, err)
		}
	})
	t.Run("link loop", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "loop")
		if err := os.Symlink("loop", link); err != nil {
			t.Fatal(err)
		}
		if got, err := Resolve(link); got != "" || err == nil {
			t.Fatalf("Resolve returned %q, %v; want link error", got, err)
		}
	})
	t.Run("file as parent", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, child := range []string{"note.txt", ".."} {
			if got, err := Resolve(f + string(filepath.Separator) + child); got != "" || err == nil {
				t.Fatalf("Resolve with %q after a file returned %q, %v; want lookup error", child, got, err)
			}
		}
	})
}

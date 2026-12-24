package fsx

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestReadSmallState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "small.json")
	if _, err := ReadSmallState(path, 100); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("no file gives %v, want fs.ErrNotExist", err)
	}
	if err := WriteFileAtomic(path, []byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadSmallState(path, 3); err != nil || string(b) != "{}\n" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := ReadSmallState(path, 2); err == nil {
		t.Error("a file over the limit was read")
	}
	if _, err := ReadSmallState(dir, 1<<20); err == nil {
		t.Error("a folder was read")
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Logf("no link test here: %v", err)
	} else if _, err := ReadSmallState(link, 100); err == nil {
		t.Error("a link was followed")
	}
}

// A reader beside a writer gets the old or the new text, never an error and never a half file.
func TestReadSmallStateWhileItIsReplaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "small.json")
	texts := []string{strings.Repeat("a", 700), strings.Repeat("b", 90)}
	if err := WriteFileAtomic(path, []byte(texts[0])); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				_ = WriteFileAtomic(path, []byte(texts[i%2])) // on Windows it can fail while the file is open: then the old one stays
			}
		}
	}()
	for range 400 {
		b, err := ReadSmallState(path, 1000)
		if err != nil {
			t.Errorf("a file that is being replaced gave: %v", err)
			break
		}
		if s := string(b); s != texts[0] && s != texts[1] {
			t.Errorf("half a file: %d bytes", len(b))
			break
		}
	}
	close(stop)
	wg.Wait()
}

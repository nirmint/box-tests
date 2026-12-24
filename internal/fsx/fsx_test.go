package fsx

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

func TestReadLinesKeepsDrainingAfterLongLine(t *testing.T) {
	in := "a\n" + strings.Repeat("x", 300000) + "\nb\nc"
	var got []string
	long := 0
	ReadLines(strings.NewReader(in), 1000, func(l []byte, err error) {
		if err != nil {
			long++
			return
		}
		got = append(got, string(l))
	})
	if long != 1 || strings.Join(got, ",") != "a,b,c" {
		t.Fatalf("got %v long=%d", got, long)
	}
}

func TestClipAndHeadTailAreUTF8Safe(t *testing.T) {
	s := strings.Repeat("é€", 500)
	for _, n := range []int{5, 17, 100, 333} {
		if c := Clip(s, n); !utf8.ValidString(c) || len(c) > n {
			t.Fatalf("Clip(%d) invalid or long: %d", n, len(c))
		}
		if c := HeadTail(s, n); !utf8.ValidString(c) || len(c) > n {
			t.Fatalf("HeadTail(%d) invalid or long: %d", n, len(c))
		}
	}
}

func TestAppendJSONLConcurrentAndPrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.jsonl")
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, _, err := AppendJSONL(p, map[string]any{"i": i, "pad": strings.Repeat("p", 2000)}); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	b, _ := os.ReadFile(p)
	if n := strings.Count(string(b), "\n"); n != 50 {
		t.Fatalf("lines = %d", n)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != FilePerm {
		t.Fatalf("perm %v", st.Mode().Perm())
	}
}

func TestResolveAndWithin(t *testing.T) {
	d := t.TempDir()
	real := filepath.Join(d, "real")
	os.Mkdir(real, 0o700)
	link := filepath.Join(d, "link")
	os.Symlink(real, link)
	r, _ := Resolve(filepath.Join(link, "new", "file.txt"))
	realR, _ := filepath.EvalSymlinks(real)
	if !Within(r, realR) {
		t.Fatalf("%s not within %s", r, realR)
	}
	if Within("/a/bc", "/a/b") || !Within("/a/b/c", "/a/b") {
		t.Fatal("Within wrong")
	}
}

package fsx

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"nirmint/internal/memtest"
)

// pieces gives out its text in pieces of n bytes, as a pipe can.
type pieces struct {
	text []byte
	n    int
}

func (p *pieces) Read(to []byte) (int, error) {
	if len(p.text) == 0 {
		return 0, io.EOF
	}
	n := copy(to[:min(len(to), p.n)], p.text)
	p.text = p.text[n:]
	return n, nil
}

// Every line comes out once and whole, however the bytes arrive. A line that is too long is reported, not cut, and
// the next one is read as if nothing had happened.
func FuzzReadLines(f *testing.F) {
	f.Add([]byte("one\ntwo\r\n\nlast"), 5, 1)
	f.Add([]byte("exactly\nexactly8\n1234567\r\nexactly8"), 7, 3)
	f.Add([]byte("a\r\r\n\r\n\n"), 2, 2)
	f.Add([]byte(strings.Repeat("x", 100)+"\nafter it\n"), 8, 7)
	f.Add([]byte(strings.Repeat("x", 100)), 8, 7)
	f.Fuzz(func(t *testing.T, text []byte, max, step int) {
		max, step = max&0x3ff, step&0xff+1
		var want []string
		for rest := text; len(rest) > 0; {
			line, tail, ended := bytes.Cut(rest, []byte("\n"))
			rest = tail
			size := len(line)
			if ended {
				size++
			}
			if size > max+1 {
				want = append(want, "too long")
			} else {
				want = append(want, "="+strings.TrimRight(string(line), "\r"))
			}
		}
		var got []string
		err := ReadLines(&pieces{text, step}, max, func(line []byte, err error) {
			if errors.Is(err, ErrLineTooLong) {
				got = append(got, "too long")
			} else {
				got = append(got, "="+string(line))
			}
		})
		if err != nil || strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("got  %q, %v\nwant %q", got, err, want)
		}
	})
}

// A line without an end costs no more than the limit.
func TestEndlessLineTakesLittleMemory(t *testing.T) {
	lines := 0
	cost := memtest.Allocated(func() {
		long := io.LimitReader(repeat('x'), 64<<20)
		err := ReadLines(io.MultiReader(long, strings.NewReader("\nnext\n")), 1<<20, func(line []byte, err error) {
			lines++
			if (lines == 1) != errors.Is(err, ErrLineTooLong) || lines == 2 && string(line) != "next" {
				t.Errorf("line %d: %q, %v", lines, line, err)
			}
		})
		if err != nil || lines != 2 {
			t.Errorf("%d lines, %v", lines, err)
		}
	})
	if cost > 12<<20 {
		t.Errorf("64 MiB without a line end allocated %d MiB for a limit of 1 MiB", cost>>20)
	}
}

type repeat byte

func (r repeat) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}

// A cut text is never longer than asked, never ends in half a letter, and keeps what it shows.
func FuzzCutText(f *testing.F) {
	f.Add("hello world", 5)
	f.Add(strings.Repeat("é", 60), 41)
	f.Add(strings.Repeat("a\u20ac", 100)+"end", 120)
	f.Add("\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80", 15)
	f.Add("x", -1)
	f.Fuzz(func(t *testing.T, s string, max int) {
		if max < 0 && s != "" {
			max = -(max + 1)
		}
		max &= 0xfff
		for name, short := range map[string]string{"Clip": Clip(s, max), "HeadTail": HeadTail(s, max)} {
			switch {
			case len(s) <= max && short != s:
				t.Fatalf("%s changed a text that fits: %q", name, short)
			case len(short) > max:
				t.Fatalf("%s gave %d bytes for %d: %q", name, len(short), max, short)
			case utf8.ValidString(s) && !utf8.ValidString(short):
				t.Fatalf("%s cut a letter: %q", name, short)
			}
			head, tail := short, ""
			if name == "Clip" {
				head = strings.TrimSuffix(short, " …[clipped]")
			} else if i := strings.Index(short, "\n…["); i >= 0 && len(s) > max {
				if j := strings.Index(short[i:], "]…\n"); j >= 0 {
					head, tail = short[:i], short[i+j+len("]…\n"):]
				}
			}
			if !strings.HasPrefix(s, head) || !strings.HasSuffix(s, tail) {
				t.Fatalf("%s shows %q, which is not in %q", name, short, s)
			}
		}
	})
}

// Whatever path is asked for, a path that counts as inside the folder leads to a place inside it. The folder holds
// links that lead out, links in circles and links to nothing.
func FuzzPathStaysInside(f *testing.F) {
	base, err := filepath.EvalSymlinks(f.TempDir())
	if err != nil {
		f.Fatal(err)
	}
	root, outside := filepath.Join(base, "root"), filepath.Join(base, "root-outside")
	for _, dir := range []string{filepath.Join(root, "a", "b"), outside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			f.Fatal(err)
		}
	}
	for link, target := range map[string]string{"out": outside, "up": "..", "a/top": "../..", "loop": "loop", "nothing": filepath.Join(outside, "new"),
		"in": "a", "a/in": "b"} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			f.Skipf("this system lets a test make no links: %v", err)
		}
	}
	for _, p := range []string{"a/b/c", "../root-outside/x", "out/x", "nothing", "nothing/../x", "up/root/a", "a/top/x", "loop/x", "in/in/../../../x", "a/../../root/a",
		"a//b/./x", "/etc/passwd", "a\x00b", "~/x", "a/in/../../up"} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, p string) {
		path := filepath.FromSlash(p)
		if !filepath.IsAbs(path) {
			path = root + string(filepath.Separator) + path
		}
		real, err := Resolve(path)
		if err != nil {
			return
		}
		if !filepath.IsAbs(real) || real != filepath.Clean(real) {
			t.Fatalf("%q resolved to %q", p, real)
		}
		if again, err := Resolve(real); err != nil || again != real {
			t.Fatalf("%q resolved to %q, and that to %q, %v", p, real, again, err)
		}
		inside := real == root || strings.HasPrefix(real, root+string(filepath.Separator))
		if Within(real, root) != inside {
			t.Fatalf("%q resolved to %q: inside is %v", p, real, !inside)
		}
		if !inside || strings.ContainsRune(p, 0) {
			return
		}
		// What the system itself opens under that name is inside, too.
		if there, err := filepath.EvalSymlinks(path); err == nil && !Within(there, root) {
			t.Fatalf("%q counts as inside, but leads to %q", p, there)
		}
	})
}

// Package fsx holds the small file helpers every other package uses: private permissions, atomic writes,
// locked JSONL appends, a bounded line reader that never stops draining, and UTF-8-safe clipping.
package fsx

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"nirmint/internal/redact"
)

const (
	DirPerm  os.FileMode = 0o700
	FilePerm os.FileMode = 0o600
)

// MkdirPrivate creates dir (and parents) and makes sure dir itself is 0700.
func MkdirPrivate(dir string) error {
	if err := os.MkdirAll(dir, DirPerm); err != nil {
		return err
	}
	if fi, err := os.Stat(dir); err == nil && fi.Mode() == os.ModeDir|DirPerm {
		return nil // setting the same mode again would still be a write to the disk, at every lock
	}
	return os.Chmod(dir, DirPerm)
}

// WriteFileAtomic writes data to a temporary file next to path and renames it into place, so a reader never sees
// half a file and a crash never leaves one.
func WriteFileAtomic(path string, data []byte) error {
	if err := MkdirPrivate(filepath.Dir(path)); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(FilePerm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// WriteTextAtomic redacts text and writes it atomically.
func WriteTextAtomic(path, text string) error {
	return WriteFileAtomic(path, []byte(redact.String(text)))
}

// WithLock runs fn while holding an exclusive flock on path+".lock". It serialises writers across goroutines and
// across processes (two harness processes may share one memory folder).
func WithLock(path string, fn func() error) error {
	if err := MkdirPrivate(filepath.Dir(path)); err != nil {
		return err
	}
	lf, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, FilePerm)
	if err != nil {
		return err
	}
	defer lf.Close()
	unlock, err := lockFile(lf, path+".lock")
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

// AppendJSONL redacts v, encodes it as one line and appends it under the file lock. It returns the byte offset
// where the line starts and its length, so an index can point straight at it.
func AppendJSONL(path string, v any) (offset int64, length int, err error) {
	line, err := redact.JSON(v)
	if err != nil {
		return 0, 0, err
	}
	line = append(line, '\n')
	err = WithLock(path, func() error {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, FilePerm)
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		offset = st.Size()
		if offset > 0 {
			var last [1]byte
			if _, err := f.ReadAt(last[:], offset-1); err != nil {
				return err
			}
			if last[0] != '\n' {
				// Leave an interrupted record on its own line. The index starts after that newline.
				if _, err := f.Write([]byte{'\n'}); err != nil {
					return err
				}
				offset++
			}
		}
		_, err = f.Write(line)
		return err
	})
	return offset, len(line), err
}

// ReadStableFile reads a checked regular file without blocking if it was
// replaced by a pipe between the metadata check and the open.
func ReadStableFile(path string, before os.FileInfo, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	changed := errors.New("file changed while it was read")
	if !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return nil, changed
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit || int64(len(data)) != before.Size() ||
		after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return nil, changed
	}
	return data, nil
}

// ReadAt reads length bytes at offset (one JSONL record, found through an index), or what the file has of them: a wrong
// length costs no memory.
func ReadAt(path string, offset int64, length int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if offset < 0 {
		return nil, fmt.Errorf("negative offset %d", offset)
	}
	return io.ReadAll(io.NewSectionReader(f, offset, int64(length)))
}

// ErrLineTooLong is passed to the callback for a line that was longer than the limit. The rest of that line has
// already been read and thrown away, and reading continues.
var ErrLineTooLong = errors.New("line too long")

// ReadLines calls fn for every line of r, without the newline. A line longer than max bytes is drained and dropped
// (fn gets ErrLineTooLong), and reading goes on. bufio.Scanner stops for good at its first long line, which leaves
// the writer blocked on a full pipe (v2 audit A-10): this reader never stops before EOF.
func ReadLines(r io.Reader, max int, fn func(line []byte, err error)) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var buf []byte
	tooLong := false
	for {
		chunk, err := br.ReadSlice('\n')
		if len(chunk) > 0 && !tooLong {
			if len(buf)+len(chunk) > max+1 {
				tooLong, buf = true, buf[:0]
			} else {
				buf = append(buf, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if tooLong {
			if err == nil || len(chunk) > 0 {
				fn(nil, ErrLineTooLong)
			}
			tooLong = false
		} else if len(buf) > 0 {
			line := strings.TrimRight(string(buf), "\r\n")
			fn([]byte(line), nil)
		}
		buf = buf[:0]
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// Clip cuts s to at most max bytes without splitting a UTF-8 character, adding a marker when it cut.
func Clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	const mark = " …[clipped]"
	if max <= len(mark) {
		return cutUTF8(s, max)
	}
	return cutUTF8(s, max-len(mark)) + mark
}

func cutUTF8(s string, n int) string {
	if n >= len(s) {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// HeadTail keeps the start and the end of s within max bytes, marking what was removed in the middle. Tool output
// often has its most useful lines at the end (errors), so plain truncation would lose them.
func HeadTail(s string, max int) string {
	if len(s) <= max {
		return s
	}
	mark := fmt.Sprintf("\n…[%d bytes removed]…\n", len(s)-max)
	if max <= len(mark)+8 {
		return cutUTF8(s, max)
	}
	keep := max - len(mark)
	head := cutUTF8(s, keep*2/3)
	tailStart := len(s) - (keep - len(head))
	for tailStart < len(s) && !utf8.RuneStart(s[tailStart]) {
		tailStart++
	}
	return head + mark + s[tailStart:]
}

// ExpandHome turns a leading ~ into the user's home folder.
func ExpandHome(p string) string {
	if expanded := expandHome(p); expanded != p {
		return filepath.Clean(expanded)
	}
	return p
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return h + filepath.FromSlash(p[1:])
		}
	}
	return p
}

// Resolve returns the absolute, symlink-free form of p. For a path that does not exist yet, the deepest existing
// parent is resolved and the rest is appended, so a symlinked parent cannot hide where a new file would land.
func Resolve(p string) (string, error) {
	cur := expandHome(p)
	if !filepath.IsAbs(cur) {
		volume := filepath.VolumeName(cur)
		base, err := filepath.Abs(volume + ".")
		if err != nil {
			return "", err
		}
		relative := cur[len(volume):]
		if len(relative) > 0 && os.IsPathSeparator(relative[0]) {
			cur = filepath.VolumeName(base) + relative
		} else {
			cur = base + string(filepath.Separator) + relative
		}
	}
	// EvalSymlinks walks the original components in order, including any "..".
	if real, err := filepath.EvalSymlinks(cur); err == nil {
		return real, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return resolveMissingPath(cur)
}

// SamePath compares resolved names, including paths whose final components are not on disk yet.
// A resolution error does not establish a match.
func SamePath(a, b string) bool {
	a, err := Resolve(a)
	if err != nil {
		return false
	}
	b, err = Resolve(b)
	return err == nil && a == b
}

// Walk through missing components too, so a dangling link still points at its target.
// A ".." can remove a missing component and bring the walk back to existing entries.
func resolveMissingPath(path string) (string, error) {
	volume := filepath.VolumeName(path)
	sep := string(filepath.Separator)
	dir := volume + sep
	remaining := filepath.ToSlash(path[len(volume):])
	links := 0
	for remaining != "" {
		part, tail, more := strings.Cut(remaining, "/")
		remaining = tail
		switch part {
		case "", ".":
			continue
		case "..":
			dir = filepath.Dir(dir)
			continue
		}
		entry := filepath.Join(dir, part)
		info, err := os.Lstat(entry)
		if errors.Is(err, os.ErrNotExist) {
			dir = entry
			continue
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			if more && !info.IsDir() {
				return "", &os.PathError{Op: "resolve", Path: entry, Err: syscall.ENOTDIR}
			}
			dir = entry
			continue
		}

		links++
		if links > 255 {
			return "", fmt.Errorf("too many symlinks while resolving %s", path)
		}
		target, err := os.Readlink(entry)
		if err != nil {
			return "", err
		}
		volume := filepath.VolumeName(target)
		target = filepath.ToSlash(target[len(volume):])
		if volume != "" {
			dir = volume + sep
		} else if strings.HasPrefix(target, "/") {
			dir = filepath.VolumeName(dir) + sep
		}
		if more {
			remaining = "/" + remaining
		}
		remaining = target + remaining
	}
	return filepath.Clean(dir), nil
}

// Within reports whether path is root or inside it. Both must already be resolved.
func Within(path, root string) bool {
	if path == root {
		return true
	}
	rel, err := filepath.Rel(root, path)
	return withinRelative(rel, err, filepath.Separator)
}

func withinRelative(rel string, err error, sep byte) bool {
	if sep != '/' {
		rel = strings.ReplaceAll(rel, string(sep), "/")
	}
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../") && !filepath.IsAbs(rel)
}

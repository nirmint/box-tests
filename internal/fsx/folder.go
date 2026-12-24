package fsx

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// ReadAgain is how long a Folder trusts its memory. An edit that keeps a file's size, change time and file number
	// cannot be seen from the outside, so every file is read again this often.
	ReadAgain = time.Minute
	// youngFile: a change time is only as fine as the file system's clock (up to 2 seconds). Two writes in one tick can
	// look the same, so a file is read again at every look until this long after its present state was first seen.
	youngFile = 2 * time.Second
)

// Folder remembers what the files of one folder say, so that looking at the folder again opens only the files that
// changed. Every look lists the folder and compares name, size, mode, change time and file number of every file; a
// file that is new or different is read, one that is gone is forgotten. The zero value is ready to use, by several
// goroutines too. It locks nothing on disk: files that are written in place need the caller's own lock.
type Folder[T any] struct {
	Now func() time.Time // replaceable in tests

	mu     sync.Mutex
	dir    string
	mark   int64
	files  []known[T] // in the order of their names, as os.ReadDir lists them
	looked time.Time  // when the last look began
	read   time.Time  // when every file was last read; zero: the next look reads them all
}

// known is one file as it was last read.
type known[T any] struct {
	name  string
	info  os.FileInfo // taken before the file was read
	since time.Time   // when this state was first seen
	sure  bool        // read late enough to know that no other state looks the same
	value *T          // nil: the file is damaged
}

// Look is what the files of dir say now, in the order of their names. want picks the files by name and type (it is
// not asked again about a file that is known and still of the same kind); parse turns the bytes of one into a value, or
// says false for a damaged one (it is left out, and not read again before it changes). A file that cannot be read is
// left out too, and tried again at the next look. mark is any number that the writers move when they change something:
// with another mark than at the last look every file is read again, so the memory can never be older than the mark. The
// values are shared with later looks: nobody may change them.
func (f *Folder[T]) Look(dir string, mark int64, want func(os.DirEntry) bool, parse func(name string, b []byte) (T, bool)) ([]*T, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	start := f.now()
	ents, err := os.ReadDir(dir)
	if err != nil {
		f.files, f.read = nil, time.Time{}
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	all := f.read.IsZero() || dir != f.dir || mark != f.mark || start.Sub(f.read) >= ReadAgain
	old, files, values := f.files, make([]known[T], 0, len(ents)), make([]*T, 0, len(ents))
	for _, d := range ents {
		now := known[T]{name: d.Name()}
		for len(old) > 0 && old[0].name < now.name {
			old = old[1:]
		}
		before := len(old) > 0 && old[0].name == now.name
		if !before && !want(d) {
			continue
		}
		now.info, err = d.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue // deleted since the folder was listed
		}
		stamped := err == nil && os.SameFile(now.info, now.info) // Windows may fetch the file number only when asked
		if before && stamped && sameState(old[0].info, now.info) {
			if old[0].sure && !all {
				files = append(files, old[0])
				if old[0].value != nil {
					values = append(values, old[0].value)
				}
				continue
			}
			now.since = old[0].since
		} else if before && !want(d) {
			continue // the name stands for another kind of file now
		}
		b, err := os.ReadFile(filepath.Join(dir, now.name))
		if err != nil {
			continue
		}
		if v, ok := parse(now.name, b); ok {
			now.value = &v
			values = append(values, now.value)
		}
		if stamped {
			now.sure = now.info.Mode().IsRegular() && !now.since.IsZero() && start.Sub(now.since) >= youngFile
			files = append(files, now)
		}
	}
	seen := f.now()
	for i := range files {
		if files[i].since.IsZero() {
			files[i].since = seen
		}
	}
	if all {
		f.read = start
	}
	f.dir, f.mark, f.files, f.looked = dir, mark, files, start
	return values, nil
}

// Recent is what the last look said, if that look is at most age old, was at the same folder with the same mark, and
// nothing was forgotten since. Without ok only Look can tell.
func (f *Folder[T]) Recent(dir string, mark int64, age time.Duration) (values []*T, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if old := f.now().Sub(f.looked); f.read.IsZero() || dir != f.dir || mark != f.mark || old < 0 || old > age {
		return nil, false
	}
	for _, k := range f.files {
		if k.value != nil {
			values = append(values, k.value)
		}
	}
	return values, true
}

// Forget makes the next look read every file: call it after a write of your own.
func (f *Folder[T]) Forget() {
	f.mu.Lock()
	f.read = time.Time{}
	f.mu.Unlock()
}

func (f *Folder[T]) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

func sameState(a, b os.FileInfo) bool {
	return a.Size() == b.Size() && a.Mode() == b.Mode() && a.ModTime().Equal(b.ModTime()) && os.SameFile(a, b)
}

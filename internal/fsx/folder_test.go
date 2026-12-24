package fsx

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// looker is a Folder under test with its own clock, and the names it read since the last look.
type looker struct {
	t      *testing.T
	dir    string
	clock  time.Time
	mark   int64
	folder Folder[string]
	read   []string
}

func newLooker(t *testing.T) *looker {
	l := &looker{t: t, dir: t.TempDir(), clock: time.Now()}
	l.folder.Now = func() time.Time { return l.clock }
	return l
}

func (l *looker) write(name, text string) {
	l.t.Helper()
	if err := WriteFileAtomic(filepath.Join(l.dir, name), []byte(text)); err != nil {
		l.t.Fatal(err)
	}
}

// edit writes into the same file and puts its change time back, so size, time and file number stay the same.
func (l *looker) edit(name, text string) {
	l.t.Helper()
	path := filepath.Join(l.dir, name)
	before, err := os.Stat(path)
	if err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), FilePerm); err != nil {
		l.t.Fatal(err)
	}
	if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
		l.t.Fatal(err)
	}
	if after, err := os.Stat(path); err != nil || !sameState(before, after) {
		l.t.Fatalf("the edit of %s shows from the outside: %v", name, err)
	}
}

// look says what the folder holds and which files it had to read for that.
func (l *looker) look() (values, read string) {
	l.t.Helper()
	l.read = nil
	got, err := l.folder.Look(l.dir, l.mark, func(d os.DirEntry) bool { return strings.HasSuffix(d.Name(), ".txt") },
		func(name string, b []byte) (string, bool) {
			l.read = append(l.read, strings.TrimSuffix(name, ".txt"))
			return string(b), !strings.Contains(string(b), "damaged")
		})
	if err != nil {
		l.t.Fatal(err)
	}
	var out []string
	for _, v := range got {
		out = append(out, *v)
	}
	return strings.Join(out, " "), strings.Join(l.read, " ")
}

func (l *looker) want(values, read string) {
	l.t.Helper()
	if v, r := l.look(); v != values || r != read {
		l.t.Fatalf("the folder says %q after reading %q, want %q after reading %q", v, r, values, read)
	}
}

// settle looks until every file is old enough to be trusted.
func (l *looker) settle() {
	l.t.Helper()
	l.look()
	l.clock = l.clock.Add(3 * time.Second)
	l.look()
}

func TestFolderReadsOnlyWhatChanged(t *testing.T) {
	l := newLooker(t)
	l.write("a.txt", "one")
	l.write("b.txt", "two")
	l.write("c.txt", "three")
	l.write("other.json", "not wanted")
	l.want("one two three", "a b c")
	l.settle()
	for range 3 {
		l.want("one two three", "")
	}
	l.write("b.txt", "2") // changed
	l.want("one 2 three", "b")
	l.write("aa.txt", "new")
	if err := os.Remove(filepath.Join(l.dir, "c.txt")); err != nil {
		t.Fatal(err)
	}
	l.want("one new 2", "aa b") // b is still young
	l.clock = l.clock.Add(3 * time.Second)
	l.want("one new 2", "aa b")
	l.want("one new 2", "")

	// The time of a file moves and its text not: it is read once more, and shows the same.
	if err := os.Chtimes(filepath.Join(l.dir, "a.txt"), time.Now(), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	l.want("one new 2", "a")
}

func TestFolderFindsAnEditThatLooksTheSame(t *testing.T) {
	l := newLooker(t)
	l.write("a.txt", "one")
	l.write("b.txt", "two")
	l.settle()

	// Once a minute every file is read again.
	l.edit("a.txt", "ONE")
	l.want("one two", "")
	l.clock = l.clock.Add(ReadAgain - 4*time.Second)
	l.want("one two", "")
	l.clock = l.clock.Add(4 * time.Second)
	l.want("ONE two", "a b")
	l.want("ONE two", "")

	// After a write of our own at once.
	l.edit("b.txt", "TWO")
	l.want("ONE two", "")
	l.folder.Forget()
	l.want("ONE TWO", "a b")
	l.want("ONE TWO", "")

	// And as soon as a writer moved the mark, also when it moved it back.
	l.edit("a.txt", "1st")
	l.mark++
	l.want("1st TWO", "a b")
	l.want("1st TWO", "")
	l.edit("b.txt", "2nd")
	l.mark--
	l.want("1st 2nd", "a b")
}

// Another file under the same name, with the same size and the same change time: its number gives it away.
func TestFolderKnowsAFileByItsNumber(t *testing.T) {
	l := newLooker(t)
	l.write("a.txt", "one")
	l.settle()
	path := filepath.Join(l.dir, "a.txt")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(l.dir, "a.new")
	if err := os.WriteFile(other, []byte("ONE"), FilePerm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(other, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, path); err != nil {
		t.Fatal(err)
	}
	l.want("ONE", "a")
}

// Two writes in one tick of the file system's clock look the same; the second one must not stay hidden for a minute.
func TestFolderReadsAYoungFileAgain(t *testing.T) {
	l := newLooker(t)
	l.write("a.txt", "one")
	l.want("one", "a")
	l.clock = l.clock.Add(time.Second)
	l.edit("a.txt", "two")
	l.want("two", "a")
	l.clock = l.clock.Add(time.Second)
	l.want("two", "a")
	l.want("two", "") // 2 seconds after the first look nothing can hide any more
}

func TestFolderWithDamagedAndUnreadableFiles(t *testing.T) {
	l := newLooker(t)
	l.write("a.txt", "one")
	l.write("b.txt", "damaged")
	if err := os.Mkdir(filepath.Join(l.dir, "c.txt"), DirPerm); err != nil { // cannot be read as a file
		t.Fatal(err)
	}
	l.want("one", "a b")
	l.settle()
	l.want("one", "") // a damaged file is not read again before it changes
	l.write("b.txt", "whole")
	l.want("one whole", "b")
	if err := os.Remove(filepath.Join(l.dir, "c.txt")); err != nil {
		t.Fatal(err)
	}
	l.write("c.txt", "three")
	l.want("one whole three", "b c")
}

// An unreadable file is tried again at every look: the reason can go away without a change of the file.
func TestFolderTriesAnUnreadableFileAgain(t *testing.T) {
	l := newLooker(t)
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Symlink(target, filepath.Join(l.dir, "a.txt")); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	l.want("", "")
	l.settle()
	if err := os.WriteFile(target, []byte("one"), FilePerm); err != nil {
		t.Fatal(err)
	}
	l.want("one", "a")
	// The link itself never changes, so its file is read at every look.
	l.settle()
	if err := os.WriteFile(target, []byte("two"), FilePerm); err != nil {
		t.Fatal(err)
	}
	l.want("two", "a")
}

func TestFolderThatIsMissingOrAnother(t *testing.T) {
	l := newLooker(t)
	home := l.dir
	l.dir = filepath.Join(home, "later")
	l.want("", "")
	if err := os.Mkdir(l.dir, DirPerm); err != nil {
		t.Fatal(err)
	}
	l.write("a.txt", "one")
	l.settle()
	l.want("one", "")
	if err := os.Rename(l.dir, filepath.Join(home, "gone")); err != nil {
		t.Fatal(err)
	}
	l.want("", "")
	if err := os.Rename(filepath.Join(home, "gone"), l.dir); err != nil {
		t.Fatal(err)
	}
	l.want("one", "a") // it was gone in between: nothing is taken for granted
	l.settle()
	l.dir = filepath.Join(home, "second")
	l.write("a.txt", "two")
	l.want("two", "a")

	// A path that is no folder is an error, not an empty folder.
	file := filepath.Join(home, "file")
	if err := os.WriteFile(file, nil, FilePerm); err != nil {
		t.Fatal(err)
	}
	if got, err := l.folder.Look(file, 0, func(os.DirEntry) bool { return true }, nil); err == nil {
		t.Fatalf("a file was listed as a folder: %v", got)
	}
}

// What the last look said can be asked once more without a look: for a short time, and only while nobody said that
// something changed.
func TestFolderTellsItsLastLookAgain(t *testing.T) {
	l := newLooker(t)
	recent := func(want string, known bool) {
		t.Helper()
		got, ok := l.folder.Recent(l.dir, l.mark, time.Second)
		var out []string
		for _, v := range got {
			out = append(out, *v)
		}
		if said := strings.Join(out, " "); said != want || ok != known {
			t.Fatalf("the last look says %q (%t), want %q (%t)", said, ok, want, known)
		}
	}
	recent("", false) // there was none
	l.write("a.txt", "one")
	l.write("b.txt", "damaged")
	l.write("c.txt", "three")
	l.look()
	recent("one three", true)
	l.write("a.txt", "1")
	l.clock = l.clock.Add(time.Second)
	recent("one three", true)
	l.clock = l.clock.Add(time.Millisecond)
	recent("", false) // too long ago
	l.want("1 three", "a b c")
	recent("1 three", true)

	l.mark++
	recent("", false)
	l.look()
	recent("1 three", true)
	l.folder.Forget()
	recent("", false)
	l.look()
	recent("1 three", true)

	l.dir = t.TempDir()
	recent("", false)
	l.look()
	recent("", true) // it is empty
	l.dir = filepath.Join(l.dir, "missing")
	l.look()
	recent("", false)
}

func TestFolderWithManyLookersAndWriters(t *testing.T) {
	dir := t.TempDir()
	var folder Folder[string]
	look := func(mark int64) []*string {
		got, err := folder.Look(dir, mark, func(d os.DirEntry) bool { return filepath.Ext(d.Name()) == ".txt" },
			func(_ string, b []byte) (string, bool) { return string(b), true })
		if err != nil {
			t.Error(err)
		}
		return got
	}
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			path := filepath.Join(dir, fmt.Sprintf("%d.txt", w))
			for i := range 30 {
				if err := WriteFileAtomic(path, fmt.Appendf(nil, "%d-%02d", w, i)); err != nil {
					t.Error(err)
				}
				found := false
				for _, v := range look(0) {
					found = found || *v == fmt.Sprintf("%d-%02d", w, i)
				}
				if !found {
					t.Errorf("writer %d does not see its own write %d", w, i)
				}
				if i%10 == 0 {
					folder.Forget()
				}
			}
		}()
	}
	wg.Wait()
	if got := look(0); len(got) != 4 || *got[0] != "0-29" || *got[3] != "3-29" {
		t.Fatalf("at the end: %d files", len(got))
	}
}

// Another size alone is a reason to read a file again: somebody may put the change time back.
func TestFolderSeesAnotherSize(t *testing.T) {
	l := newLooker(t)
	l.write("a.txt", "one")
	l.settle()
	path := filepath.Join(l.dir, "a.txt")
	before, err := os.Stat(path)
	if err == nil {
		err = os.WriteFile(path, []byte("longer"), FilePerm)
	}
	if err == nil {
		err = os.Chtimes(path, before.ModTime(), before.ModTime())
	}
	if err != nil {
		t.Fatal(err)
	}
	l.want("longer", "a")
}

// A file that became a link is another kind of file. What the link leads to is never read when links are not wanted.
func TestFolderDropsANameThatBecameALink(t *testing.T) {
	l := newLooker(t)
	l.write("a.txt", "one")
	l.write("b.txt", "two")
	secret := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(secret, []byte("three"), FilePerm); err != nil {
		t.Fatal(err)
	}
	look := func() (out string) {
		t.Helper()
		got, err := l.folder.Look(l.dir, 0, func(d os.DirEntry) bool { return d.Type().IsRegular() },
			func(_ string, b []byte) (string, bool) { return string(b), true })
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range got {
			out += *v + " "
		}
		return out
	}
	if got := look(); got != "one two " {
		t.Fatalf("before: %q", got)
	}
	path := filepath.Join(l.dir, "a.txt")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, path); err != nil {
		t.Skip("this computer makes no links: ", err)
	}
	if got := look(); got != "two " {
		t.Errorf("after: %q", got)
	}
}

package winbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// wine says that this is not Windows but Wine. It checks no rights at all, so it is good only for rehearsing: there the tests
// say what they saw and judge nothing.
var wine = func() bool {
	if ntdll.NewProc("wine_get_version").Find() != nil {
		return false
	}
	rehearsal = true
	real := writeObjectRights
	writeObjectRights = func(h syscall.Handle, r rights, list, label bool) error {
		if !list {
			return nil
		}
		return real(h, r, true, false)
	}
	secondLogon = func(exe, name, dir string, env []uint16, in, out syscall.Handle) (syscall.Handle, error) {
		_, h, err := syscall.StartProcess(exe, []string{name}, &syscall.ProcAttr{Dir: dir, Env: strings.Split(strings.TrimRight(fromLetters(env), "\x00"), "\x00"),
			Files: []uintptr{uintptr(in), uintptr(out), uintptr(out)}})
		return syscall.Handle(h), err
	}
	return true
}()

// scene is a project, a folder beside it and a hidden folder, all in the person's own folder.
type scene struct {
	*testing.T
	base, project, beside, hidden string
	keep                          *keeper
	most                          time.Duration // for one program
}

func newScene(t *testing.T) *scene {
	t.Helper()
	person, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	return newSceneIn(t, person)
}

func newSceneIn(t *testing.T, where string) *scene {
	t.Helper()
	base, err := os.MkdirTemp(where, "nirmint proof ")
	if err != nil {
		t.Fatal(err)
	}
	s := &scene{T: t, most: time.Minute, base: base, project: filepath.Join(base, "project"), beside: filepath.Join(base, "beside"), hidden: filepath.Join(base, "hidden")}
	s.keep = &keeper{disk: windowsDisk{}, list: func() string { return filepath.Join(base, "state", "box.json") }, refuse: isSystemFolder}
	for _, dir := range []string{s.project, s.beside, s.hidden} {
		s.write(filepath.Join(dir, "old.txt"), "old words of "+filepath.Base(dir))
		s.write(filepath.Join(dir, "sub", "deep.txt"), "deep words of "+filepath.Base(dir))
	}
	t.Cleanup(func() {
		if err := patiently(func() error { return os.RemoveAll(base) }, func(error) bool { return true }); err != nil {
			s.wrong("cleaning up: %v", err)
		}
	})
	return s
}

func (s *scene) write(path, words string) {
	s.Helper()
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(words), 0o600)); err != nil {
		s.Fatal(err)
	}
}

// wrong is an error of the test, but not on Wine.
func (s *scene) wrong(format string, args ...any) {
	s.Helper()
	if wine {
		s.Logf("WINE: "+format, args...)
	} else {
		s.Errorf(format, args...)
	}
}

// rules are the usual ones: the project may be changed, the hidden folder is hidden.
func (s *scene) rules() Rules {
	return Rules{Dir: s.project, Write: []string{s.project}, Hide: []string{s.hidden}, Network: true}
}

// own is this test program.
func own() string {
	exe, err := os.Executable()
	if err != nil {
		panic(err)
	}
	return exe
}

// clean is our environment without what the tests put into it.
func clean(more ...string) []string {
	env := slices.DeleteFunc(os.Environ(), func(e string) bool { return strings.HasPrefix(e, "NIRMINT_PROOF_") })
	return append(env, more...)
}

type result struct {
	out  string
	code int
	err  error
	took time.Duration
}

func (r result) String() string {
	s := fmt.Sprintf("exit 0x%X after %d ms: %s", uint32(r.code), r.took.Milliseconds(), oneLine(r.out))
	if r.err != nil {
		s = say(r.err) + ", " + s
	}
	return s
}

// run runs a program in the box to its end.
func (s *scene) run(r Rules, env []string, input, program string, args ...string) result {
	s.Helper()
	if !filepath.IsAbs(program) {
		found, err := exec.LookPath(program)
		if err != nil {
			return result{err: errors.New("it is not on this machine")}
		}
		program = found
	}
	begin := time.Now()
	var out bytes.Buffer
	var in io.Reader
	if input != "" {
		in = strings.NewReader(input)
	}
	p, err := s.keep.start(r, program, args, env, in, &out, &out)
	if err != nil {
		return result{err: err, code: -1}
	}
	slow := time.AfterFunc(s.most, func() { p.Kill() })
	defer slow.Stop()
	code, err := p.Wait()
	return result{out.String(), code, err, time.Since(begin)}
}

func answers(out string) map[string]string {
	said := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if name, what, ok := strings.Cut(l, "\t"); ok {
			said[name] = strings.TrimSpace(what)
		}
	}
	return said
}

// sided names the files of an attempt for one side, so that the two sides do not stand in each other's way.
func sided(list []attempt, side string) string {
	list = slices.Clone(list)
	for i, a := range list {
		list[i].Args = nil
		for _, arg := range a.Args {
			list[i].Args = append(list[i].Args, strings.ReplaceAll(arg, "SIDE", side))
		}
	}
	b, _ := json.Marshal(list)
	return string(b)
}

func (s *scene) inside(r Rules, list []attempt) map[string]string {
	s.Helper()
	got := s.run(r, clean(roleEnv+"=inside"), sided(list, "in"), own())
	if got.err != nil || got.code != 0 {
		s.wrong("the small program inside: %v", got)
	}
	return answers(got.out)
}

func (s *scene) outside(list []attempt) map[string]string {
	s.Helper()
	cmd := exec.Command(own())
	cmd.Env, cmd.Dir, cmd.Stdin = clean(roleEnv+"=inside"), s.base, strings.NewReader(sided(list, "out"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		s.wrong("the small program outside: %v: %s", err, oneLine(string(out)))
	}
	return answers(string(out))
}

// refused tries each thing outside, where it must work, and inside, where Windows must refuse it.
func (s *scene) refused(r Rules, list ...attempt) {
	s.Helper()
	out, in := s.outside(list), s.inside(r, list)
	why := map[string][]string{}
	for _, a := range list {
		if !strings.HasPrefix(out[a.Name], "YES") {
			s.wrong("%s: it does not work outside either (%s), so nothing is proven", a.Name, out[a.Name])
		}
		if !strings.HasPrefix(in[a.Name], "NO") {
			s.wrong("%s: inside it says %q", a.Name, in[a.Name])
		}
		why[in[a.Name]] = append(why[in[a.Name]], a.Name)
	}
	s.tell("possible outside, refused inside", why)
}

// works tries things that must work inside.
func (s *scene) works(r Rules, list ...attempt) {
	s.Helper()
	in, why := s.inside(r, list), map[string][]string{}
	for _, a := range list {
		if !strings.HasPrefix(in[a.Name], "YES") {
			s.wrong("%s: inside it says %q", a.Name, in[a.Name])
		}
		key, _, _ := strings.Cut(in[a.Name], " ")
		why[key] = append(why[key], a.Name)
	}
	s.tell("inside", why)
}

func (s *scene) tell(what string, why map[string][]string) {
	s.Helper()
	for _, reason := range slices.Sorted(maps.Keys(why)) {
		if os.Getenv(personEnv) != "" { // it said the names once
			s.Logf("%s: %s: %d things", what, reason, len(why[reason]))
		} else {
			s.Logf("%s: %s: %s", what, reason, strings.Join(why[reason], "; "))
		}
	}
}

func oneLine(text string) string {
	text = strings.Join(strings.Fields(strings.ToValidUTF8(strings.ReplaceAll(text, "\x00", ""), "?")), " ")
	if len(text) > 300 {
		text = text[:300] + "…"
	}
	return text
}

// words are the rights of a file, a folder or a program as text.
func (s *scene) words(path string) string {
	_, at, err := (windowsDisk{}).open(path)
	if err != nil {
		return say(err)
	}
	defer at.close()
	r, err := at.rights()
	if err != nil {
		return say(err)
	}
	return words(r)
}

// everything lists all rights in a folder.
func (s *scene) everything(folder string) map[string]string {
	all := map[string]string{}
	_, at, err := (windowsDisk{}).open(folder)
	if err != nil {
		s.Fatal(err)
	}
	defer at.close()
	walk{
		before: func(string, item) step { return look },
		look: func(path string, _ item, s spot, _ rights) (rights, error) {
			r, err := s.rights()
			all[path] = words(r)
			return r, err
		},
		failed: func(path string, _ item, _ spot, err error) error { all[path] = say(err); return nil },
	}.through(context.Background(), folder, at, rights{})
	all[folder] = s.words(folder)
	return all
}

// stopped waits until a program has ended.
func stopped(pid uint32, most time.Duration) bool {
	for begin := time.Now(); alive(pid); time.Sleep(10 * time.Millisecond) {
		if time.Since(begin) > most {
			return false
		}
	}
	return true
}

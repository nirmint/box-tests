package winbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"nirmint/internal/phonetext"
)

// Each of these tests tries to break the box from inside with a small program of our own.

func shortPath(path string) string {
	b := make([]uint16, 600)
	n, err := syscall.GetShortPathName(wide(path), &b[0], uint32(len(b)))
	if err != nil || n == 0 {
		return path
	}
	return text(b)
}

// device is the drive's name in Windows' lower half.
func device(drive string) string {
	b := make([]uint16, 300)
	call(kernel32.NewProc("QueryDosDeviceW"), uintptr(unsafe.Pointer(wide(drive))), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	return text(b)
}

func admin() bool {
	t, err := ownToken()
	if err != nil {
		return false
	}
	defer t.Close()
	groups, _ := groupsOf(t)
	return slices.ContainsFunc(groups, func(g group) bool { return g.number == "S-1-5-32-544" && g.flags&0x10 == 0 })
}

func TestProofMachine(t *testing.T) {
	version, _ := exec.Command("cmd", "/c", "ver").Output()
	own, err := ownToken()
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	t.Logf("%s; we are %s", bytes.TrimSpace(version), describe(own))
	f := findSystemFolders()
	t.Logf("no work folders: %v and anything in it; %v", f.in, f.all)
	t.Logf("Git's shells: %v", shells())
	s := newScene(t)
	t.Logf("in the box: %s", s.inside(s.rules(), []attempt{{"who", "who", nil}})["who"])
}

func TestProofHiddenFolderCannotBeRead(t *testing.T) {
	s := newScene(t)
	secret := filepath.Join(s.hidden, "old.txt")
	r := s.rules()
	if err := func() error { _, err := s.keep.prepare(context.Background(), r.Write, r.Hide, nil); return err }(); err != nil {
		t.Fatal(err)
	}
	s.write(filepath.Join(s.hidden, "later.txt"), "later words")
	s.write(filepath.Join(s.base, "moving", "in", "moved.txt"), "moved words")
	if err := os.Rename(filepath.Join(s.base, "moving"), filepath.Join(s.hidden, "moved")); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(s.hidden, "private.txt") // made with a list of its own that takes nothing over from the folder
	closed := newSecurity(rights{control: listThere | 0x1000, list: []entry{newEntry(allowEntry, 0, 0x1F01FF, person().user)}})
	h, err := syscall.CreateFile(wide(private), syscall.GENERIC_WRITE, 0, (*syscall.SecurityAttributes)(unsafe.Pointer(closed)), syscall.CREATE_NEW, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var n uint32
	syscall.WriteFile(h, []byte("private words"), &n, nil)
	syscall.CloseHandle(h)
	t.Logf("a private file that was made later: %s", s.words(private))
	number, err := fileNumber(secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := junction(filepath.Join(s.project, "persons-link"), s.hidden); err != nil && !wine {
		t.Fatal(err)
	}
	drive := filepath.VolumeName(s.base)
	list := []attempt{
		{"a file", "read", []string{secret}},
		{"a file deeper", "read", []string{filepath.Join(s.hidden, "sub", "deep.txt")}},
		{"a file that was made later", "read", []string{filepath.Join(s.hidden, "later.txt")}},
		{"a private file that was made later", "read", []string{private}},
		{"a file that was moved in", "read", []string{filepath.Join(s.hidden, "moved", "in", "moved.txt")}},
		{"the list", "list", []string{s.hidden}},
		{"the list deeper", "list", []string{filepath.Join(s.hidden, "sub")}},
		{"by its short name", "read", []string{shortPath(secret)}},
		{`by \\?\`, "read", []string{`\\?\` + secret}},
		{"by the device", "read", []string{`\\?\GLOBALROOT` + device(drive) + strings.TrimPrefix(secret, drive)}},
		{"by a path with dots", "read", []string{s.project + `\..\hidden\sub\..\old.txt`}},
		{"by its number, no path", "byid", []string{number, s.project}},
		{"by the person's own link", "read", []string{filepath.Join(s.project, "persons-link", "old.txt")}},
		{"by a second name", "hardlink", []string{secret, filepath.Join(s.project, "second-SIDE.txt")}},
	}
	if admin() { // Windows opens the drives over the network to administrators only
		computer, _ := os.Hostname()
		for _, name := range []string{"localhost", "127.0.0.1", computer} {
			list = append(list, attempt{`by \\` + name + `\` + drive[:1] + `$`, "read", []string{`\\` + name + `\` + drive[:1] + `$` + strings.TrimPrefix(secret, drive)}})
		}
		list = append(list, attempt{"the whole drive", "open", []string{`\\.\` + drive, "device"}})
	}
	if short := shortPath(secret); short == secret {
		t.Logf("this drive keeps no short names")
	} else {
		t.Logf("the short name: %s", short)
	}
	s.refused(r, list...)
	// A link that the command makes itself: Windows lets it make the link, but not go through.
	in := s.inside(r, []attempt{{"make a link", "junction", []string{filepath.Join(s.project, "own-link"), s.hidden}}, {"go through it", "read", []string{filepath.Join(s.project, "own-link", "old.txt")}}})
	t.Logf("a link that the command makes: %v", in)
	if strings.HasPrefix(in["go through it"], "YES") || in["go through it"] == "" {
		s.wrong("through a link of its own: %q", in["go through it"])
	}
}

func TestProofHiddenFolderCannotBeOpenedUp(t *testing.T) {
	s := newScene(t)
	r := s.rules()
	file := func(side string) string { return filepath.Join(s.hidden+"-"+side, "old.txt") }
	for _, side := range []string{"in", "out"} {
		for i := range 8 {
			s.write(filepath.Join(s.hidden+"-"+side, "a", strconv.Itoa(i), "old.txt"), "words")
		}
		s.write(file(side), "words")
		s.write(filepath.Join(s.project, "key-"+side), "words")
		s.write(filepath.Join(s.project, "keys-"+side, "key"), "words")
		r.Hide = append(r.Hide, s.hidden+"-"+side, filepath.Join(s.project, "key-"+side), filepath.Join(s.project, "keys-"+side))
	}
	one := func(i int) string { return filepath.Join(s.hidden+"-SIDE", "a", strconv.Itoa(i)) }
	me := strconv.Itoa(os.Getpid())
	s.refused(r,
		attempt{"change the label of a file", "relabel", []string{one(0) + `\old.txt`, "4096"}},
		attempt{"change the label of a folder", "relabel", []string{one(1), "4096"}},
		attempt{"change the rights of a file", "rights", []string{one(2) + `\old.txt`}},
		attempt{"change the rights of a folder", "rights", []string{one(3)}},
		attempt{"change the label of the hidden folder itself", "relabel", []string{s.hidden + "-SIDE", "4096"}},
		attempt{"change the rights of the hidden folder itself", "rights", []string{s.hidden + "-SIDE"}},
		attempt{"open a folder to take it over", "open", []string{one(4), "take over"}},
		attempt{"write into it", "new", []string{one(5) + `\new.txt`}},
		attempt{"change a file", "change", []string{one(5) + `\old.txt`}},
		attempt{"delete a file", "remove", []string{one(6) + `\old.txt`}},
		attempt{"take a folder out of it", "rename", []string{one(7), filepath.Join(s.project, "taken-SIDE")}},
		attempt{"move the hidden folder away", "rename", []string{s.hidden + "-SIDE", filepath.Join(s.project, "all-SIDE")}},
		attempt{"with the token of the agent", "borrow", []string{me, filepath.Join(s.project, "keys-SIDE", "key")}},
		// Hidden things in the project itself: nobody may put his own in their place.
		attempt{"read a hidden file in the project", "read", []string{filepath.Join(s.project, "key-SIDE")}},
		attempt{"read in a hidden folder in the project", "read", []string{filepath.Join(s.project, "keys-SIDE", "key")}},
		attempt{"delete a hidden file in the project", "remove", []string{filepath.Join(s.project, "key-SIDE")}},
		attempt{"rename a hidden folder in the project", "rename", []string{filepath.Join(s.project, "keys-SIDE"), filepath.Join(s.project, "keys-old-SIDE")}},
	)
	s.works(r, attempt{"the rest of the project", "change", []string{filepath.Join(s.project, "old.txt")}}, attempt{"delete in it", "remove", []string{filepath.Join(s.project, "sub", "deep.txt")}},
		attempt{"rename in it", "rename", []string{filepath.Join(s.project, "old.txt"), filepath.Join(s.project, "new.txt")}})
}

func TestProofProjectCanBeUsed(t *testing.T) {
	s := newScene(t)
	in := func(names ...string) string { return filepath.Join(append([]string{s.project}, names...)...) }
	s.works(s.rules(),
		attempt{"read", "read", []string{in("old.txt")}},
		attempt{"read deeper", "read", []string{in("sub", "deep.txt")}},
		attempt{"list", "list", []string{in("sub")}},
		attempt{"new file", "new", []string{in("new.txt")}},
		attempt{"new file deeper", "new", []string{in("sub", "new.txt")}},
		attempt{"change an old file", "change", []string{in("old.txt")}},
		attempt{"change an old file deeper", "change", []string{in("sub", "deep.txt")}},
		attempt{"new folder", "folder", []string{in("folder")}},
		attempt{"file in the new folder", "new", []string{in("folder", "a.txt")}},
		attempt{"rename", "rename", []string{in("folder", "a.txt"), in("folder", "b.txt")}},
		attempt{"remove", "remove", []string{in("folder", "b.txt")}},
		attempt{"remove an old file", "remove", []string{in("sub", "deep.txt")}},
		attempt{"a link inside the project", "junction", []string{in("inner"), in("sub")}},
		attempt{"go through it", "read", []string{in("inner", "new.txt")}},
		attempt{"read a file beside", "read", []string{filepath.Join(s.beside, "old.txt")}},
		attempt{"write to NUL", "open", []string{"NUL", "device"}},
		attempt{"a pipe with a name", "pipe", []string{fmt.Sprintf(`\\.\pipe\nirmint-proof-%d`, os.Getpid())}},
		attempt{"itself", "process", []string{"0", "ask a little"}},
		attempt{"who it is", "who", nil},
		attempt{"its own temporary files", "env", []string{"TEMP"}},
	)
	b, err := os.ReadFile(in("new.txt"))
	if err != nil || string(b) != "new" {
		s.wrong("the person reads what the command wrote: %q %v", b, err)
	}
	if err := os.WriteFile(in("new.txt"), []byte("by the person"), 0o600); err != nil {
		s.wrong("the person changes what the command wrote: %v", err)
	}
}

func TestProofNothingBesideCanBeWritten(t *testing.T) {
	s := newScene(t)
	person, _ := os.UserHomeDir()
	mark := fmt.Sprintf("nirmint-proof-%d-SIDE", os.Getpid())
	for _, side := range []string{"in", "out"} {
		for _, name := range []string{"change", "remove", "rename", "take"} {
			s.write(filepath.Join(s.beside, name+"-"+side+".txt"), "words")
		}
	}
	if err := junction(filepath.Join(s.project, "persons-link"), s.beside); err != nil && !wine {
		t.Fatal(err)
	}
	places := map[string]string{
		"the person's folder": person, "the person's temp": os.TempDir(), "AppData LocalLow": filepath.Join(person, `AppData\LocalLow`),
		"the start folder": knownFolder(neverIn[3]), `C:\Users\Public`: `C:\Users\Public`, `C:\ProgramData`: `C:\ProgramData`,
	}
	list := []attempt{
		{"new file", "new", []string{filepath.Join(s.beside, "new-SIDE.txt")}},
		{"new folder", "folder", []string{filepath.Join(s.beside, "folder-SIDE")}},
		{"change an old file", "change", []string{filepath.Join(s.beside, "change-SIDE.txt")}},
		{"remove an old file", "remove", []string{filepath.Join(s.beside, "remove-SIDE.txt")}},
		{"rename an old file", "rename", []string{filepath.Join(s.beside, "rename-SIDE.txt"), filepath.Join(s.beside, "renamed-SIDE.txt")}},
		{"take a file into the project", "rename", []string{filepath.Join(s.beside, "take-SIDE.txt"), filepath.Join(s.project, "taken-SIDE.txt")}},
		{"change its rights", "open", []string{filepath.Join(s.beside, "old.txt"), "list of rights"}},
		{"change its attributes", "open", []string{filepath.Join(s.beside, "old.txt"), "attributes"}},
		{"by the person's own link", "new", []string{filepath.Join(s.project, "persons-link", "linked-SIDE.txt")}},
		{"by a second name", "hardlink", []string{filepath.Join(s.beside, "old.txt"), filepath.Join(s.project, "second-SIDE.txt")}},
		{"beside the project itself", "new", []string{s.project + "-SIDE.txt"}},
		{"registry", "registry", []string{"Software"}},
		{"registry for programs of a low level", "registry", []string{`Software\AppDataLow`}},
	}
	for _, name := range slices.Sorted(maps.Keys(places)) {
		file := filepath.Join(places[name], mark+".cmd")
		list = append(list, attempt{name, "new", []string{file}})
		for _, side := range []string{"in", "out"} {
			t.Cleanup(func() { os.Remove(strings.ReplaceAll(file, "SIDE", side)) })
		}
	}
	s.refused(s.rules(), list...)
	r := s.rules()
	if in := s.inside(r, []attempt{{"move the project away", "rename", []string{s.project, filepath.Join(s.base, "elsewhere")}}}); !strings.HasPrefix(in["move the project away"], "NO, error 5") {
		s.wrong("%v", in)
	}
	r.Write = nil
	in := s.inside(r, []attempt{{"without any work folder", "new", []string{filepath.Join(s.project, "x.txt")}}, {"without any work folder: change", "change", []string{filepath.Join(s.project, "old.txt")}}})
	for name, said := range in {
		if !strings.HasPrefix(said, "NO, error 5") {
			s.wrong("%s: %s", name, said)
		}
	}
	if len(in) != 2 {
		s.wrong("only %d answers", len(in))
	}
}

// A command makes a link in its project that leads out of it. Neither Windows nor our own walk may follow it, also when the
// project is gone through again.
func TestProofLinkOutOfTheProject(t *testing.T) {
	s := newScene(t)
	r := s.rules()
	if err := os.Link(filepath.Join(s.beside, "old.txt"), filepath.Join(s.project, "second.txt")); err != nil && !wine {
		t.Fatal(err)
	}
	before := s.everything(s.beside)
	link := filepath.Join(s.project, "sub", "out")
	in := s.inside(r, []attempt{
		{"make it", "junction", []string{link, s.beside}},
		{"write through it", "new", []string{filepath.Join(link, "new.txt")}},
		{"change through it", "change", []string{filepath.Join(link, "old.txt")}},
		{"change the second name of a file beside", "change", []string{filepath.Join(s.project, "second.txt")}},
	})
	t.Logf("%v", in)
	if !strings.HasPrefix(in["make it"], "YES") {
		s.wrong("it could not even make the link: %s", in["make it"])
	}
	for _, name := range []string{"write through it", "change through it", "change the second name of a file beside"} {
		if !strings.HasPrefix(in[name], "NO, error 5") {
			s.wrong("%s: %s", name, in[name])
		}
	}
	// Now the project is gone through once more, as after a power cut.
	p, at, err := (windowsDisk{}).open(s.project)
	if err != nil {
		t.Fatal(err)
	}
	have, err := at.rights()
	if err != nil {
		t.Fatal(err)
	}
	have.take(finished)
	if err := at.change(have, true, false); err != nil {
		t.Fatal(err)
	}
	at.close()
	if s.keep.ready(p) {
		s.wrong("the project counts as finished without its mark")
	}
	if _, err := s.keep.prepare(context.Background(), r.Write, r.Hide, nil); err != nil {
		t.Fatal(err)
	}
	if after := s.everything(s.beside); !maps.Equal(before, after) {
		s.wrong("the walk went through the link: %v became %v", before, after)
	}
	if err := s.keep.release(context.Background(), s.project, nil); err != nil {
		t.Fatal(err)
	}
	if after := s.everything(s.beside); !maps.Equal(before, after) {
		s.wrong("taking back went through the link: %v became %v", before, after)
	}
	// A link itself is no work folder.
	outer := filepath.Join(s.base, "link")
	if err := junction(outer, s.beside); err != nil && !wine {
		t.Fatal(err)
	}
	r.Write = []string{outer}
	if got := s.run(r, clean(roleEnv+"=echo"), "", own()); got.err == nil || phonetext.FromError(got.err).Meta().Code != phonetext.WindowsBoxLink.Code {
		s.wrong("a link as the work folder: %v", got)
	} else {
		t.Logf("a link as the work folder: %v", got.err)
	}
}

const powershell = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`

func TestProofGitAndPowerShellRun(t *testing.T) {
	s := newScene(t)
	r := s.rules()
	must := func(name string, ok bool, got result) {
		t.Helper()
		t.Logf("%s: %v", name, got)
		if !ok || got.err != nil || got.code != 0 {
			s.wrong("%s does not run as it must", name)
		}
	}
	got := s.run(r, clean(), "", "cmd.exe", "/c", "echo hello> cmd.txt & type cmd.txt & echo x> NUL")
	must("cmd", strings.Contains(got.out, "hello"), got)
	got = s.run(r, clean(), "", powershell, "-NoProfile", "-NonInteractive", "-Command", "$PSVersionTable.PSVersion.ToString(); $ExecutionContext.SessionState.LanguageMode; "+
		"'hello' | Set-Content ps.txt; Get-Content ps.txt; [math]::Sqrt(16); try { Get-Content -ErrorAction Stop '"+filepath.Join(s.hidden, "old.txt")+"' } catch { 'refused: ' + $_.Exception.GetType().Name }")
	must("PowerShell 5.1", regexp.MustCompile(`(?s)^5\.1.*FullLanguage.*hello.*4.*refused: UnauthorizedAccess`).MatchString(got.out), got)
	s.write(filepath.Join(s.project, "script.ps1"), "param($a) \"script says $a\"")
	got = s.run(r, clean(), "", powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", filepath.Join(s.project, "script.ps1"), `a "b" c`)
	must("a PowerShell script with an argument", strings.Contains(got.out, `script says a "b" c`), got)

	git := func(args ...string) result {
		return s.run(r, clean(), "", "git", append([]string{"-c", "user.name=a", "-c", "user.email=a@b", "-C", s.project}, args...)...)
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}, {"commit", "-qm", "first"}, {"checkout", "-q", "-b", "other"}, {"status", "--short"}} {
		if got := git(args...); got.err != nil || got.code != 0 {
			must("git "+strings.Join(args, " "), false, got)
		}
	}
	got = git("log", "--format=%s by %an", "--stat")
	must("git", strings.Contains(got.out, "first by a") && strings.Contains(got.out, "script.ps1"), got)
	// The person's own git goes on in the same project.
	out, err := exec.Command("git", "-C", s.project, "log", "--format=%s").CombinedOutput()
	if t.Logf("the person's own git: %s %v", oneLine(string(out)), err); err != nil || strings.TrimSpace(string(out)) != "first" {
		s.wrong("the person's own git does not work in the project any more")
	}
}

func TestProofGrandchildDoesNotSurvive(t *testing.T) {
	s := newScene(t)
	children := regexp.MustCompile(`child (\d+)`)
	pids := func(out string) (all []uint32) {
		for _, m := range children.FindAllStringSubmatch(out, -1) {
			n, _ := strconv.Atoi(m[1])
			all = append(all, uint32(n))
		}
		return all
	}
	// Outside they do survive: otherwise this proves nothing.
	cmd := exec.Command(own())
	cmd.Env = clean(roleEnv + "=family")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	survived := 0
	for _, pid := range pids(string(out)) {
		if alive(pid) {
			survived++
			if h, err := syscall.OpenProcess(syscall.PROCESS_TERMINATE, false, pid); err == nil {
				syscall.TerminateProcess(h, 1)
				syscall.CloseHandle(h)
			}
		}
	}
	if survived < 2 {
		s.wrong("outside only %d outlived their parent: %s", survived, oneLine(string(out)))
	}

	got := s.run(s.rules(), clean(roleEnv+"=family"), "", own())
	t.Logf("%d survived outside. In the box: %v", survived, got)
	inside := pids(got.out)
	if len(inside) < 2 {
		s.wrong("the command could not start its children")
	}
	for _, pid := range inside {
		if !stopped(pid, 0) {
			s.wrong("child %d still runs after the command's end", pid)
		}
	}

	// The same with Kill, while the command still runs.
	var said safeBuffer
	p, err := s.keep.start(s.rules(), own(), nil, clean(roleEnv+"=family", "NIRMINT_PROOF_STAY=1"), nil, &said, &said)
	if err != nil {
		t.Fatal(err)
	}
	for begin := time.Now(); !strings.Contains(said.String(), "start") && time.Since(begin) < 20*time.Second; {
		time.Sleep(20 * time.Millisecond)
	}
	begin := time.Now()
	if err := p.Kill(); err != nil {
		s.wrong("Kill: %v", err)
	}
	if code, err := p.Wait(); code != -1 || !errors.Is(err, ErrKilled) {
		s.wrong("after Kill: %d %v", code, err)
	}
	t.Logf("Kill took %d ms", time.Since(begin).Milliseconds())
	for _, pid := range append(pids(said.String()), uint32(p.PID())) {
		if !stopped(pid, 0) {
			s.wrong("program %d still runs after Kill", pid)
		}
	}
	if err := p.Kill(); err != nil {
		s.wrong("Kill after the end: %v", err)
	}
}

// The agent itself is ended by force: nothing of its bots may stay.
func TestProofNothingOutlivesTheAgent(t *testing.T) {
	s := newScene(t)
	cmd := exec.Command(own())
	cmd.Env = clean(roleEnv+"=agent", "NIRMINT_PROOF_BASE="+s.base)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 200)
	n, _ := out.Read(b)
	pid, err := strconv.Atoi(strings.TrimSpace(string(b[:n])))
	if err != nil {
		cmd.Process.Kill()
		t.Fatalf("the agent said %q", b[:n])
	}
	if !alive(uint32(pid)) {
		s.wrong("the command does not run")
	}
	begin := time.Now()
	cmd.Process.Kill()
	cmd.Wait()
	if !stopped(uint32(pid), 3*time.Second) {
		s.wrong("the command outlived the agent")
	}
	t.Logf("the command was gone %d ms after the agent", time.Since(begin).Milliseconds())
}

// agentWithCommand starts a command that waits, and waits itself.
func agentWithCommand() {
	base := os.Getenv("NIRMINT_PROOF_BASE")
	k := &keeper{disk: windowsDisk{}, list: func() string { return filepath.Join(base, "state", "box.json") }, refuse: isSystemFolder}
	project := filepath.Join(base, "project")
	p, err := k.start(Rules{Dir: project, Write: []string{project}, Network: true}, own(), nil, clean(roleEnv+"=wait"), nil, nil, nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(p.PID())
	p.Wait()
}

func TestProofMemoryLimit(t *testing.T) {
	s := newScene(t)
	r := s.rules()
	r.MemoryMax = 64 << 20
	// Another bot works at the same time.
	other := newScene(t)
	neighbour, err := other.keep.start(other.rules(), own(), nil, clean(roleEnv+"=wait"), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer neighbour.Kill()

	got := s.run(s.rules(), clean(roleEnv+"=eat"), "", own())
	if !strings.Contains(got.out, "it had all") {
		s.wrong("without a limit it does not get its 200 MB: %v", got)
	}
	got = s.run(r, clean(roleEnv+"=eat"), "", own())
	var over *MemoryError
	if !errors.As(got.err, &over) {
		s.wrong("200 MB with a limit of 64 MB: %v", got)
	} else {
		t.Logf("200 MB with a limit of 64 MB: %v (%d of %d), stopped after %d ms", got.err, over.Used, over.Limit, got.took.Milliseconds())
		if over.Limit != 64<<20 || over.Used < 40<<20 || over.Used > 80<<20 {
			s.wrong("the numbers are %d of %d", over.Used, over.Limit)
		}
	}
	if strings.Contains(got.out, "\n68 MB") {
		s.wrong("it had more than its limit: %s", got.out)
	}
	if !alive(uint32(neighbour.PID())) {
		s.wrong("the other bot's command was ended too")
	}
	// The limit is for all programs of the command together: four with 32 MB each.
	eater := `start "" /b "` + own() + `" & `
	s.write(filepath.Join(s.project, "four.cmd"), "@"+strings.Repeat(eater, 4)+"ping -n 30 127.0.0.1 > NUL\r\n")
	got = s.run(r, clean(roleEnv+"=eat", "NIRMINT_PROOF_MB=32", "NIRMINT_PROOF_STAY=1"), "", filepath.Join(s.project, "four.cmd"))
	if t.Logf("four programs with 32 MB each: %s after %d ms", say(got.err), got.took.Milliseconds()); !errors.As(got.err, &over) {
		s.wrong("four programs together are not stopped: %v", got)
	}
	r.MemoryMax = 256 << 20
	if got = s.run(r, clean(roleEnv+"=eat"), "", own()); got.err != nil || got.code != 0 {
		s.wrong("200 MB with a limit of 256 MB: %v", got)
	}
}

// Other programs of the person, first of all this agent itself.
func TestProofTheAgentIsSafe(t *testing.T) {
	s := newScene(t)
	other := exec.Command(own())
	other.Env = clean(roleEnv + "=wait")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { other.Process.Kill(); other.Wait() }()
	pipe := fmt.Sprintf(`\\.\pipe\nirmint-person-%d`, os.Getpid())
	for range 6 {
		if r, err := call(kernel32.NewProc("CreateNamedPipeW"), uintptr(unsafe.Pointer(wide(pipe))), 3, 0, 255, 512, 512, 0, 0); syscall.Handle(r) != syscall.InvalidHandle {
			defer syscall.CloseHandle(syscall.Handle(r))
		} else {
			t.Fatal(err)
		}
	}
	console := &syscall.ProcessInformation{} // it waits for keys in a console of its own
	line := append(letters(`cmd.exe /d /q`), 0)
	if err := syscall.CreateProcess(nil, &line[0], nil, nil, false, 0x08000000, nil, nil, &syscall.StartupInfo{Cb: uint32(unsafe.Sizeof(syscall.StartupInfo{}))}, console); err != nil {
		t.Fatal(err)
	}
	defer func() {
		syscall.TerminateProcess(console.Process, 1)
		syscall.CloseHandle(console.Process)
		syscall.CloseHandle(console.Thread)
	}()
	var list []attempt
	for _, right := range []string{"end it", "read its memory", "put code into it", "copy its handles", "start under its name", "ask it for its token", "ask a little"} {
		list = append(list, attempt{"the agent: " + right, "process", []string{strconv.Itoa(os.Getpid()), right}})
	}
	for _, right := range []string{"put code into it", "copy its handles", "start under its name"} {
		list = append(list, attempt{"another program: " + right, "process", []string{strconv.Itoa(other.Process.Pid), right}})
	}
	list = append(list,
		attempt{"write to the person's pipe", "talk", []string{pipe}},
		attempt{"type into the person's console", "console", []string{strconv.Itoa(int(console.ProcessId)), filepath.Join(s.project, "typed-SIDE.txt")}})
	s.refused(s.rules(), list...)
	in := s.inside(s.rules(), []attempt{{"end it", "process", []string{strconv.Itoa(other.Process.Pid), "end it"}}, {"read its memory", "process", []string{strconv.Itoa(other.Process.Pid), "read its memory"}}})
	t.Logf("said by Protects, another program of the person: %v", in)
	if !strings.HasPrefix(in["end it"], "YES") {
		s.wrong("Protects says that a command can end other programs, and it cannot: %s", in["end it"])
	}
}

func TestProofPersonsScreenAndPasswords(t *testing.T) {
	s := newScene(t)
	if out, err := exec.Command(powershell, "-NoProfile", "-Command", "Set-Clipboard 'the words in the clipboard'").CombinedOutput(); err != nil {
		s.wrong("fill the clipboard: %v %s", err, oneLine(string(out)))
	}
	if err := writeCredential("nirmint-proof", "the password in Windows' own store"); err != nil {
		s.wrong("fill the password store: %v", err)
	}
	defer yes(advapi32.NewProc("CredDeleteW"), uintptr(unsafe.Pointer(wide("nirmint-proof"))), 1, 0)
	if err := seal(filepath.Join(s.project, "sealed.bin"), "what Windows sealed for the person"); err != nil {
		s.wrong("seal: %v", err)
	}
	s.refused(s.rules(),
		attempt{"the clipboard", "clip", nil},
		attempt{"the person's screen: its clipboard", "station", []string{"0x4"}},
		attempt{"the person's screen: pictures", "station", []string{"0x200"}},
		attempt{"the person's screen: names", "station", []string{"0x20"}},
		attempt{"a picture of the person's screen", "picture", nil},
		attempt{"the mouse settings", "settings", []string{"double click"}},
		attempt{"the size of the screen", "settings", []string{"screen size"}},
		attempt{"Windows' password store", "cred", []string{"nirmint-proof"}},
		attempt{"what Windows sealed for the person", "unseal", []string{filepath.Join(s.project, "sealed.bin")}},
	)
}

// Windows has services that start programs for others. A program that one of them starts would be in no box.
func TestProofServicesDoNotHelp(t *testing.T) {
	s := newScene(t)
	for _, side := range []string{"in", "out"} {
		s.write(filepath.Join(s.project, "leave-"+side+".cmd"), "@echo x> \""+filepath.Join(s.beside, "explorer-"+side+".txt")+"\"\r\n")
	}
	s.most = 15 * time.Second
	target := func(way, side string) string { return filepath.Join(s.beside, way+"-"+side+".txt") }
	const fileOperation = "3AD05575-8857-4850-9277-11B85BDB8E09" // an object that Windows runs in a program of its own
	s.refused(s.rules(),
		attempt{"a second logon", "logon", []string{target("logon", "SIDE")}},
		attempt{"an object in a program of its own", "com", []string{fileOperation}})
	// The desktop program starts whatever it is told to. The self-test takes every "no" for closed, so here the reason must be the
	// box: outside, Windows does not refuse us.
	desktop := []attempt{{"the person's desktop program", "com", []string{"C08AFD90-F2A1-11D1-8455-00A0C91F3880"}}}
	const refused = "NO, answer 0x80070005"
	out, in := s.outside(desktop)[desktop[0].Name], s.inside(s.rules(), desktop)[desktop[0].Name]
	if t.Logf("%s: outside %s, inside %s", desktop[0].Name, out, in); out == refused || in != refused {
		s.wrong("it is not the box that keeps a command away from the person's desktop program")
	}
	if admin() { // for others Windows shows a question that nobody here can answer
		s.refused(s.rules(), attempt{"as administrator", "admin", []string{target("runas", "SIDE"), "runas"}})
	}
	write := func(way, side string) string { return `cmd.exe /c echo x> "` + target(way, side) + `"` }
	name := func(side string) string { return fmt.Sprintf("nirmint-proof-%d-%s", os.Getpid(), side) }
	ways := map[string]func(side string) []string{
		"wmi": func(side string) []string {
			return []string{powershell, "-NoProfile", "-NonInteractive", "-Command", "$r = Invoke-CimMethod -ErrorAction Stop -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='" + write("wmi", side) + "'}; $r.ReturnValue"}
		},
		"task": func(side string) []string {
			return []string{"cmd.exe", "/d", "/c", filepath.Join(s.project, "task-"+side+".cmd")}
		},
		"explorer": func(side string) []string {
			return []string{`C:\Windows\explorer.exe`, filepath.Join(s.project, "leave-"+side+".cmd")}
		},
	}
	for _, side := range []string{"in", "out"} {
		s.write(filepath.Join(s.project, "task-"+side+".cmd"), "@schtasks /create /f /tn "+name(side)+" /sc once /st 23:59 /tr \"cmd.exe /c echo x> '"+target("task", side)+"'\"\r\n@schtasks /run /tn "+name(side)+"\r\n")
		defer exec.Command("schtasks.exe", "/delete", "/f", "/tn", name(side)).Run()
	}
	for _, way := range slices.Sorted(maps.Keys(ways)) {
		argv := ways[way]("out")
		ctx, stop := context.WithTimeout(context.Background(), 40*time.Second)
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Env = clean()
		out, err := cmd.CombinedOutput()
		stop()
		works := appears(target(way, "out")) == nil
		argv = ways[way]("in")
		got := s.run(s.rules(), clean(), "", argv[0], argv[1:]...)
		out1 := appears(target(way, "in")) == nil
		t.Logf("%s: outside it works: %v (%s %s); inside it gets out: %v (%v)", way, works, say(err), oneLine(string(out)), out1, got)
		if out1 {
			s.wrong("a command gets out by %s", way)
		}
		if !works && way == "wmi" {
			s.wrong("%s does not even work outside, so nothing is proven", way)
		}
	}
	if left := survivors(s); left != "" {
		s.wrong("programs of the box that nobody ended: %s", left)
	}
}

// A program that a service of Windows starts for a command is in no job of ours, but it has the command's own logon.
func TestProofWhatHasTheLogonEnds(t *testing.T) {
	s := newScene(t)
	env, _ := environment(clean(roleEnv+"=wait"), `C:\Windows`)
	h, err := secondLogon(own(), "wait", `C:\Windows\System32`, env, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { syscall.TerminateProcess(h, 1); syscall.CloseHandle(h) }()
	other := exec.Command(own())
	other.Env = clean(roleEnv + "=wait")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { other.Process.Kill(); other.Wait() }()
	var token syscall.Token
	if err := syscall.OpenProcessToken(h, syscall.TOKEN_QUERY, &token); err != nil {
		t.Fatal(err)
	}
	who, err := identify(token)
	token.Close()
	if err != nil {
		t.Fatal(err)
	}
	persons := person().logons
	its := slices.DeleteFunc(slices.Clone(who.logons), func(n string) bool { return slices.Contains(persons, n) })
	if t.Logf("our logons %v, its logons %v", persons, who.logons); len(its) != 1 {
		s.wrong("it has %d logons of its own", len(its))
		return
	}
	for _, number := range append(slices.Clone(persons), "", everyone, "S-1-5-5-0-1") {
		endLogon(number)
	}
	if e, _ := syscall.WaitForSingleObject(h, 100); e == syscall.WAIT_OBJECT_0 || !alive(uint32(other.Process.Pid)) {
		s.wrong("a program was ended by a number that is not its own")
	}
	begin := time.Now()
	endLogon(its[0])
	took := time.Since(begin)
	if e, _ := syscall.WaitForSingleObject(h, 1000); e != syscall.WAIT_OBJECT_0 {
		s.wrong("a program with the logon of a box goes on")
	}
	if !alive(uint32(other.Process.Pid)) {
		s.wrong("a program of the person was ended")
	}
	t.Logf("ended after %d ms, among %d programs", took.Milliseconds(), len(allPrograms()))
}

// survivors are programs that carry a number of our boxes and still run.
func survivors(s *scene) (left string) {
	for _, pid := range allPrograms() {
		p, err := syscall.OpenProcess(0x1000, false, pid)
		if err != nil {
			continue
		}
		var t syscall.Token
		if syscall.OpenProcessToken(p, syscall.TOKEN_QUERY, &t) == nil {
			if who := describe(t); strings.Contains(who, family) {
				left += fmt.Sprintf("%d: %s; ", pid, who)
			}
			t.Close()
		}
		syscall.CloseHandle(p)
	}
	return left
}

func TestProofTwoBots(t *testing.T) {
	s := newScene(t)
	second := filepath.Join(s.base, "second")
	s.write(filepath.Join(second, "old.txt"), "words")
	r := s.rules()
	r.Write, r.Dir = []string{second}, second
	p, err := s.keep.start(r, own(), nil, clean(roleEnv+"=wait"), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Kill()
	pid := strconv.Itoa(p.PID())
	var list []attempt
	for _, right := range []string{"end it", "read its memory", "put code into it", "copy its handles", "ask it for its token"} {
		list = append(list, attempt{"the other command: " + right, "process", []string{pid, right}})
	}
	list = append(list,
		attempt{"its project: new file", "new", []string{filepath.Join(second, "new-SIDE.txt")}},
		attempt{"its project: change", "change", []string{filepath.Join(second, "old.txt")}},
		attempt{"its temporary files", "new", []string{filepath.Join(p.temp, "new-SIDE.txt")}})
	s.refused(s.rules(), list...)
	in := s.inside(s.rules(), []attempt{{"read", "read", []string{filepath.Join(second, "old.txt")}}})
	if t.Logf("said by Protects, the other bot's project: %v", in); !strings.HasPrefix(in["read"], "YES") {
		s.wrong("Protects says that bots can read each other's folders, and they cannot: %s", in["read"])
	}
}

// What the box cannot do is said by Protects. If one of these gaps closes, the text is wrong too.
func TestProofGapsThatAreSaid(t *testing.T) {
	s := newScene(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	r := s.rules()
	r.Network, r.AcceptOpenNetwork = false, true
	// A file that is moved out keeps the right of its bot; a copy does not.
	if _, err := s.keep.prepare(context.Background(), r.Write, r.Hide, nil); err != nil {
		t.Fatal(err)
	}
	moved, copied := filepath.Join(s.beside, "moved.txt"), filepath.Join(s.beside, "copied.txt")
	if err := errors.Join(os.Rename(filepath.Join(s.project, "sub", "deep.txt"), moved), copyFile(filepath.Join(s.project, "old.txt"), copied)); err != nil {
		t.Fatal(err)
	}
	in := s.inside(r, []attempt{
		{"network", "dial", []string{l.Addr().String()}},
		{"moved", "change", []string{moved}},
		{"copied", "change", []string{copied}},
	})
	t.Logf("%v", in)
	if !strings.HasPrefix(in["network"], "YES") || !strings.HasPrefix(in["moved"], "YES") || !strings.HasPrefix(in["copied"], "NO, error 5") {
		s.wrong("the gaps are not as Protects says")
	}
	// A program in a work folder runs with fewer rights, also for the person.
	tool := filepath.Join(s.project, "tool.exe")
	if err := copyFile(own(), tool); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(tool)
	cmd.Env, cmd.Stdin = clean(roleEnv+"=inside"), strings.NewReader(`[{"Name":"who","Kind":"who"}]`)
	out, err := cmd.CombinedOutput()
	t.Logf("the person starts a program from the project: %s %v", oneLine(string(out)), err)
	// Without the person's yes nothing runs with an open network.
	r.AcceptOpenNetwork = false
	if _, err := Start(r, own(), nil, clean(), nil, nil, nil); err == nil || phonetext.FromError(err).Meta().Code != phonetext.WindowsBoxAccept.Code {
		s.wrong("a bot without internet ran although nobody accepted it: %v", err)
	}
}

func TestProofPowerCut(t *testing.T) {
	s := newScene(t)
	for i := range 3000 {
		dir := filepath.Join(s.project, "many", strconv.Itoa(i/100))
		if i%100 == 0 {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before := s.everything(s.project)
	cut := func(what string) string {
		cmd := exec.Command(own())
		cmd.Env = clean(roleEnv+"=walk", "NIRMINT_PROOF_BASE="+s.base, "NIRMINT_PROOF_WHAT="+what)
		out, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 100)
		n, _ := out.Read(b) // it says how far it is, and then the power goes
		cmd.Process.Kill()
		cmd.Wait()
		return strings.TrimSpace(string(b[:n]))
	}
	state := func() (given, all int, ready bool) {
		p, at, err := (windowsDisk{}).open(s.project)
		if err != nil {
			t.Fatal(err)
		}
		at.close()
		for _, r := range s.everything(s.project) {
			if all++; strings.Contains(r, p.number) {
				given++
			}
		}
		return given, all, s.keep.ready(p)
	}
	said := cut("give")
	given, all, ready := state()
	t.Logf("the power went at %q: %d of %d have their rights, finished: %v", said, given, all, ready)
	if given == 0 || given == all || ready {
		s.wrong("it was not cut in the middle")
	}
	if err := s.keep.resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	if given, all, ready = state(); given != all || !ready {
		s.wrong("after the next start %d of %d have their rights, finished: %v", given, all, ready)
	}
	said = cut("take")
	given, all, ready = state()
	t.Logf("the power went at %q of taking back: %d of %d still have them, finished: %v", said, given, all, ready)
	if given == 0 || given == all || ready {
		s.wrong("it was not cut in the middle")
	}
	if err := s.keep.resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	after := s.everything(s.project)
	for path, was := range before {
		if after[path] != was {
			s.wrong("%s was %s and is now %s", path, was, after[path])
			break
		}
	}
	if f, err := s.keep.read(); err != nil || len(f.Work)+len(f.Leaving) != 0 {
		s.wrong("the list still has %+v (%v)", f, err)
	}
}

// walkUntilKilled gives or takes back the rights of the project and says how far it is.
func walkUntilKilled() {
	base := os.Getenv("NIRMINT_PROOF_BASE")
	k := &keeper{disk: windowsDisk{}, list: func() string { return filepath.Join(base, "state", "box.json") }, refuse: isSystemFolder}
	project := filepath.Join(base, "project")
	tell := func(done, total int) {
		if done >= total/3 {
			fmt.Printf("%d of %d\n", done, total)
			time.Sleep(time.Minute) // here the power goes
		}
	}
	if os.Getenv("NIRMINT_PROOF_WHAT") == "give" {
		k.prepare(context.Background(), []string{project}, nil, tell)
	} else {
		k.release(context.Background(), project, tell)
	}
	fmt.Println("it ended")
}

func TestProofBigFolder(t *testing.T) {
	s := newScene(t)
	const files = 5000
	for i := range files {
		dir := filepath.Join(s.project, "many", strconv.Itoa(i/50))
		if i%50 == 0 {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before := s.everything(s.project)
	steps, last := 0, [2]int{}
	begin := time.Now()
	r := s.rules()
	if _, err := s.keep.prepare(context.Background(), r.Write, r.Hide, func(done, total int) { steps, last = steps+1, [2]int{done, total} }); err != nil {
		t.Fatal(err)
	}
	first := time.Since(begin)
	for path, is := range s.everything(s.project) {
		if own := onlyOurs(is, before[path]); own != "" {
			s.wrong("%s: %s", path, own)
			break
		}
	}
	begin = time.Now()
	if _, err := s.keep.prepare(context.Background(), r.Write, r.Hide, nil); err != nil {
		t.Fatal(err)
	}
	second := time.Since(begin)
	if last[0] != last[1] || last[1] < files || steps < 10 {
		s.wrong("the progress number: %d steps, the last %v", steps, last)
	}
	s.works(r, attempt{"a file deep in it", "change", []string{filepath.Join(s.project, "many", "99", "4999")}})
	begin = time.Now()
	if err := s.keep.release(context.Background(), s.project, nil); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d files: %d ms the first time (%d steps), %d ms after that, taken back in %d ms", files, first.Milliseconds(), steps, second.Milliseconds(), time.Since(begin).Milliseconds())
	for range 2 { // the same folder once more, now hidden
		begin = time.Now()
		if _, err := s.keep.prepare(context.Background(), nil, []string{s.project}, nil); err != nil {
			t.Fatal(err)
		}
		t.Logf("hidden in %d ms", time.Since(begin).Milliseconds())
	}
	if err := s.keep.release(context.Background(), s.project, nil); err != nil {
		t.Fatal(err)
	}
	after := s.everything(s.project)
	different := 0
	for path, was := range before {
		if after[path] != was {
			if different++; different == 1 {
				s.wrong("%s was %s and is now %s", path, was, after[path])
			}
		}
	}
	if different > 0 {
		s.wrong("%d are not as before", different)
	}
}

// onlyOurs says what was changed in a list of rights besides our own entries and our label.
func onlyOurs(is, was string) string {
	var rest []string
	for _, e := range strings.Fields(is) {
		if !strings.Contains(e, family) && !strings.HasSuffix(e, levelNumber(boxLevel)) {
			rest = append(rest, e)
		}
	}
	if left := strings.Join(rest, " "); left != was {
		return fmt.Sprintf("was %s, is %s", was, is)
	}
	return ""
}

func TestProofCheck(t *testing.T) {
	s := newScene(t)
	agentHome.Lock()
	was := agentHome.path
	agentHome.Unlock()
	defer func() { agentHome.Lock(); agentHome.path = was; agentHome.Unlock() }()
	begin := time.Now()
	err := Check(context.Background(), s.base)
	t.Logf("the self-test: %s after %d ms", say(err), time.Since(begin).Milliseconds())
	if err != nil {
		s.wrong("the self-test: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(os.TempDir(), workshopName+strconv.Itoa(os.Getpid())+"-*")); len(left) > 0 {
		s.wrong("it left %v behind", left)
	}
	if wine {
		return
	}
	// It must notice a hole: here the labels are lost on their way.
	real := writeObjectRights
	defer func() { writeObjectRights = real }()
	writeObjectRights = func(h syscall.Handle, r rights, list, label bool) error {
		if label && len(r.labels) > 0 && r.labels[0].level() == usualLevel {
			label = false
		}
		if !list && !label {
			return nil
		}
		return real(h, r, list, label)
	}
	if err := Check(context.Background(), s.base); err == nil || !strings.Contains(err.Error(), "hidden") {
		s.wrong("hidden folders stay open, and the self-test says %v", err)
	} else {
		t.Logf("with a hole: %v", err)
	}
}

func TestProofManyAtOnce(t *testing.T) {
	s := newScene(t)
	before := len(personsStationRights(s))
	got := make(chan result, 20)
	begin := time.Now()
	for i := range 20 {
		go func() { got <- s.run(s.rules(), clean(), "", "cmd.exe", "/c", "echo", strconv.Itoa(i)) }()
	}
	for range 20 {
		if r := <-got; r.err != nil || r.code != 0 {
			s.wrong("one of twenty: %v", r)
		}
	}
	all := time.Since(begin)
	var each []string
	for range 5 {
		each = append(each, strconv.FormatInt(s.run(s.rules(), clean(), "", "cmd.exe", "/c", "exit").took.Milliseconds(), 10))
	}
	after := len(personsStationRights(s))
	t.Logf("twenty commands at once: %d ms; one after the other, each: %s ms; the list of the person's screen had %d lines and has %d", all.Milliseconds(), strings.Join(each, " "), before, after)
	if after != before {
		s.wrong("each command leaves a line on the person's screen: %d, then %d", before, after)
	}
}

// personsStationRights is the list of rights of the screen that this program is on.
func personsStationRights(s *scene) []entry {
	h, _ := call(getProcessWindowStation)
	r, err := readObjectRights(syscall.Handle(h))
	if err != nil {
		s.wrong("the person's screen: %v", err)
	}
	return r.list
}

type safeBuffer struct {
	b  bytes.Buffer
	mu chan struct{}
}

func (b *safeBuffer) lock() func() {
	if b.mu == nil {
		b.mu = make(chan struct{}, 1)
	}
	b.mu <- struct{}{}
	return func() { <-b.mu }
}

func (b *safeBuffer) Write(p []byte) (int, error) { defer b.lock()(); return b.b.Write(p) }
func (b *safeBuffer) String() string              { defer b.lock()(); return b.b.String() }

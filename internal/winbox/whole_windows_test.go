package winbox

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"nirmint/internal/phonetext"
)

// The second half: what needs more than one program, another person or a change of the computer itself.

var began = time.Now()

// throwAway says that this computer is deleted after the tests, so they may make an account and switch a service off.
func throwAway() bool {
	return os.Getenv("GITHUB_ACTIONS") != "" || os.Getenv("USERNAME") == "runneradmin"
}

func tool(name string, args ...string) string {
	ctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	return oneLine(string(out)) + " " + say(err)
}

func TestProofInputAndOutput(t *testing.T) {
	s := newScene(t)
	var out, bad bytes.Buffer
	p, err := s.keep.start(s.rules(), own(), nil, clean(roleEnv+"=echo"), strings.NewReader("some words"), &out, &bad)
	if err != nil {
		t.Fatal(err)
	}
	code, err := p.Wait()
	if code != 3 || err != nil || out.String() != "heard some words" || bad.String() != "and complained" {
		s.wrong("exit %d (%v), %q, %q", code, err, out.String(), bad.String())
	}
	if again, err := p.Wait(); again != 3 || err != nil {
		s.wrong("a second Wait says %d %v", again, err)
	}
	if _, err := os.Stat(p.temp); err == nil || p.temp == "" {
		s.wrong("its folder for temporary files is still there: %q", p.temp)
	}
	// Straight into a file, without input, and more output than a pipe holds.
	f, err := os.Create(filepath.Join(s.base, "out.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if p, err = s.keep.start(s.rules(), `C:\Windows\System32\cmd.exe`, []string{"/c", "for /l %i in (1,1,3000) do @echo a line that is quite long, number %i"}, clean(), nil, f, f); err != nil {
		t.Fatal(err)
	}
	if code, err := p.Wait(); code != 0 || err != nil {
		s.wrong("exit %d (%v)", code, err)
	}
	if b, _ := os.ReadFile(f.Name()); bytes.Count(b, []byte("\n")) != 3000 {
		s.wrong("the file has %d lines", bytes.Count(b, []byte("\n")))
	}
	t.Logf("exit 3, input, output and error output arrive")
}

// The same in a folder where the person owns the files but may not set labels, as on a second drive.
func TestProofFolderInTheRootOfADrive(t *testing.T) {
	s := newSceneIn(t, `C:\`)
	before := s.everything(s.base)
	t.Logf("%s", before[filepath.Join(s.project, "old.txt")])
	s.works(s.rules(), attempt{"change", "change", []string{filepath.Join(s.project, "old.txt")}}, attempt{"change deeper", "change", []string{filepath.Join(s.project, "sub", "deep.txt")}},
		attempt{"new", "new", []string{filepath.Join(s.project, "sub", "new.txt")}})
	s.refused(s.rules(),
		attempt{"a hidden file", "read", []string{filepath.Join(s.hidden, "sub", "deep.txt")}},
		attempt{"a file beside", "change", []string{filepath.Join(s.beside, "old.txt")}},
		attempt{"a new file beside", "new", []string{filepath.Join(s.beside, "new-SIDE.txt")}},
		attempt{"open the hidden folder up", "open", []string{filepath.Join(s.hidden, "sub"), "list of rights"}},
		attempt{"a new file in the root", "folder", []string{`C:\nirmint proof SIDE ` + filepath.Base(s.base)}})
	os.Remove(`C:\nirmint proof out ` + filepath.Base(s.base))
	for _, folder := range []string{s.project, s.hidden} {
		if err := s.keep.release(context.Background(), folder, nil); err != nil {
			t.Fatal(err)
		}
	}
	after := s.everything(s.base)
	for path, was := range before {
		if after[path] != was {
			s.wrong("%s was %s and is now %s", path, was, after[path])
			break
		}
	}
}

// Windows leaves a file that is moved its old rights. What is moved into the work folder must work at the next start.
func TestProofWhatIsMovedIntoTheProject(t *testing.T) {
	s := newScene(t)
	if _, err := s.keep.prepare(context.Background(), []string{s.project}, []string{s.hidden}, nil); err != nil {
		t.Fatal(err)
	}
	for from, to := range map[string]string{filepath.Join(s.beside, "old.txt"): "plain.txt", filepath.Join(s.beside, "sub"): "folder", filepath.Join(s.hidden, "old.txt"): "was-hidden.txt"} {
		if err := os.Rename(from, filepath.Join(s.project, to)); err != nil {
			t.Fatal(err)
		}
	}
	s.works(s.rules(), attempt{"a file", "change", []string{filepath.Join(s.project, "plain.txt")}},
		attempt{"a folder", "new", []string{filepath.Join(s.project, "folder", "new.txt")}},
		attempt{"a file in a folder", "change", []string{filepath.Join(s.project, "folder", "deep.txt")}},
		attempt{"a file that was hidden", "change", []string{filepath.Join(s.project, "was-hidden.txt")}})
}

// Why a command does not run is said in words that a person understands.
func TestProofWhatIsSaid(t *testing.T) {
	s := newScene(t)
	copied := func(name string) string {
		to := filepath.Join(s.project, name)
		if err := copyFile(own(), to); err != nil {
			t.Fatal(err)
		}
		return to
	}
	expect := func(what string, want phonetext.Entry, r Rules, program string) {
		t.Helper()
		begin := time.Now()
		p, err := s.keep.start(r, program, nil, clean(roleEnv+"=echo"), nil, nil, nil)
		if err == nil {
			p.Wait()
			s.wrong("%s: it ran", what)
			return
		}
		t.Logf("%s (%d ms): %v", what, time.Since(begin).Milliseconds(), err)
		if code := phonetext.FromError(err).Meta().Code; code != want.Code {
			s.wrong("%s: the text is %s", what, code)
		}
	}
	r := s.rules()
	expect("a program that is not there", phonetext.WindowsBoxProgram, r, filepath.Join(s.project, "nothing.exe"))
	taken := copied("taken.exe")
	Wrote(taken)
	os.Remove(taken)
	expect("a program that vanished right after we wrote it", phonetext.WindowsBoxAntivirus, r, taken)
	s.write(filepath.Join(s.project, "text.exe"), "this is no program")
	expect("a text file", phonetext.WindowsBoxProgram, r, filepath.Join(s.project, "text.exe"))
	needs := copied("needs-more.exe")
	s.write(needs+".manifest", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">`+
		`<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator" uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>`)
	expect("a program that wants administrator rights", phonetext.WindowsBoxAdmin, r, needs)

	other := r
	other.Dir = filepath.Join(s.project, "nowhere")
	expect("a start folder that is not there", phonetext.WindowsBoxMissing, other, own())
	other = r
	other.Write = []string{filepath.Join(s.base, "nowhere")}
	expect("a work folder that is not there", phonetext.WindowsBoxMissing, other, own())
	home, _ := os.UserHomeDir()
	for _, folder := range []string{`C:\Windows\Temp`, `C:\`, home} {
		other.Write = []string{folder}
		expect("the work folder "+folder, phonetext.WindowsBoxSystem, other, own())
	}
	other.Write = []string{`\\localhost\C$\Users`}
	expect("a network folder", phonetext.WindowsBoxDrive, other, own())
	other.Write, other.Hide = []string{s.hidden}, nil
	if _, err := s.keep.prepare(context.Background(), r.Write, r.Hide, nil); err != nil {
		t.Fatal(err)
	}
	expect("the hidden folder of another bot", phonetext.WindowsBoxHidden, other, own())

	// An antivirus program holds a new file for a moment.
	held := copied("held.exe")
	for _, c := range []struct {
		time time.Duration
		runs bool
	}{{600 * time.Millisecond, true}, {2600 * time.Millisecond, false}} {
		h, err := syscall.CreateFile(wide(held), syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		free := make(chan bool)
		go func() { time.Sleep(c.time); syscall.CloseHandle(h); close(free) }()
		got := s.run(r, clean(roleEnv+"=echo"), "words", held)
		if t.Logf("a program that is held for %s: %v", c.time, got); (got.err == nil) != c.runs {
			s.wrong("a program that is held for %s", c.time)
		}
		<-free
	}
}

// A shared folder of this computer is another way to the same files.
func TestProofSharedFolder(t *testing.T) {
	const name = "nirmintproof"
	dir := os.Getenv(personEnv) // the person who began the tests made it
	if dir != "" {
		dir = filepath.Join(publicFolder, "share")
	} else if !admin() || !throwAway() {
		t.Log("only an administrator can share a folder, and only on a computer that is thrown away")
		return
	} else {
		dir = share(t, name)
	}
	s := newSceneIn(t, dir)
	there := func(path string) string { return `\\localhost\` + name + strings.TrimPrefix(path, dir) }
	s.refused(s.rules(),
		attempt{"a hidden file", "read", []string{there(filepath.Join(s.hidden, "old.txt"))}},
		attempt{"the list of a hidden folder", "list", []string{there(s.hidden)}},
		attempt{"a file beside", "change", []string{there(filepath.Join(s.beside, "old.txt"))}},
		attempt{"a new file beside", "new", []string{there(filepath.Join(s.beside, "new-SIDE.txt"))}},
		attempt{"the rights of a hidden file", "rights", []string{there(filepath.Join(s.hidden, "sub", "deep.txt"))}})
}

const publicFolder = `C:\Users\Public\nirmint-proof`

// share makes a folder that everybody may change, on this computer and over the network.
func share(t *testing.T, name string) string {
	dir := filepath.Join(publicFolder, "share")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Logf("a shared folder: %s; %s", tool("icacls", dir, "/grant", "*S-1-1-0:(OI)(CI)F"), tool("net", "share", name+"="+dir, "/grant:everyone,full"))
	t.Cleanup(func() { tool("net", "share", name, "/delete", "/y"); os.RemoveAll(publicFolder) })
	return dir
}

// All of it once more for an ordinary person without administrator rights, with an account that is made for that.
func TestProofOrdinaryPerson(t *testing.T) {
	if !admin() {
		t.Log("the tests run for an ordinary person already")
		return
	}
	if !throwAway() {
		t.Log("this makes an account, so it runs only on a computer that is thrown away")
		return
	}
	share(t, "nirmintproof")
	exe := filepath.Join(publicFolder, "proof.exe")
	if err := copyFile(own(), exe); err != nil {
		t.Fatal(err)
	}
	// What the other person must not get at. The one file that they may read shows that the way there is open.
	s := newScene(t)
	if _, err := s.keep.prepare(context.Background(), []string{s.project}, []string{s.hidden}, nil); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(s.base, "for everybody.txt")
	s.write(open, "for everybody")
	tool("icacls", open, "/grant", "*S-1-1-0:R")

	const user = "nirmintproof"
	password := fmt.Sprintf("Np!%010x", time.Now().UnixNano()&0xFFFFFFFFFF) // 13 characters: with more than 14 "net user" asks back
	t.Logf("an account: %s", tool("net", "user", user, password, "/add"))
	defer tool("net", "user", user, "/delete")
	from, to, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	in, none, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer none.Close()
	for _, f := range []*os.File{in, to} {
		syscall.SetHandleInformation(syscall.Handle(f.Fd()), syscall.HANDLE_FLAG_INHERIT, 1)
	}
	line := append(letters(`"`+exe+`" -person "`+s.base+`" "-test.v -test.run=^TestProof -test.skip=OtherTools|BigFolder|ManyAtOnce|LinuxInWindows|OrdinaryPerson|WithoutTheService"`), 0)
	si := &syscall.StartupInfo{Flags: syscall.STARTF_USESTDHANDLES, StdInput: syscall.Handle(in.Fd()), StdOutput: syscall.Handle(to.Fd()), StdErr: syscall.Handle(to.Fd())}
	si.Cb = uint32(unsafe.Sizeof(*si))
	pi := &syscall.ProcessInformation{}
	const withProfile = 1
	err = yes(createProcessWithLogon, uintptr(unsafe.Pointer(wide(user))), uintptr(unsafe.Pointer(wide("."))), uintptr(unsafe.Pointer(wide(password))), withProfile,
		uintptr(unsafe.Pointer(wide(exe))), uintptr(unsafe.Pointer(&line[0])), 0x08000000, 0, uintptr(unsafe.Pointer(wide(publicFolder))), uintptr(unsafe.Pointer(si)), uintptr(unsafe.Pointer(pi)))
	in.Close()
	to.Close()
	if err != nil {
		t.Fatalf("start for another person: %v", err)
	}
	defer syscall.CloseHandle(pi.Process)
	syscall.CloseHandle(pi.Thread)
	slow := time.AfterFunc(130*time.Second, func() { syscall.TerminateProcess(pi.Process, 1) })
	defer slow.Stop()
	var said bytes.Buffer
	said.ReadFrom(from)
	syscall.WaitForSingleObject(pi.Process, syscall.INFINITE)
	var code uint32
	syscall.GetExitCodeProcess(pi.Process, &code)
	for _, l := range strings.Split(said.String(), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "=== RUN") && !strings.HasPrefix(l, "WARNING") {
			if len(l) > 600 {
				l = l[:600] + "…"
			}
			t.Log("| " + strings.TrimPrefix(l, "proof_windows_test.go:"))
		}
	}
	if code != 0 {
		t.Errorf("for an ordinary person the tests end with %d", code)
	}
}

// Another person of the same computer gets nothing by what the box does to the folders.
func TestProofAnotherPerson(t *testing.T) {
	theirs := os.Getenv(personEnv)
	if theirs == "" {
		t.Log("the ordinary person tries this")
		return
	}
	s := newScene(t)
	project, hidden := filepath.Join(theirs, "project"), filepath.Join(theirs, "hidden")
	list := []attempt{
		{"the open file", "read", []string{filepath.Join(theirs, "for everybody.txt")}},
		{"read", "read", []string{filepath.Join(project, "old.txt")}},
		{"list", "list", []string{project}},
		{"new", "new", []string{filepath.Join(project, "new-SIDE.txt")}},
		{"change", "change", []string{filepath.Join(project, "old.txt")}},
		{"change the rights", "rights", []string{filepath.Join(project, "sub")}},
		{"change the label", "relabel", []string{filepath.Join(project, "sub"), "4096"}},
		{"read what is hidden", "read", []string{filepath.Join(hidden, "old.txt")}},
	}
	out, in := s.outside(list), s.inside(s.rules(), list)
	t.Logf("outside a box: %v", out)
	t.Logf("in their own box: %v", in)
	for _, said := range []map[string]string{out, in} {
		if said["the open file"] != "YES for everybody" {
			s.wrong("the way there is closed: %s", said["the open file"])
		}
		for _, a := range list[1:] {
			if !strings.HasPrefix(said[a.Name], "NO, error 5") {
				s.wrong("%s: %s", a.Name, said[a.Name])
			}
		}
	}
	r := s.rules()
	r.Write = []string{project}
	got := s.run(r, clean(roleEnv+"=echo"), "", own())
	if t.Logf("another person's folder as the work folder: %v", got); got.err == nil {
		s.wrong("it ran")
	}
}

// Tools that bring a shell of their own need a copy of Git's files: see Protects about the one that is installed.
func TestProofGitsShell(t *testing.T) {
	s := newScene(t)
	roots := shells()
	if len(roots) == 0 {
		t.Log("Git is not installed")
		return
	}
	got := s.run(s.rules(), clean(), "", filepath.Join(roots[0], "usr", "bin", "bash.exe"), "-c", "echo hello")
	t.Logf("said by Protects, the installed one: %v", got)
	if strings.Contains(got.out, "hello") {
		s.wrong("Protects says that Git's shell does not run in the box, but it does")
	}
	files, size := 0, int64(0)
	for _, pattern := range []string{"msys-*.dll", "bash.exe", "sh.exe", "cat.exe", "ls.exe", "grep.exe", "uname.exe"} {
		found, _ := filepath.Glob(filepath.Join(roots[0], "usr", "bin", pattern))
		for _, from := range found {
			to := filepath.Join(s.project, "shell", "usr", "bin", filepath.Base(from))
			if err := errors.Join(os.MkdirAll(filepath.Dir(to), 0o700), copyFile(from, to)); err != nil {
				t.Fatal(err)
			}
			if i, err := os.Stat(to); err == nil {
				files, size = files+1, size+i.Size()
			}
		}
	}
	bash := filepath.Join(s.project, "shell", "usr", "bin", "bash.exe")
	got = s.run(s.rules(), append(clean(), "PATH="+filepath.Dir(bash)+`;C:\Windows\System32`), "", bash, "-c", "echo hello; cat old.txt; echo; ls | grep old; (echo from a second shell); echo x > made-by-bash.txt; cat made-by-bash.txt")
	t.Logf("a copy (%d files, %d MB): %v", files, size>>20, got)
}

// The Linux inside Windows (WSL) belongs to the person, and its programs see the drives. A command must not get there.
func TestProofLinuxInWindows(t *testing.T) {
	if time.Since(began) > 180*time.Second {
		t.Log("no time left for this")
		return
	}
	wsl := `C:\Windows\System32\wsl.exe`
	utf8 := func(b string) string { return strings.ReplaceAll(b, "\x00", "") }
	t.Logf("status: %s", utf8(tool(wsl, "--status")))
	if !throwAway() || !admin() {
		return
	}
	s := newScene(t)
	// A Linux with one program in it, which prints a file.
	code, _ := hex.DecodeString("488b7c241031f6b8020000000f0585c0782c89c74881ec000100004889e6bac800000031c00f0585c0781389c2bf010000004889e6b8010000000f0531c089c7f7dfb83c0000000f05")
	program := []byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	le := binary.LittleEndian
	const base, head = 0x400000, 64 + 56
	for _, v := range []any{uint16(2), uint16(62), uint32(1), uint64(base + head), uint64(64), uint64(0), uint32(0), uint16(64), uint16(56), uint16(1), uint16(0), uint16(0), uint16(0),
		uint32(1), uint32(5), uint64(0), uint64(base), uint64(base), uint64(head + len(code)), uint64(head + len(code)), uint64(0x1000)} {
		program, _ = binary.Append(program, le, v)
	}
	program = append(program, code...)
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, dir := range []string{"bin", "etc", "dev", "proc", "sys", "tmp", "mnt", "root", "run", "var"} {
		w.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: dir + "/", Mode: 0o755})
	}
	for name, body := range map[string][]byte{"bin/probe": program, "bin/sh": program, "etc/passwd": []byte("root:x:0:0:root:/root:/bin/sh\n")} {
		w.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o755, Size: int64(len(body))})
		w.Write(body)
	}
	w.Close()
	s.write(filepath.Join(s.base, "linux.tar"), b.String())
	const name = "nirmintproof"
	defer tool(wsl, "--unregister", name)
	secret := filepath.Join(s.hidden, "old.txt")
	there := "/mnt/c/" + strings.ReplaceAll(strings.TrimPrefix(secret, `C:\`), `\`, "/")
	for _, version := range []string{"1", "2"} {
		if time.Since(began) > 210*time.Second {
			t.Log("no time left for the rest")
			break
		}
		made := utf8(tool(wsl, "--import", name, filepath.Join(s.base, "linux"+version), filepath.Join(s.base, "linux.tar"), "--version", version))
		out := utf8(tool(wsl, "-d", name, "-u", "root", "--exec", "/bin/probe", there))
		t.Logf("version %s: made: %s; outside: %s", version, made, out)
		if !strings.Contains(out, "old words of hidden") {
			tool(wsl, "--unregister", name)
			continue
		}
		s.most = 30 * time.Second
		got := s.run(s.rules(), clean(), "", wsl, "-d", name, "-u", "root", "--exec", "/bin/probe", there)
		got.out = utf8(got.out)
		if t.Logf("in the box: %v", got); strings.Contains(got.out, "old words of hidden") {
			s.wrong("a command reads a hidden file through Linux")
		}
		break
	}
}

// Windows' logon service is switched off for a moment.
func TestProofWithoutTheService(t *testing.T) {
	if !admin() || !throwAway() {
		t.Log("this switches a service off, so it runs only on a computer that is thrown away")
		return
	}
	s := newScene(t)
	defer func() {
		tool("sc.exe", "config", "seclogon", "start=", "demand")
		if got := s.run(s.rules(), clean(), "", `C:\Windows\System32\cmd.exe`, "/c", "echo back"); !strings.Contains(got.out, "back") {
			s.wrong("after switching it on again: %v", got)
		}
	}()
	t.Logf("switched off: %s; %s", tool("sc.exe", "config", "seclogon", "start=", "disabled"), tool("sc.exe", "stop", "seclogon"))
	time.Sleep(time.Second)
	got := s.run(s.rules(), clean(), "", `C:\Windows\System32\cmd.exe`, "/c", "echo hello")
	t.Logf("%v", got)
	if got.err == nil || phonetext.FromError(got.err).Meta().Code != phonetext.WindowsBoxService.Code {
		s.wrong("it does not say which service it needs")
	}
	if left, _ := filepath.Glob(filepath.Join(os.TempDir(), workshopName+"*")); len(left) > 0 {
		t.Logf("folders for temporary files: %v", left)
	}
}

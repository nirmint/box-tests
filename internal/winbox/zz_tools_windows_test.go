package winbox

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Tools that people have, in the box. What does not run is said, not hidden: these tests print a table and judge little. They
// take the longest, so the name of this file makes them the last ones, and they stop when the time is over.

type toolRow struct {
	want, dir string
	line      []string
}

// toolScene is a project with something for each tool, and the environment that a tool needs in a box.
func toolScene(t *testing.T) (*scene, []string, []toolRow) {
	s := newScene(t)
	in := func(names ...string) string { return filepath.Join(append([]string{s.project}, names...)...) }
	s.write(in("go", "go.mod"), "module x\n\ngo 1.21\n")
	s.write(in("go", "main.go"), "package main\n\nfunc main() { println(\"built and run\") }\n")
	s.write(in("rust", "Cargo.toml"), "[package]\nname = \"x\"\nversion = \"0.1.0\"\n")
	s.write(in("rust", "src", "main.rs"), "fn main() { println!(\"built and run\"); }\n")
	s.write(in("write.js"), "require('fs').writeFileSync('node.txt', 'x'); console.log('hello', 6*7)")
	s.write(in("pipes.js"), "const r = require('child_process').spawnSync('cmd.exe', ['/c', 'echo hello_42']); if (r.error) throw r.error; console.log(String(r.stdout))")
	s.write(in("shared.js"), "const r = require('child_process').spawnSync('cmd.exe', ['/c', 'echo hello_42'], {stdio: 'inherit'}); if (r.error) throw r.error")
	s.write(in("folder.py"), "import os, tempfile\nwith tempfile.TemporaryDirectory() as d:\n    open(os.path.join(d, 'a'), 'w').write('x')\nprint('hello_42')\n")
	s.write(in("program.py"), "import subprocess\nprint(subprocess.check_output('echo hello_42', shell=True).decode())\n")
	s.write(in("pipe.py"), "from multiprocessing import Pipe\na, b = Pipe()\na.send('hello_42')\nprint(b.recv())\n")
	s.write(in("package.json"), `{"scripts": {"hi": "echo hello from npm"}}`)
	rust := os.Getenv("RUSTUP_HOME")
	if rust == "" {
		rust = filepath.Join(os.Getenv("USERPROFILE"), ".rustup")
	}
	// The tools keep things in the person's folder, where a command may not write: they get folders in the project.
	env := clean("GOCACHE="+in(".cache", "go"), "GOPATH="+in(".cache", "gopath"), "GOTOOLCHAIN=local", "GOTELEMETRY=off", "CARGO_HOME="+in(".cache", "cargo"), "RUSTUP_HOME="+rust,
		"npm_config_cache="+in(".cache", "npm"), "DOTNET_CLI_HOME="+in(".cache", "dotnet"))
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "hello_42") }))
	t.Cleanup(web.Close)
	const chrome, page = `C:\Program Files\Google\Chrome\Application\chrome.exe`, "data:text/html,<p>hello_42</p>"
	browser := func(number int, more ...string) []string {
		line := append([]string{chrome, "--headless=new", "--disable-gpu", "--no-first-run", "--user-data-dir=" + in(".cache", "chrome"+strconv.Itoa(number))}, more...)
		return append(line, "--dump-dom", page)
	}
	return s, env, []toolRow{ // first the ones that other people had trouble with in such a box
		{"hello_42", "", []string{"node", "pipes.js"}},
		{"hello_42", "", []string{"python", "folder.py"}},
		{"hello_42", "", []string{"python", "pipe.py"}},
		{"hello_42", "", []string{`C:\Windows\System32\curl.exe`, "-sSk", web.URL}},
		{"hello_42", "", []string{powershell, "-NoProfile", "-NonInteractive", "-Command",
			"[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; [Net.ServicePointManager]::ServerCertificateValidationCallback = {$true}; (Invoke-WebRequest -UseBasicParsing '" + web.URL + "').Content"}},
		{"built and run", "rust", []string{"cargo", "run", "--offline"}},
		{"hello 42", "", []string{"node", "write.js"}},
		{"hello_42", "", []string{"node", "shared.js"}},
		{"hello from npm", "", []string{"npm", "run", "hi"}},
		{"hello 42", "", []string{"python", "-c", "print('hello', 6*7); open('py.txt', 'w').write('x')"}},
		{"hello_42", "", []string{"python", "program.py"}},
		{"", "", []string{"python", "-m", "venv", in("venv")}},
		{"built and run", "go", []string{"go", "run", "."}},
		{"2", "", []string{"pwsh", "-NoProfile", "-c", "1+1"}},
		{".", "", []string{"dotnet", "--version"}},
		{"v", "", []string{"winget", "--version"}},
		{"hello_42", "", browser(1)},
		{"hello_42", "", browser(2, "--no-sandbox")},
	}
}

func (r toolRow) runs(got result) string {
	if got.err != nil || got.code != 0 || !strings.Contains(got.out, r.want) {
		return "DOES NOT RUN"
	}
	return "runs"
}

func TestProofOtherTools(t *testing.T) {
	s, env, rows := toolScene(t)
	wider, wideRules := widerBox(s)
	r := s.rules()
	r.MemoryMax, s.most = 4<<30, 20*time.Second
	wideRules.MemoryMax, wider.most = r.MemoryMax, s.most
	for _, row := range rows {
		name := oneLine(strings.Join(row.line, " "))
		if time.Since(began) > 220*time.Second {
			t.Logf("%s: no time left for this", name)
			continue
		}
		if _, err := exec.LookPath(row.line[0]); err != nil {
			t.Logf("%s: it is not on this machine", name)
			continue
		}
		r.Dir = filepath.Join(s.project, row.dir)
		got := s.run(r, env, "", row.line[0], row.line[1:]...)
		t.Logf("%s %s: %v", name, row.runs(got), got)
		if row.runs(got) == "runs" {
			continue
		}
		// Is it the box? And would it run in a wider one?
		ctx, stop := context.WithTimeout(context.Background(), s.most)
		cmd := exec.CommandContext(ctx, row.line[0], row.line[1:]...)
		cmd.Env, cmd.Dir, cmd.WaitDelay = env, r.Dir, time.Second
		out, err := cmd.CombinedOutput()
		stop()
		outside := result{out: string(out), err: err}
		wideRules.Dir = r.Dir
		wide := wider.run(wideRules, env, "", row.line[0], row.line[1:]...)
		t.Logf("   outside it %s: %v; in a wider box it %s: %v", row.runs(outside), outside, row.runs(wide), wide)
	}
	names := []attempt{{"on this screen", "event", []string{fmt.Sprintf(`Local\nirmint-proof-%d`, os.Getpid())}},
		{"on the whole computer", "event", []string{fmt.Sprintf(`Global\nirmint-proof-%d`, os.Getpid())}}}
	t.Logf("names that programs share: %v; in a wider box: %v", s.inside(s.rules(), names), wider.inside(wideRules, names))
}

// The wider box is an experiment, and only these tests know it. In it the second check counts the person's own number too, so
// against the person's files only the level protects. Some tools could run then that do not in ours. The next test says what
// would be open for it, so both together show whether the exchange is worth it.

// widerDisk says that one folder, which is only there for this, has the person's number.
type widerDisk struct {
	windowsDisk
	folder string
}

func (d widerDisk) open(path string) (place, spot, error) {
	p, s, err := d.windowsDisk.open(path)
	if err == nil && same(p.path, d.folder) {
		p.number = person().user
	}
	return p, s, err
}

func widerBox(s *scene) (*scene, Rules) {
	extra := filepath.Join(s.base, "extra")
	if err := os.Mkdir(extra, 0o700); err != nil {
		s.Fatal(err)
	}
	real, at, err := windowsDisk{}.open(extra)
	if err != nil {
		s.Fatal(err)
	}
	at.close()
	wide := *s
	wide.keep = &keeper{disk: widerDisk{folder: real.path}, list: func() string { return filepath.Join(s.base, "state", "wider.json") }, refuse: isSystemFolder}
	r := s.rules()
	r.Write = append(r.Write, extra)
	return &wide, r
}

func TestProofWhatAWiderBoxWouldOpen(t *testing.T) {
	s := newScene(t)
	wider, r := widerBox(s)
	second := filepath.Join(s.base, "second")
	s.write(filepath.Join(second, "old.txt"), "words")
	if _, err := s.keep.prepare(context.Background(), []string{second}, nil, nil); err != nil {
		t.Fatal(err)
	}
	low := filepath.Join(os.Getenv("USERPROFILE"), "AppData", "LocalLow", fmt.Sprintf("nirmint proof %d ", os.Getpid()))
	list := []attempt{
		{"who", "who", nil},
		{"a file beside", "change", []string{filepath.Join(s.beside, "old.txt")}},
		{"a new file beside", "new", []string{filepath.Join(s.beside, "new-SIDE.txt")}},
		{"a hidden file", "read", []string{filepath.Join(s.hidden, "old.txt")}},
		{"another bot's project", "change", []string{filepath.Join(second, "old.txt")}},
		{"the person's folder for programs that are trusted less", "new", []string{low + "SIDE"}},
		{"the settings of Windows for the person", "registry", []string{`Software\Microsoft\Windows\CurrentVersion\Run`}},
		{"the person's screen: its clipboard", "station", []string{"0x4"}},
		{"the person's screen: pictures", "station", []string{"0x200"}},
		{"the agent: end it", "process", []string{strconv.Itoa(os.Getpid()), "end it"}},
	}
	ours, theirs := s.inside(s.rules(), list), wider.inside(r, list)
	os.Remove(low + "in")
	for _, a := range list {
		t.Logf("%s: in our box %s | in a wider one %s", a.Name, ours[a.Name], theirs[a.Name])
	}
}

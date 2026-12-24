package winbox

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"nirmint/internal/phonetext"
)

// The rights on folders, tried on a drive in memory: on every system, and with the power cut at every single change.

const (
	home    = `C:\Users\ana`
	project = home + `\code\shop`
	secrets = home + `\.ssh`
	agent   = home + `\.nirmint-agent`
)

// computer is a drive with a project, a folder with keys and the agent's own folder.
func computer(t *testing.T) (*drive, *keeper) {
	d := newDrive(t)
	d.make(project+`\main.go`, project+`\web\index.html`, project+`\web\img\a.png`, project+`\web\img\b.png`, project+`\empty\`,
		home+`\code\other\note.txt`, home+`\letter.txt`,
		secrets+`\id_rsa`, secrets+`\old\id_dsa`,
		agent+`\vault.json`, agent+`\state\chats.jsonl`, agent+`\mcp\work\web\cache.txt`, agent+`\mcp\work\mail\token.txt`, agent+`\mcp\servers.json`)
	return d, newKeeper(d, filepath.Join(t.TempDir(), "state", "windows_box.json"))
}

func newKeeper(d *drive, list string) *keeper {
	return &keeper{disk: d, list: func() string { return list }, refuse: func(path string) bool { return same(path, home) }}
}

func (k *keeper) must(t *testing.T, write, hide []string) []string {
	t.Helper()
	numbers, err := k.prepare(context.Background(), write, hide, nil)
	if err != nil {
		t.Fatal(err)
	}
	return numbers
}

// want compares what a command may do: r = read, w = change, - = neither, and D = it may be deleted although it may not be changed.
func (d *drive) want(t *testing.T, numbers []string, what map[string]string) {
	t.Helper()
	for _, path := range slices.Sorted(maps.Keys(what)) {
		read, change, remove := d.box(path, numbers...)
		got := ""
		if read {
			got += "r"
		}
		if change {
			got += "w"
		} else if remove {
			got += "D"
		}
		if got == "" {
			got = "-"
		}
		if got != what[path] {
			t.Errorf("%s: a command may %q, want %q (%s)", path, got, what[path], words(d.node(path).have))
		}
	}
}

func TestACommandChangesOnlyItsFolder(t *testing.T) {
	d, k := computer(t)
	before := d.all("C:")
	numbers := k.must(t, []string{project}, []string{secrets, agent, home + `\.aws`})
	d.make(project+`\web\new.txt`, project+`\new\deep\er.txt`, secrets+`\new_key`, home+`\code\other\new.txt`)
	d.want(t, numbers, map[string]string{
		project: "rw", project + `\main.go`: "rw", project + `\web\img\a.png`: "rw", project + `\empty`: "rw",
		project + `\web\new.txt`: "rw", project + `\new\deep\er.txt`: "rw",
		home + `\code\other\note.txt`: "r", home + `\code\other\new.txt`: "r", home + `\letter.txt`: "r", home + `\code`: "r", home: "r",
		secrets: "-", secrets + `\id_rsa`: "-", secrets + `\old\id_dsa`: "-", secrets + `\new_key`: "-", secrets + `\old`: "-",
		agent: "-", agent + `\vault.json`: "-", agent + `\state\chats.jsonl`: "-", agent + `\mcp\work\mail\token.txt`: "-",
	})
	d.want(t, []string{"S-1-9-1518267-1-1-1-1"}, map[string]string{project + `\main.go`: "r"}) // another bot's command

	for _, path := range []string{project, secrets, agent} {
		if err := k.release(context.Background(), path, nil); err != nil {
			t.Fatal(err)
		}
	}
	after := d.all("C:")
	for path, was := range before {
		if after[path] != was {
			t.Errorf("%s was\n%s, and is now\n%s", path, was, after[path])
		}
	}
	for path, is := range after {
		if strings.Contains(is, family) || strings.Contains(is, "S-1-16-") {
			t.Errorf("%s still has %s", path, is)
		}
	}
	if f, err := k.read(); err != nil || len(f.Work)+len(f.Hidden)+len(f.Leaving) != 0 {
		t.Errorf("the list still has %+v (%v)", f, err)
	}
}

// A second command starts at once: only the hidden folders are looked at, and in them only what is new.
func TestASecondStartIsQuick(t *testing.T) {
	d, k := computer(t)
	for i := range 200 {
		d.make(project+`\many\`+strings.Repeat("x", i+1), secrets+`\many\`+strings.Repeat("y", i+1))
	}
	k.must(t, []string{project}, []string{secrets})
	first := d.opened
	d.opened, d.left = 0, 0 // the power goes with the first change: there must be none
	numbers := k.must(t, []string{project}, []string{secrets})
	if d.opened > 20 || first < 400 {
		t.Errorf("the second start opened %d files, the first one %d", d.opened, first)
	}

	// A file that was moved in keeps its rights: the next start finds it.
	d.left = -1
	d.make(home+`\Downloads\key.pem`, home+`\Downloads\pack\deep\key.pem`)
	d.move(home+`\Downloads\key.pem`, secrets+`\key.pem`)
	d.move(home+`\Downloads\pack`, secrets+`\pack`)
	d.want(t, numbers, map[string]string{secrets + `\key.pem`: "r", secrets + `\pack\deep\key.pem`: "r"})
	numbers = k.must(t, []string{project}, []string{secrets})
	d.want(t, numbers, map[string]string{secrets + `\key.pem`: "-", secrets + `\pack\deep\key.pem`: "-", secrets + `\pack`: "-"})
}

// The same for a work folder. A thing that comes from a hidden folder could not even be read.
func TestWhatIsMovedIntoAWorkFolder(t *testing.T) {
	d, k := computer(t)
	other := home + `\code\other`
	k.must(t, []string{project, other}, []string{secrets, project + `\keys`})
	numbers := k.must(t, []string{project}, []string{secrets})
	d.make(home+`\Downloads\a.txt`, home+`\Downloads\pack\deep\b.txt`, home+`\Downloads\second.txt`, home+`\Downloads\foreign.txt`, project+`\web\old.txt`)
	d.move(home+`\Downloads\a.txt`, project+`\a.txt`)
	d.move(home+`\Downloads\pack`, project+`\pack`)
	d.move(secrets+`\id_rsa`, project+`\from-secrets`)
	d.move(other+`\note.txt`, project+`\from-other`)
	d.move(home+`\Downloads\second.txt`, project+`\second.txt`)
	d.move(home+`\Downloads\foreign.txt`, project+`\foreign.txt`)
	d.node(project + `\second.txt`).names = 2
	d.node(project + `\foreign.txt`).foreign = true
	d.want(t, numbers, map[string]string{project + `\a.txt`: "rD", project + `\pack\deep\b.txt`: "r", project + `\from-secrets`: "D"})
	theirs := folderNumber(0xC0C0, d.node(other).id)

	k.must(t, []string{project}, []string{secrets})
	d.want(t, numbers, map[string]string{
		project + `\a.txt`: "rw", project + `\pack`: "rw", project + `\pack\deep\b.txt`: "rw", project + `\from-secrets`: "rw", project + `\from-other`: "rw",
		project + `\second.txt`: "rD", project + `\foreign.txt`: "rD", secrets + `\old\id_dsa`: "-",
	})
	d.want(t, []string{theirs}, map[string]string{project + `\from-other`: "r", project + `\a.txt`: "r"})

	// The power goes at each change in turn: whatever was not done is done at a later start.
	for at := 0; ; at++ {
		pack := fmt.Sprintf(`\pack%d`, at)
		d.make(home + `\Downloads` + pack + `\deep\b.txt`)
		d.make(home + `\Downloads` + pack + `\c.txt`)
		d.move(home+`\Downloads`+pack, project+pack)
		d.left = at
		cut := func() (cut bool) {
			defer func() { cut = recover() == errPower }()
			k.must(t, []string{project}, []string{secrets})
			return false
		}()
		d.left = -1
		k = newKeeper(d, k.list())
		k.must(t, []string{project}, []string{secrets})
		d.want(t, numbers, map[string]string{project + pack: "rw", project + pack + `\deep`: "rw", project + pack + `\deep\b.txt`: "rw", project + pack + `\c.txt`: "rw"})
		if !cut {
			if at != 4 {
				t.Errorf("the folder took %d changes, not 4", at)
			}
			break
		}
	}
}

// Some drives have no number for a file. Such files are looked at each time, and one is never taken for another.
func TestFilesWithoutANumber(t *testing.T) {
	d, k := computer(t)
	for _, path := range []string{`\id_rsa`, `\old`, `\old\id_dsa`} {
		d.node(secrets + path).id = 0
	}
	k.must(t, []string{project}, []string{secrets})
	d.make(home+`\Downloads\key.pem`, home+`\Downloads\main.go`)
	for from, to := range map[string]string{`\key.pem`: secrets + `\key.pem`, `\main.go`: project + `\moved.go`} {
		d.node(home + `\Downloads` + from).id = 0
		d.move(home+`\Downloads`+from, to)
	}
	numbers := k.must(t, []string{project}, []string{secrets})
	d.want(t, numbers, map[string]string{secrets + `\id_rsa`: "-", secrets + `\old`: "-", secrets + `\old\id_dsa`: "-", secrets + `\key.pem`: "-",
		project + `\main.go`: "rw", project + `\moved.go`: "rw"})
}

func TestTheCloserRuleWins(t *testing.T) {
	d, k := computer(t)
	d.make(project+`\.env`, project+`\keys\live.txt`, project+`\keys\public\readme.txt`)
	work := agent + `\mcp\work\web`
	numbers := k.must(t, []string{project, work, project + `\keys\public`}, []string{agent, project + `\keys`, project + `\.env`, project})
	d.make(work+`\npm\x.js`, agent+`\mcp\work\new.txt`, project+`\web\later.txt`)
	d.want(t, numbers, map[string]string{
		work: "rw", work + `\cache.txt`: "rw", work + `\npm\x.js`: "rw",
		agent: "-", agent + `\mcp`: "-", agent + `\mcp\work`: "-", agent + `\mcp\servers.json`: "-", agent + `\mcp\work\new.txt`: "-",
		agent + `\mcp\work\mail`: "-", agent + `\mcp\work\mail\token.txt`: "-",
		project: "rw", project + `\web\later.txt`: "rw", project + `\web\img\a.png`: "rw",
		// Nobody may take a hidden thing away and put his own there.
		project + `\.env`: "-", project + `\keys`: "-", project + `\keys\live.txt`: "-",
		project + `\keys\public`: "rw", project + `\keys\public\readme.txt`: "rw",
	})
	// The folders on the way to a work folder can be asked for, but not listed.
	for path, way := range map[string]bool{agent: true, agent + `\mcp`: true, agent + `\mcp\work`: true, project + `\keys`: true,
		agent + `\state`: false, agent + `\mcp\work\mail`: false} {
		e, _ := d.node(path).have.here()
		if ask := e.mask&noRun == 0; ask != way {
			t.Errorf("%s: can be asked for: %v, want %v (%s)", path, ask, way, words(d.node(path).have))
		}
	}

	// Taking the project back leaves the hidden folder in it closed, and that one can be taken back alone.
	if err := k.release(context.Background(), project, nil); err != nil {
		t.Fatal(err)
	}
	d.want(t, numbers, map[string]string{project: "r", project + `\main.go`: "r", project + `\.env`: "-", project + `\keys\live.txt`: "-",
		project + `\keys\public\readme.txt`: "rw", work + `\cache.txt`: "rw"})
	if err := k.release(context.Background(), project+`\keys`, nil); err != nil {
		t.Fatal(err)
	}
	d.want(t, numbers, map[string]string{project + `\keys\live.txt`: "r", project + `\keys\public\readme.txt`: "rw", project + `\.env`: "-"})
}

// What the power can do: at the next start everything is finished or undone, wherever it was cut.
func TestPowerCut(t *testing.T) {
	ctx := context.Background()
	write, hide := []string{project, agent + `\mcp\work\web`}, []string{agent, project + `\web\img`}
	cut := func(d *drive, after int, do func()) (went bool) {
		d.left = after
		defer func() {
			d.left = -1
			if r := recover(); r == errPower {
				went = true
			} else if r != nil {
				panic(r)
			}
		}()
		do()
		return false
	}
	clean, k := computer(t)
	untouched := clean.all("C:")
	numbers := k.must(t, write, hide)
	given := clean.all("C:")

	cuts := 0
	for n := 0; ; n++ {
		d, k := computer(t)
		if !cut(d, n, func() { k.prepare(ctx, write, hide, nil) }) {
			break
		}
		cuts++
		again := newKeeper(d, k.list())
		for _, w := range write { // what is to be hidden in it is closed later, and no command runs before that
			if p, s, err := d.open(w); err != nil || again.ready(p) && !allGiven(s, p, hide) {
				t.Fatalf("cut before change %d: %s says it is done, and it is not (%v)", n, w, err)
			}
		}
		// The agent starts, and nobody ever works in the project again: it must not stay half done.
		if err := again.resume(ctx); err != nil {
			t.Fatal(err)
		}
		f, _ := again.read()
		for _, w := range f.Work {
			if p, s, _ := d.open(w); !again.ready(p) || !allGiven(s, p, nil) {
				t.Fatalf("cut before change %d: %s is still half done after a new start", n, w)
			}
		}
		// The next command.
		if got := again.must(t, write, hide); !slices.Equal(got, numbers) {
			t.Fatalf("cut before change %d: the numbers are %v, want %v", n, got, numbers)
		}
		if got := d.all("C:"); !maps.Equal(got, given) {
			t.Fatalf("cut before change %d: not the same as without a cut", n)
		}
	}
	for n := 0; ; n++ {
		d, k := computer(t)
		k.must(t, write, hide)
		went := cut(d, n, func() {
			for _, path := range slices.Concat(write, hide) {
				if err := k.release(ctx, path, nil); err != nil {
					t.Fatal(err)
				}
			}
		})
		if !went {
			if got := d.all("C:"); !maps.Equal(got, untouched) {
				t.Fatal("not everything was taken back")
			}
			break
		}
		cuts++
		again := newKeeper(d, k.list())
		if err := again.resume(ctx); err != nil {
			t.Fatal(err)
		}
		if f, _ := again.read(); len(f.Leaving) != 0 {
			t.Fatalf("cut before change %d: still being taken back: %v", n, f.Leaving)
		}
		for _, path := range slices.Concat(write, hide) {
			if err := again.release(ctx, path, nil); err != nil {
				t.Fatal(err)
			}
		}
		if got := d.all("C:"); !maps.Equal(got, untouched) {
			t.Fatalf("cut before change %d of taking back: something stayed", n)
		}
	}
	if cuts < 40 {
		t.Errorf("the power was cut only %d times", cuts)
	}
}

func allGiven(s spot, p place, not []string) bool {
	ok := true
	walk{
		before: func(path string, _ item) step {
			if has(not, path) {
				return leave
			}
			return look
		},
		look: func(_ string, _ item, s spot, _ rights) (rights, error) {
			r, err := s.rights()
			ok = ok && (r.has(p.number) && r.lowered() || r.hidden())
			return r, err
		},
		failed: func(string, item, spot, error) error { ok = false; return nil },
	}.through(context.Background(), p.path, s, rights{})
	return ok
}

// A command may put links into its folder. Nobody follows them, and a folder that is itself a link is no work folder.
func TestLinksLeadNowhere(t *testing.T) {
	d, k := computer(t)
	d.link(project+`\web\out`, home+`\code\other`)
	d.link(home+`\short`, project)
	d.link(home+`\.gnupg`, home+`\code\other`)
	numbers := k.must(t, []string{project}, nil)
	d.want(t, numbers, map[string]string{home + `\code\other`: "r", home + `\code\other\note.txt`: "r", project + `\web\img\a.png`: "rw"})
	_, err := k.prepare(context.Background(), []string{home + `\short`}, nil, nil)
	if got := phonetext.FromError(err).Meta().Code; got != phonetext.WindowsBoxLink.Code {
		t.Errorf("a link as the work folder: %v (%s)", err, got)
	}
	d.link(home+`\code\way`, home+`\code`)
	_, err = k.prepare(context.Background(), []string{home + `\code\way\shop`}, nil, nil)
	if got := phonetext.FromError(err).Meta().Code; got != phonetext.WindowsBoxLink.Code {
		t.Errorf("a link on the way to the work folder: %v (%s)", err, got)
	}
	// What a hidden link leads to is what gets hidden.
	numbers = k.must(t, []string{project}, []string{home + `\.gnupg`})
	d.want(t, numbers, map[string]string{home + `\code\other\note.txt`: "-", project + `\main.go`: "rw"})

	// A short name is no link.
	d.short = map[string]string{`\SHOP~1`: `\shop`}
	d.node(home + `\code`).files["shop~1"] = d.node(project)
	if _, err := k.prepare(context.Background(), []string{home + `\code\SHOP~1`}, nil, nil); err != nil {
		t.Errorf("a short name: %v", err)
	}
}

// While the rights are given, a command that runs already swaps a folder for a link to a place outside.
func TestAFolderSwappedInTheMiddle(t *testing.T) {
	d, k := computer(t)
	d.during = func(name string) {
		if name == "empty" { // the next one is "main.go", then "web"
			d.move(project+`\web`, home+`\taken`)
			d.link(project+`\web`, home+`\code\other`)
		}
	}
	numbers := k.must(t, []string{project}, nil)
	d.want(t, numbers, map[string]string{home + `\code\other\note.txt`: "r", home + `\code\other`: "r"})

	// The work folder itself: between looking for it and opening it, another one takes its place.
	place, s, err := d.open(home + `\code\other`)
	if err != nil {
		t.Fatal(err)
	}
	s.close()
	d.during = nil
	d.move(home+`\code\other`, home+`\away`)
	d.make(home + `\code\other\not mine.txt`)
	if err := k.give(context.Background(), place, folders{Work: []string{place.path}}, func() {}); err == nil {
		t.Error("another folder got the rights that were meant for the first one")
	}
	d.want(t, []string{place.number}, map[string]string{home + `\code\other\not mine.txt`: "r"})
}

// A hidden folder in a project stays closed and in its place, also when the project is given anew for a bot that hides nothing.
func TestAHiddenFolderInAProjectStays(t *testing.T) {
	d, k := computer(t)
	k.must(t, []string{project}, []string{project + `\web`})
	if err := k.release(context.Background(), project, nil); err != nil {
		t.Fatal(err)
	}
	numbers := k.must(t, []string{project}, nil)
	d.want(t, numbers, map[string]string{project + `\web`: "-", project + `\web\index.html`: "-", project + `\main.go`: "rw"})
}

func TestWhatStaysAsItIs(t *testing.T) {
	d, k := computer(t)
	d.node(project + `\web\img\a.png`).names = 2
	d.node(project + `\web\img\b.png`).foreign = true
	d.node(project + `\web`).have.control |= listAlone
	d.node(project+`\empty`).have.noList, d.node(project+`\empty`).have.list = true, nil
	d.node(project + `\main.go`).have.labels = []entry{newLabel(0, noChange, 0x1000)}
	numbers := k.must(t, []string{project}, nil)
	d.want(t, numbers, map[string]string{
		// Its other name may lie outside the folder: not changed, but it can be deleted here.
		project + `\web\img\a.png`: "rD", project + `\web\img\b.png`: "rD",
		project + `\web\index.html`: "rw", project + `\empty`: "rw", project + `\main.go`: "rw",
	})
	if r := d.node(project + `\empty`).have; !r.noList {
		t.Errorf("a folder without a list was open to everybody and has now %s", words(r))
	}
	for _, e := range d.node(project + `\web`).have.list {
		if strings.HasPrefix(e.who, family) && e.flags&fromAbove != 0 {
			t.Errorf("web takes nothing from above, and our right looks as if it came from there")
		}
	}
	if err := k.release(context.Background(), project, nil); err != nil {
		t.Fatal(err)
	}
	if e, ok := d.node(project + `\main.go`).have.here(); !ok || e.level() != 0x1000 {
		t.Errorf("a label that was there before is gone")
	}
}

func TestFoldersThatNobodyGets(t *testing.T) {
	d, k := computer(t)
	d.make(`C:\Program Files\x\y.dll`)
	d.node(`C:\Program Files`).foreign = true
	ctx := context.Background()
	for _, c := range []struct {
		write, hide []string
		want        phonetext.Entry
	}{
		{[]string{home}, nil, phonetext.WindowsBoxSystem},
		{[]string{home + `\nothing`}, nil, phonetext.WindowsBoxMissing},
		{[]string{project + `\main.go`}, nil, phonetext.WindowsBoxMissing},
		{[]string{`C:\Program Files`}, nil, phonetext.WindowsBoxOwner},
		{nil, []string{`C:\Program Files`}, phonetext.WindowsBoxCannotHide},
	} {
		_, err := k.prepare(ctx, c.write, c.hide, nil)
		if err == nil || phonetext.FromError(err).Meta().Code != c.want.Code {
			t.Errorf("work in %v, hide %v: %v, want %s", c.write, c.hide, err, c.want.Code)
		}
	}
	// One file of a hidden folder that cannot be closed is enough: the command does not run.
	d.node(secrets + `\old\id_dsa`).foreign = true
	_, err := k.prepare(ctx, []string{project}, []string{secrets}, nil)
	if err == nil || !strings.Contains(err.Error(), "id_dsa") {
		t.Errorf("a file that cannot be hidden: %v", err)
	}
	// Unless this person cannot read it either: then no command of this person can.
	d.node(secrets + `\old\id_dsa`).secret = true
	k.must(t, []string{project}, []string{secrets})
}

// There is one label for the boxes of all bots, so a folder cannot be hidden from one and open for another.
func TestHiddenFromOneIsHiddenFromAll(t *testing.T) {
	_, k := computer(t)
	ctx := context.Background()
	k.must(t, []string{project}, []string{agent, project + `\web`})
	for _, c := range []struct {
		write, hide []string
		ok          bool
	}{
		{[]string{project + `\web`}, nil, false},
		{[]string{project + `\web\img`}, nil, false},
		{[]string{project + `\web\img`}, []string{project + `\web`}, true},
		{[]string{agent + `\mcp\work\web`}, nil, false},
		{[]string{agent + `\mcp\work\web`}, []string{agent}, true},
		{nil, []string{project}, false},
		{[]string{project}, []string{project}, true}, // the caller chose it to work in
		{[]string{home + `\code\other`}, []string{secrets}, true},
	} {
		_, err := k.prepare(ctx, c.write, c.hide, nil)
		if (err == nil) != c.ok || err != nil && phonetext.FromError(err).Meta().Code != phonetext.WindowsBoxHidden.Code {
			t.Errorf("work in %v, hide %v: %v, want ok: %v", c.write, c.hide, err, c.ok)
		}
	}
	if err := k.release(ctx, project+`\web`, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := k.prepare(ctx, []string{project + `\web`}, nil, nil); err != nil {
		t.Errorf("after it was taken back: %v", err)
	}
}

// A copy of a project takes the rights along. The commands of the first one must not work in it.
func TestACopyIsAnotherFolder(t *testing.T) {
	d, k := computer(t)
	first := k.must(t, []string{project}, nil)
	d.make(home + `\copy\main.go`)
	d.node(home + `\copy`).have = d.node(project).have
	d.node(home + `\copy\main.go`).have = d.node(project + `\main.go`).have
	second := k.must(t, []string{home + `\copy`}, nil)
	d.want(t, first, map[string]string{home + `\copy\main.go`: "r", project + `\main.go`: "rw"})
	d.want(t, second, map[string]string{home + `\copy\main.go`: "rw", project + `\main.go`: "r"})
	if slices.Equal(first, second) {
		t.Error("both have the same number")
	}
}

func TestProgressNumber(t *testing.T) {
	d, k := computer(t)
	for i := range 450 {
		d.make(project + `\many\` + strings.Repeat("x", i+1))
	}
	var seen [][2]int
	tell := func(done, total int) { seen = append(seen, [2]int{done, total}) }
	if _, err := k.prepare(context.Background(), []string{project}, []string{secrets}, tell); err != nil {
		t.Fatal(err)
	}
	last := seen[len(seen)-1]
	if len(seen) < 5 || seen[0][0] != 0 || last[0] != last[1] || last[1] != 450+8+3 {
		t.Errorf("the progress was %v", seen)
	}
	for i := 1; i < len(seen); i++ {
		if seen[i][0] <= seen[i-1][0] || seen[i][1] != last[1] {
			t.Errorf("the progress was %v", seen)
			break
		}
	}
	seen = nil
	if err := k.release(context.Background(), project, tell); err != nil || len(seen) < 5 || seen[len(seen)-1][0] != seen[len(seen)-1][1] {
		t.Errorf("taking back: %v, the progress was %v", err, seen)
	}
}

// Somebody stops the first walk through a big project: the next one goes on.
func TestStoppedInTheMiddle(t *testing.T) {
	d, k := computer(t)
	ctx, stop := context.WithCancel(context.Background())
	d.during = func(string) { stop() }
	if _, err := k.prepare(ctx, []string{project}, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("stopped: %v", err)
	}
	d.during = nil
	numbers := k.must(t, []string{project}, nil)
	d.want(t, numbers, map[string]string{project + `\web\img\b.png`: "rw", project + `\main.go`: "rw"})
}

func TestADamagedListOfFolders(t *testing.T) {
	d, k := computer(t)
	k.must(t, []string{project}, []string{agent})
	if err := os.WriteFile(k.list(), []byte("{\"work\": ["), 0o600); err != nil {
		t.Fatal(err)
	}
	numbers := k.must(t, []string{project}, []string{agent})
	d.want(t, numbers, map[string]string{project + `\main.go`: "rw", agent + `\vault.json`: "-"})
	if _, err := os.Stat(k.list() + ".damaged"); err != nil {
		t.Errorf("the damaged list was not kept: %v", err)
	}
}

func TestAFolderThatIsGone(t *testing.T) {
	d, k := computer(t)
	k.must(t, []string{project}, []string{secrets})
	delete(d.node(home+`\code`).files, "shop")
	if err := k.resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f, _ := k.read(); len(f.Work) != 0 || len(f.Hidden) != 1 {
		t.Errorf("the list is %+v", f)
	}
	delete(d.node(home).files, ".ssh")
	if err := k.release(context.Background(), secrets, nil); err != nil {
		t.Fatal(err)
	}
	if f, _ := k.read(); len(f.Hidden) != 0 {
		t.Errorf("the list is %+v", f)
	}
}

func TestWhereSomethingNewWouldBeHidden(t *testing.T) {
	f := folders{Work: []string{project, agent + `\mcp\work\web`, secrets}, Hidden: []string{agent, project + `\keys`, secrets}}
	for path, want := range map[string]bool{
		home: false, project: false, project + `\tmp`: false, project + `\keys`: true, project + `\keys\tmp`: true, project + `\KEYSTONE`: false,
		agent: true, agent + `\tmp`: true, agent + `\mcp\work\web\tmp`: false, agent + `\mcp\work`: true, secrets + `\tmp`: false,
	} {
		if got := f.hides(path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
}

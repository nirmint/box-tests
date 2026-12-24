package winbox

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
)

const windows = `C:\Windows`

// apart takes a line apart by Microsoft's rules, as programs do.
func apart(line string) (args []string) {
	line = strings.TrimLeft(line, " \t")
	first := true
	for line != "" {
		var a strings.Builder
		in, slashes := false, 0
		i := 0
		for ; i < len(line); i++ {
			c := line[i]
			if c == '\\' && !first {
				slashes++
				continue
			}
			if c == '"' && !first {
				a.WriteString(strings.Repeat(`\`, slashes/2))
				if odd := slashes%2 == 1; odd {
					a.WriteByte('"')
				} else {
					in = !in
				}
				slashes = 0
				continue
			}
			a.WriteString(strings.Repeat(`\`, slashes))
			slashes = 0
			if c == '"' { // the name of the program knows no backslash rule
				in = !in
				continue
			}
			if (c == ' ' || c == '\t') && !in {
				break
			}
			a.WriteByte(c)
		}
		a.WriteString(strings.Repeat(`\`, slashes))
		args = append(args, a.String())
		line, first = strings.TrimLeft(line[i:], " \t"), false
	}
	return args
}

func TestEveryArgumentArrivesAsItWas(t *testing.T) {
	const program = `C:\Program Files\a b\tool.exe`
	for _, args := range [][]string{
		nil, {""}, {"", "", "a"}, {"plain", "a b", "a\tb"}, {`say "hello"`, `"`, `""`, `\"`, `\\"`, `a\"b c`},
		{`C:\folder\`, `C:\my folder\`, `C:\my folder\\`, `\`, `\\`}, {"100%", "%PATH%", "a^b", "$HOME", "`x`", "a&b|c>d", "it's"},
		{"two\nlines", "two\r\nlines"}, {"äöü ß 漢字 🙂"}, {"--flag=a b", `--json={"a": "b c\\d"}`, "/c", "*"},
	} {
		got, line, err := commandLine(program, args, windows)
		if err != nil || got != program {
			t.Errorf("%q: %s %v", args, got, err)
		}
		if back := apart(line); !slices.Equal(back, append([]string{program}, args...)) {
			t.Errorf("%q became the line %s, and that is %q", args, line, back)
		}
	}
}

func TestBatchFiles(t *testing.T) {
	const npx = `C:\Program Files\nodejs\npx.cmd`
	program, line, err := commandLine(npx, []string{"-y", "@scope/pkg@1.2.3", "a b", "a&calc", `C:\my folder\`, "", "x=1"}, windows)
	want := `"C:\Windows\System32\cmd.exe" /d /v:off /s /c ""C:\Program Files\nodejs\npx.cmd" -y @scope/pkg@1.2.3 "a b" "a&calc" "C:\my folder\\" "" "x=1""`
	if err != nil || program != `C:\Windows\System32\cmd.exe` || line != want {
		t.Errorf("%s\n%s\nwant\n%s\n%v", program, line, want, err)
	}
	for _, bad := range []string{"%PATH%", `a" & calc & "`, "a\nb", "a\rb", "100%"} {
		if _, line, err := commandLine(npx, []string{bad}, windows); err == nil {
			t.Errorf("%q was handed to a batch file: %s", bad, line)
		}
	}
	if _, _, err := commandLine(`C:\50%\x.bat`, nil, windows); err == nil {
		t.Error("a batch file with a percent sign in its path was started")
	}
	if _, _, err := commandLine(npx, []string{strings.Repeat("a", 8200)}, windows); err == nil {
		t.Error("a line that cmd.exe would cut was accepted")
	}
}

func TestNotTheFullPathOfAProgram(t *testing.T) {
	for _, path := range []string{"", "tool.exe", `\tool.exe`, `C:tool.exe`, `C:\x.bat.`, `C:\x.bat `, `C:\x.bat. .`, `C:\a.txt:x.exe`, `C:\x.bat::$DATA`,
		`C:\a"b.exe`, `C:/x.exe`, "C:\\a\x00.exe", `\\server\share\x.exe`, `\\?\C:\x.exe`} {
		if _, line, err := commandLine(path, nil, windows); err == nil {
			t.Errorf("%q was accepted: %s", path, line)
		}
	}
	if _, _, err := commandLine(`C:\x.exe`, []string{"a\x00b"}, windows); err == nil {
		t.Error("an argument with a zero character was accepted")
	}
	if _, _, err := commandLine(`C:\x.exe`, []string{strings.Repeat("a", 33000)}, windows); err == nil {
		t.Error("a line that is too long was accepted")
	}
}

func TestEnvironment(t *testing.T) {
	b, err := environment([]string{"b=2", "Path=C:\\x", "a=1", "PATH=C:\\ü", "=C:=C:\\work", "EMPTY="}, windows)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(utf16.Decode(b)), "=C:=C:\\work\x00a=1\x00b=2\x00EMPTY=\x00PATH=C:\\ü\x00SystemRoot=C:\\Windows\x00\x00"; got != want {
		t.Errorf("%q\nwant\n%q", got, want)
	}
	if b, _ := environment([]string{"systemroot=D:\\Win"}, windows); string(utf16.Decode(b)) != "systemroot=D:\\Win\x00\x00" {
		t.Errorf("the caller's own SystemRoot does not count: %q", string(utf16.Decode(b)))
	}
	for _, bad := range []string{"", "novalue", "a=\x00", "=x"} {
		if _, err := environment([]string{bad}, windows); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if got := variable([]string{"tmp=1", "TEMP=2", "Tmp=3"}, "TMP"); got != "3" {
		t.Errorf("TMP is %q", got)
	}
}

func TestLetters(t *testing.T) {
	for text, want := range map[string][]uint16{
		"":                 nil,
		"aß漢":              {'a', 0xDF, 0x6F22},
		"🙂":                {0xD83D, 0xDE42},
		"a\xed\xa0\xbdb":   {'a', 0xD83D, 'b'}, // half a pair, as Go keeps it
		"\xed\xb9\x82":     {0xDE42},
		"\xff\xed\xa0":     {0xFFFD, 0xFFFD, 0xFFFD},
		"\xed\x9f\xbf\xee": {0xD7FF, 0xFFFD},
	} {
		if got := letters(text); !slices.Equal(got, want) {
			t.Errorf("%q is %x, want %x", text, got, want)
		}
		if back := fromLetters(want); back != text && utf8.ValidString(back) == utf8.ValidString(text) {
			t.Errorf("%x comes back as %q, want %q", want, back, text)
		}
	}
	for _, half := range []uint16{0xD800, 0xDBFF, 0xDC00, 0xDFFF} { // each name comes back as it was
		for _, u := range [][]uint16{{half}, {half, 'a'}, {'a', half, half}, {half, 0xD83D, 0xDE42}, {0xDE42, 0xD83D}} {
			if got := letters(fromLetters(u)); !slices.Equal(got, u) {
				t.Errorf("%x comes back as %x", u, got)
			}
		}
	}
}

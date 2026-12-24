package winbox

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Windows hands a program one single line, and the program takes it apart again. The rules for that are Microsoft's: spaces
// part the arguments, quotes keep them together, and a backslash counts only in front of a quote.

const (
	longestLine      = 32766 // letters that Windows takes
	longestBatchLine = 8191  // letters that cmd.exe takes
)

// commandLine says which program Windows has to start, and with which line. A batch file is no program: cmd.exe reads it, and
// reads the line with other rules. system is the folder of Windows itself.
func commandLine(path string, args []string, system string) (program, line string, err error) {
	for _, a := range append([]string{path}, args...) {
		if strings.ContainsRune(a, 0) {
			return "", "", errors.New("an argument with a zero character cannot be handed to a program")
		}
	}
	// Windows ignores dots and spaces at the end of a name, and a colon further back means a hidden part of a file.
	name := strings.ToLower(strings.TrimRight(path, ". "))
	if len(path) < 4 || path[1:3] != `:\` || strings.ContainsAny(path[2:], `:"/`) || name != strings.ToLower(path) {
		return "", "", fmt.Errorf("%q is not the full path of a program", path)
	}
	if strings.HasSuffix(name, ".bat") || strings.HasSuffix(name, ".cmd") {
		return batchLine(path, args, system)
	}
	line = `"` + path + `"`
	for _, a := range args {
		line += " " + quote(a)
	}
	if len(letters(line)) > longestLine {
		return "", "", errors.New("the arguments are too long for Windows")
	}
	return path, line, nil
}

func quote(a string) string {
	if a != "" && !strings.ContainsAny(a, " \t\n\v\"") {
		return a
	}
	return quoted(a)
}

func quoted(a string) string {
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for i := range len(a) {
		switch a[i] {
		case '\\':
			slashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes+1))
			slashes = 0
		default:
			slashes = 0
		}
		b.WriteByte(a[i])
	}
	b.WriteString(strings.Repeat(`\`, slashes))
	b.WriteByte('"')
	return b.String()
}

// plainWord needs no quotes for cmd.exe. Batch files compare such words, so they get them as they are.
var plainWord = regexp.MustCompile(`^[A-Za-z0-9_./:\\+#~$@-]+$`)

// batchLine hands a batch file its arguments. In quotes cmd.exe leaves everything alone but the percent sign and the quote, and
// there is no safe way to write those two: such an argument could run another command, so it is refused.
func batchLine(path string, args []string, system string) (program, line string, err error) {
	words := []string{`"` + path + `"`}
	for _, a := range args {
		if strings.ContainsAny(a, "%\"\r\n") {
			return "", "", fmt.Errorf("a batch file cannot take the argument %q safely (it has a percent sign, a quote or a line break): start the program behind %s itself", a, path)
		}
		if !plainWord.MatchString(a) {
			a = quoted(a)
		}
		words = append(words, a)
	}
	if strings.Contains(path, "%") {
		return "", "", fmt.Errorf("a batch file with a percent sign in its path cannot be started safely: %s", path)
	}
	program = system + `\System32\cmd.exe`
	line = `"` + program + `" /d /v:off /s /c "` + strings.Join(words, " ") + `"`
	if len(letters(line)) > longestBatchLine {
		return "", "", errors.New("the arguments are too long for a batch file")
	}
	return program, line, nil
}

// environment is the block of variables that Windows takes: sorted, each name once (the last one counts, upper and lower case
// are the same), and always with SystemRoot, without which many programs do not start.
func environment(env []string, system string) ([]uint16, error) {
	type variable struct{ name, text string }
	var all []variable
	for _, e := range append([]string{"SystemRoot=" + system}, env...) {
		at := strings.IndexByte(e, '=')
		if at == 0 { // the folder of a drive: "=C:=C:\work"
			at = 1 + strings.IndexByte(e[1:], '=')
		}
		if at <= 0 || strings.ContainsRune(e, 0) {
			return nil, fmt.Errorf("%q is not a variable", e)
		}
		v := variable{strings.ToUpper(e[:at]), e}
		all = append(slices.DeleteFunc(all, func(o variable) bool { return o.name == v.name }), v)
	}
	slices.SortFunc(all, func(a, b variable) int { return strings.Compare(a.name, b.name) })
	var out []uint16
	for _, v := range all {
		out = append(append(out, letters(v.text)...), 0)
	}
	return append(out, 0), nil
}

// letters is a text as Windows writes it. A name on a Windows drive may hold half a pair of a letter that needs two; Go keeps
// such a half as three bytes, and here it becomes the same half again.
func letters(s string) (out []uint16) {
	for i := 0; i < len(s); {
		c, n := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && n == 1 && len(s) > i+2 && s[i] == 0xED && s[i+1]&0xE0 == 0xA0 && s[i+2]&0xC0 == 0x80 {
			c, n = rune(s[i]&0xF)<<12|rune(s[i+1]&0x3F)<<6|rune(s[i+2]&0x3F), 3
			out = append(out, uint16(c))
		} else {
			out = utf16.AppendRune(out, c)
		}
		i += n
	}
	return out
}

// fromLetters is the way back.
func fromLetters(u []uint16) string {
	var out []byte
	for i := 0; i < len(u); i++ {
		c := rune(u[i])
		if utf16.IsSurrogate(c) && i+1 < len(u) {
			if whole := utf16.DecodeRune(c, rune(u[i+1])); whole != utf8.RuneError {
				c, i = whole, i+1
			}
		}
		if utf16.IsSurrogate(c) { // half a letter: Windows allows it in names
			out = append(out, 0xE0|byte(c>>12), 0x80|byte(c>>6)&0x3F, 0x80|byte(c)&0x3F)
		} else {
			out = utf8.AppendRune(out, c)
		}
	}
	return string(out)
}

// variable is the value of a variable, by the rule of environment.
func variable(env []string, name string) (value string) {
	for _, e := range env {
		if n, v, ok := strings.Cut(e, "="); ok && strings.EqualFold(n, name) {
			value = v
		}
	}
	return value
}

// Package phonetext pairs the server's English with data clients can translate.
package phonetext

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

//go:generate go test -run ^TestCatalogFileMatchesCode$ -update-catalog

// Entry is one stable code, its English template and its arguments, in call order.
type Entry struct {
	Code     string   `json:"code"`
	Template string   `json:"template"`
	Holes    []string `json:"holes"`
}

var (
	codePattern = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$`)
	holePattern = regexp.MustCompile(`\{([a-z][a-z0-9_]*)\}`)
	catalog     = map[string]Entry{}
)

func define(code, template string, holes ...string) Entry {
	entry := Entry{Code: code, Template: template, Holes: append([]string{}, holes...)}
	if !codePattern.MatchString(code) || catalog[code].Code != "" {
		panic("invalid or duplicate phone text code: " + code)
	}
	names := make(map[string]bool)
	for _, match := range holePattern.FindAllStringSubmatch(template, -1) {
		names[match[1]] = true
	}
	for _, name := range holes {
		if !names[name] {
			panic("unknown or repeated hole " + name + " in phone text " + code)
		}
		delete(names, name)
	}
	if len(names) != 0 {
		panic("undeclared hole in phone text " + code)
	}
	catalog[code] = entry
	return entry
}

// Entries returns a sorted copy of the catalog.
func Entries() []Entry {
	out := make([]Entry, 0, len(catalog))
	for _, e := range catalog {
		e.Holes = append([]string{}, e.Holes...)
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.Code, b.Code) })
	return out
}

// Metadata accompanies one English field. Parts are in display order. ArgText
// describes any argument which itself carries a code, such as a unit or a reason.
type Metadata struct {
	Code    string              `json:"code,omitempty"`
	Args    map[string]string   `json:"args,omitempty"`
	ArgText map[string]Metadata `json:"arg_text,omitempty"`
	Parts   []Part              `json:"parts,omitempty"`
}

// Part describes one independently translatable piece and the separator before it.
type Part struct {
	Metadata
	Before string `json:"before,omitempty"`
}

// Text contains the old English and the information a phone needs to render it.
type Text struct {
	english string
	meta    Metadata
}

func Restore(english string, meta Metadata) Text { return Text{english: english, meta: meta} }
func (t Text) String() string                    { return t.english }
func (t Text) Meta() Metadata                    { return t.meta }

// WithEnglish preserves the metadata when the legacy text has its own display
// format or length cap.
func (t Text) WithEnglish(english string) Text { return Restore(english, t.meta) }

// With adds an argument that no text shows, such as an id that only an app uses.
func (t Text) With(name, value string) Text {
	args := map[string]string{name: value}
	for k, v := range t.meta.Args {
		args[k] = v
	}
	t.meta.Args = args
	return t
}

type displayedArg struct{ value, english string }

// Display gives an argument a different English presentation. For example, an
// old date label can keep its format while the phone gets an RFC 3339 timestamp.
func Display(value, english string) displayedArg { return displayedArg{value: value, english: english} }

// Text fills an entry's named holes using values in the order declared in the
// catalog. Numeric values become strings. A Text value keeps its metadata.
// A bad call is a programming error and fails before it can return a message.
func (e Entry) Text(values ...any) Text {
	if len(values) != len(e.Holes) {
		panic(fmt.Sprintf("phone text %s needs %v, got %d arguments", e.Code, e.Holes, len(values)))
	}
	m := Metadata{Code: e.Code}
	if len(values) == 0 {
		return Restore(e.Template, m)
	}
	m.Args = make(map[string]string, len(values))
	display := make(map[string]string, len(values))
	for i, value := range values {
		name := e.Holes[i]
		switch arg := value.(type) {
		case Text:
			m.Args[name], display[name] = arg.english, arg.english
			if arg.meta.Code != "" || len(arg.meta.Parts) != 0 {
				if m.ArgText == nil {
					m.ArgText = make(map[string]Metadata)
				}
				m.ArgText[name] = arg.meta
			}
		case displayedArg:
			m.Args[name], display[name] = arg.value, arg.english
		default:
			raw := fmt.Sprint(value)
			m.Args[name], display[name] = raw, raw
		}
	}
	english := holePattern.ReplaceAllStringFunc(e.Template, func(hole string) string {
		return display[hole[1:len(hole)-1]]
	})
	return Restore(english, m)
}

// Join builds an English field with independently coded pieces.
func Join(separator string, texts ...Text) Text {
	if len(texts) == 0 {
		return Text{}
	}
	if len(texts) == 1 {
		return texts[0]
	}
	var english strings.Builder
	parts := make([]Part, len(texts))
	for i, t := range texts {
		parts[i].Metadata = t.meta
		if i != 0 {
			parts[i].Before = separator
			english.WriteString(separator)
		}
		english.WriteString(t.english)
	}
	return Restore(english.String(), Metadata{Parts: parts})
}

// MapArgs returns a copy with the caller's redaction and display rules applied
// recursively to arguments. It leaves the old English field alone.
func (m Metadata) MapArgs(clean func(string) string) Metadata {
	out := Metadata{Code: m.Code}
	if len(m.Args) != 0 {
		out.Args = make(map[string]string, len(m.Args))
		for name, value := range m.Args {
			out.Args[name] = clean(value)
		}
	}
	if len(m.ArgText) != 0 {
		out.ArgText = make(map[string]Metadata, len(m.ArgText))
		for name, meta := range m.ArgText {
			out.ArgText[name] = meta.MapArgs(clean)
		}
	}
	if len(m.Parts) != 0 {
		out.Parts = make([]Part, len(m.Parts))
		for i, part := range m.Parts {
			out.Parts[i] = Part{Metadata: part.Metadata.MapArgs(clean), Before: part.Before}
		}
	}
	return out
}

// Put adds the old field and, when present, its optional neighbors.
func (t Text) Put(row map[string]any, field string) {
	row[field] = t.english
	if t.meta.Code != "" {
		row[field+"_code"] = t.meta.Code
	}
	if len(t.meta.Args) != 0 {
		row[field+"_args"] = t.meta.Args
	}
	if len(t.meta.ArgText) != 0 {
		row[field+"_arg_text"] = t.meta.ArgText
	}
	if len(t.meta.Parts) != 0 {
		row[field+"_parts"] = t.meta.Parts
	}
}

// Fields writes Text values with their metadata and preserves the other fields.
func Fields(row map[string]any) map[string]any {
	for field, value := range row {
		if t, ok := value.(Text); ok {
			t.Put(row, field)
		}
	}
	return row
}

var verbatim = define("text.verbatim", "{text}", "text")

// Verbatim carries words supplied by the owner, a model or an outside tool.
func Verbatim(value string) Text { return verbatim.Text(value) }

type codedError struct{ text Text }

func (e *codedError) Error() string   { return e.text.String() }
func (e *codedError) PhoneText() Text { return e.text }

// Error makes a coded error whose Error method retains the legacy English.
func Error(t Text) error { return &codedError{text: t} }

// FromError keeps catalog metadata for coded errors. Ordinary errors stay opaque.
func FromError(err error) Text {
	var coded interface{ PhoneText() Text }
	if errors.As(err, &coded) {
		text := coded.PhoneText()
		if err.Error() == text.String() {
			return text
		}
	}
	return Verbatim(err.Error())
}

// Cause keeps the words of a tool or operating-system error as one argument.
func Cause(value any) Text {
	if err, ok := value.(error); ok {
		return FromError(err)
	}
	return Verbatim(fmt.Sprint(value))
}

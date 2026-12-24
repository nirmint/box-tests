package winbox

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"strings"
	"testing"
)

func TestNumbers(t *testing.T) {
	for text, want := range map[string]string{
		"S-1-5-18":     "\x01\x01\x00\x00\x00\x00\x00\x05\x12\x00\x00\x00",
		"S-1-1-0":      "\x01\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00",
		"S-1-5-32-544": "\x01\x02\x00\x00\x00\x00\x00\x05\x20\x00\x00\x00\x20\x02\x00\x00",
		"S-1-16-7936":  "\x01\x01\x00\x00\x00\x00\x00\x10\x00\x1f\x00\x00",
	} {
		if got := string(numberBytes(text)); got != want {
			t.Errorf("%s is %x, want %x", text, got, want)
		}
		if back, ok := numberText([]byte(want)); !ok || back != text {
			t.Errorf("%x is %s, want %s", want, back, text)
		}
	}
	number := folderNumber(0xFFFFFFFF, 0xFFFFFFFF00000001)
	if number != "S-1-9-1518267-1-4294967295-4294967295-1" {
		t.Errorf("the number of a folder is %s", number)
	}
	if back, ok := numberText(numberBytes(number)); !ok || back != number {
		t.Errorf("%s came back as %s", number, back)
	}
	if folderNumber(1, 2) == folderNumber(1, 3) || folderNumber(1, 2) == folderNumber(2, 2) {
		t.Error("two folders have one number")
	}
}

// A list as Windows writes it: a right that this program does not know stays as it is, byte for byte.
func TestRightsKeepWhatTheyDoNotKnow(t *testing.T) {
	strange := entry{kind: 0x09, flags: 0x13, raw: []byte("\x09\x13\x1c\x00\xff\x01\x1f\x00\x01\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00artx\x00\x00\x00\x00")}
	r := rights{control: listThere | listFromAbove, form: 4, list: []entry{
		newEntry(denyEntry, 0, 2, "S-1-5-7"), strange, newEntry(allowEntry, everything|fromAbove, 0x1F01FF, "S-1-5-18")}}
	back, err := readRights(whole(r))
	if err != nil {
		t.Fatal(err)
	}
	if !back.give("S-1-9-1518267-1-1-2-3", changeRight, false, false, func(string) bool { return true }) {
		t.Fatal("nothing was given")
	}
	back, err = readRights(whole(back))
	if err != nil || len(back.list) != 4 || back.form != 4 {
		t.Fatalf("%d entries, %v", len(back.list), err)
	}
	if !bytes.Equal(back.list[2].raw, strange.raw) {
		t.Errorf("%x became %x", strange.raw, back.list[2].raw)
	}
	if back.list[0].kind != denyEntry || back.list[1].who != "S-1-9-1518267-1-1-2-3" {
		t.Errorf("the new right is not behind the ones that were given here and before the ones from above: %s", words(back))
	}
	if !back.take("S-1-9-1518267-1-1-2-3") || back.has("S-1-9-1518267-1-1-2-3") || len(back.list) != 3 {
		t.Errorf("after taking it back: %s", words(back))
	}
}

// Windows drops the sign "it came from above" from a file unless it is asked to keep it. Without the sign, a folder that the person
// moves or shares later keeps rights that it should lose. Programs and screens have nothing above them.
func TestWindowsIsAskedToKeepWhatCameFromAbove(t *testing.T) {
	r := rights{control: listThere | listFromAbove, list: []entry{newEntry(allowEntry, 0, 1, "S-1-5-18")}, labels: []entry{newLabel(0, noChange, boxLevel)}}
	for _, c := range []struct {
		object, list, label bool
		want                uint16
	}{{false, true, true, 0x8F14}, {false, true, false, 0x8504}, {false, false, true, 0x8A10}, {true, true, true, 0x8414}, {true, false, true, 0x8010}} {
		r.object = c.object
		if got := binary.LittleEndian.Uint16(r.bytes(c.list, c.label)[2:]); got != c.want {
			t.Errorf("object %v, list %v, label %v: %#x, not %#x", c.object, c.list, c.label, got, c.want)
		}
	}
}

// Rights come from the drive. Whatever stands there, this program says that they are damaged, or reads them.
func TestDamagedRights(t *testing.T) {
	good := whole(rights{control: listThere, list: usualList(everything), labels: []entry{newLabel(everything, noChange, boxLevel)}})
	if r, err := readRights(good); err != nil || len(r.list) != 3 || !r.lowered() {
		t.Fatalf("%s %v", words(r), err)
	}
	for n := range len(good) {
		// A short list without an error would be the worst: written back, it takes rights away from the person.
		if r, err := readRights(good[:n]); err == nil {
			t.Errorf("cut after %d bytes it is read as %s", n, words(r))
		}
	}
	list := listBytes(2, usualList(everything))
	for what, damage := range map[string]func(b []byte){
		"an entry that is longer than the list":  func(b []byte) { b[10] = 0xF0 },
		"an entry without a length":              func(b []byte) { b[10] = 0 },
		"one entry more than there are":          func(b []byte) { b[4]++ },
		"a number that is longer than its entry": func(b []byte) { b[17] = 9 },
	} {
		b := bytes.Clone(list)
		damage(b)
		if _, got, err := readList(b); err == nil {
			t.Errorf("%s: it is read as %d entries", what, len(got))
		}
	}
	for range 200000 {
		b := bytes.Clone(good)
		for range 1 + rand.IntN(3) {
			b[rand.IntN(len(b))] = byte(rand.Uint32())
		}
		if r, err := readRights(b); err == nil {
			r.bytes(true, true)
		}
	}
}

func TestLabels(t *testing.T) {
	for _, c := range []struct {
		name                  string
		labels                []entry
		hidden, lowered, ours bool
	}{
		{"none", nil, false, false, false},
		{"a browser's", []entry{newLabel(everything, noChange, 0x1000)}, false, true, false},
		{"a work folder", []entry{newLabel(everything, noChange, boxLevel)}, false, true, true},
		{"a hidden one", []entry{newLabel(everything, noChange|noRead|noRun, usualLevel)}, true, false, true},
		{"one on the way", []entry{newLabel(0, noChange|noRead, usualLevel), newLabel(everything|notHere, 7, usualLevel)}, false, false, true},
		{"somebody else's", []entry{newLabel(0, noChange, 0x3000)}, false, false, false},
		{"only handed down", []entry{newLabel(everything|notHere, 7, usualLevel)}, false, false, false},
	} {
		r := rights{labels: c.labels}
		if r.hidden() != c.hidden || r.lowered() != c.lowered || r.ours() != c.ours {
			t.Errorf("%s: hidden %v, lowered %v, ours %v", c.name, r.hidden(), r.lowered(), r.ours())
		}
	}
	// What is made in a hidden folder is hidden, also in one on the way to a work folder.
	for _, way := range []bool{false, true} {
		var r rights
		r.hide(true, way, true)
		for _, folder := range []bool{false, true} {
			if made := (rights{labels: r.handed(folder)}); !made.hidden() {
				t.Errorf("made in a hidden folder (on the way: %v, a folder: %v): %s", way, folder, words(made))
			}
		}
		if strings.Contains(words(rights{labels: r.handed(false)}), ":8:") {
			t.Error("a file got a label that is only for what is made inside")
		}
	}
}

package winbox

import (
	"encoding/binary"
	"slices"
	"testing"
)

// thing is a file or folder as Windows describes it.
func thing(name string, id uint64, attributes, tag uint32, last bool) []byte {
	u := letters(name)
	b := make([]byte, 104+2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[104+2*i:], c)
	}
	binary.LittleEndian.PutUint32(b[56:], attributes)
	binary.LittleEndian.PutUint32(b[60:], uint32(2*len(u)))
	binary.LittleEndian.PutUint32(b[64:], tag)
	binary.LittleEndian.PutUint64(b[96:], id)
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	if !last {
		binary.LittleEndian.PutUint32(b, uint32(len(b)))
	}
	return b
}

func TestListOfAFolder(t *testing.T) {
	const junction, symlink, fromTheCloud = 0xA0000003, 0xA000000C, 0x9000701A
	b := slices.Concat(
		thing(".", 1, isFolder, 0, false), thing("..", 2, isFolder, 0, false),
		thing("a.txt", 3, 0x20, 0, false), thing("folder", 4, isFolder, 0, false),
		thing("link to a folder", 5, isFolder|isLink, junction, false), thing("another link", 6, isFolder|isLink, symlink, false),
		thing("folder in OneDrive", 7, isFolder|isLink, fromTheCloud, false), thing("its number does not fit", 1<<64-1, 0x20, 0, false), thing("漢\xed\xa0\xbd", 1<<48+8, isFolder, 0, true))
	got, err := readItems(b)
	want := []item{{"a.txt", 3, false}, {"folder", 4, true}, {"link to a folder", 5, false}, {"another link", 6, false},
		{"folder in OneDrive", 7, true}, {"its number does not fit", 0, false}, {"漢\xed\xa0\xbd", 1<<48 + 8, true}}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("%+v (%v), want %+v", got, err, want)
	}
	for n := range b { // cut off anywhere, and with every byte wrong: an error or a list, never a crash
		readItems(b[:n])
		for _, v := range []byte{0, 1, 0x7F, 0xFF} {
			bad := slices.Clone(b)
			bad[n] = v
			readItems(bad)
		}
	}
	if _, err := readItems(b[:100]); err == nil {
		t.Error("half a list is no error")
	}
}

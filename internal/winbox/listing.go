package winbox

import (
	"encoding/binary"
	"errors"
)

// Attributes of a file.
const (
	isFolder = 0x10
	isLink   = 0x400 // or something else that a driver has to open
)

// onlyThis is the number of a file on its drive, or 0 when there is none that only this file has. Windows' newer kind of drive
// (ReFS) has longer numbers, and gives all ones for a file whose number does not fit.
func onlyThis(id uint64) uint64 {
	if id == 1<<64-1 {
		return 0
	}
	return id
}

// readItems reads what Windows says about the things in a folder (FILE_ID_BOTH_DIR_INFO).
func readItems(b []byte) (items []item, err error) {
	for {
		if len(b) < 104 {
			return nil, errors.New("the list of a folder is damaged")
		}
		next, attributes := binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint32(b[56:])
		size, tag := int(binary.LittleEndian.Uint32(b[60:])), binary.LittleEndian.Uint32(b[64:])
		if size > len(b)-104 || int(next) > len(b) {
			return nil, errors.New("the list of a folder is damaged")
		}
		name := make([]uint16, size/2)
		for i := range name {
			name[i] = binary.LittleEndian.Uint16(b[104+2*i:])
		}
		if n := fromLetters(name); n != "." && n != ".." {
			// A tag with this bit means another name for something elsewhere: a link. Others belong to the thing itself, for
			// example to a file that OneDrive has not fetched yet.
			link := attributes&isLink != 0 && tag&0x20000000 != 0
			items = append(items, item{name: n, id: onlyThis(binary.LittleEndian.Uint64(b[96:])), folder: attributes&isFolder != 0 && !link})
		}
		if next == 0 {
			return items, nil
		}
		b = b[next:]
	}
}

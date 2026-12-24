package fsx

import (
	"errors"
	"os"
)

// ReadSmallState reads a small state file that is always replaced as a whole (WriteFileAtomic). No file gives
// fs.ErrNotExist. A link, a folder, a pipe or a file over limit bytes is refused. A file that is replaced between the
// look and the read is looked at again, so a reader never takes a change by another program for a broken file.
func ReadSmallState(path string, limit int64) ([]byte, error) {
	var err error
	for range 5 {
		var fi os.FileInfo
		if fi, err = os.Lstat(path); err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() || fi.Size() > limit {
			return nil, errors.New("it is not the small file the agent writes")
		}
		var data []byte
		if data, err = ReadStableFile(path, fi, limit); err == nil {
			return data, nil
		}
	}
	return nil, err
}

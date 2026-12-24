package fsx

import (
	"errors"
	"io"
	"os"
)

// AppendDurableLine appends one complete record. The caller holds the file's
// writer lock. An append which reports a write or sync failure restores the
// previous length so a later record cannot absorb the failed record's bytes.
func AppendDurableLine(path string, line []byte) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_RDWR, FilePerm)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return errors.Join(err, f.Close())
	}
	if err := CheckLineEnd(f, info.Size()); err != nil {
		return errors.Join(err, f.Close())
	}
	return errors.Join(appendDurableLine(f, info.Size(), append(line, '\n')), f.Close())
}

// CheckLineEnd refuses a nonempty log ending partway through a record.
func CheckLineEnd(f *os.File, size int64) error {
	if size == 0 {
		return nil
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], size-1); err != nil || last[0] != '\n' {
		return errors.New("the log ends with an incomplete entry")
	}
	return nil
}

type durableAppender interface {
	io.Writer
	Sync() error
	Truncate(int64) error
}

func appendDurableLine(f durableAppender, size int64, line []byte) error {
	written, err := f.Write(line)
	if err == nil && written != len(line) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		return nil
	}
	if truncateErr := f.Truncate(size); truncateErr != nil {
		return errors.Join(err, truncateErr)
	}
	return errors.Join(err, f.Sync())
}

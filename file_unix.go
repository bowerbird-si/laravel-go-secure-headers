//go:build unix

package secureheaders

import (
	"os"
	"syscall"
)

// openRegularFile opens path without blocking on FIFOs and verifies that the
// opened file descriptor refers to a regular file.
func openRegularFile(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, &Error{Kind: ErrInvalidConfig, Field: "file", Message: "could not wrap configuration file descriptor"}
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, &Error{Kind: ErrInvalidConfig, Field: "file", Message: "could not stat configuration file", Cause: err}
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, &Error{Kind: ErrInvalidConfig, Field: "file", Message: "configuration path must be a regular file"}
	}
	return file, nil
}

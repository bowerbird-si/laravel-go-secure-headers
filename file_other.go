//go:build !unix

package secureheaders

import "os"

func openRegularFile(path string) (*os.File, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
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

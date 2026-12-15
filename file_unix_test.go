//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package secureheaders

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
)

func TestLoadConfigFileRejectsNamedPipeWithoutBlocking(t *testing.T) {
	t.Parallel()
	fifo := filepath.Join(t.TempDir(), "policy.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, err := LoadConfigFile(fifo); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("LoadConfigFile(fifo) = %v, want ErrInvalidConfig", err)
	}
}

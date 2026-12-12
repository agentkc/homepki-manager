package secureconfig

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSecureConfigRejectsMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.json")

	_, err := Read(context.Background(), path, 4096)

	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected missing file, got %v", err)
	}
}

func TestSecureConfigRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	link := filepath.Join(dir, "config.json")

	if err := os.WriteFile(target, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	_, err := Read(context.Background(), link, 4096)
	if !errors.Is(err, ErrUnsafe) {
		t.Fatalf("symlink not rejected: %v", err)
	}
}

func TestSecureConfigRejectsOversized(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")

	if err := os.WriteFile(path, make([]byte, 4097), 0600); err != nil {
		t.Fatal(err)
	}

	_, err := Read(context.Background(), path, 4096)
	if !errors.Is(err, ErrUnsafe) {
		t.Fatalf("oversized file not rejected: %v", err)
	}
}

func TestSecureConfigRejectsBroadPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")

	if err := os.WriteFile(path, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}

	_, err := Read(context.Background(), path, 4096)
	if !errors.Is(err, ErrUnsafe) {
		t.Fatalf("insecure permissions not rejected: %v", err)
	}
}

func TestSecureConfigValidRootOwnedFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership required for positive test")
	}

	path := filepath.Join(t.TempDir(), "config.json")

	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}

	data, err := Read(context.Background(), path, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "{}" {
		t.Fatalf("unexpected data: %q", data)
	}
}

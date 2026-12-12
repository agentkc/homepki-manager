// Package securefile shares descriptor-based, read-only file operations between
// DNS configuration and credential readers. Callers enforce their own policies.
package securefile

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var ErrUnavailable = errors.New("secure file unavailable")

// Open rejects symlinks at every component. Only an actual missing component
// returns os.ErrNotExist; permission failures, symlinks and invalid paths never
// masquerade as an optional missing file. Errors contain no paths.
func Open(ctx context.Context, path string) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if path == "" || path == "/" || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
		return nil, ErrUnavailable
	}
	dir, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() { _ = syscall.Close(dir) }()
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for index, part := range parts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
		if index != len(parts)-1 {
			flags |= syscall.O_DIRECTORY
		}
		next, err := syscall.Openat(dir, part, flags, 0)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return nil, os.ErrNotExist
			}
			return nil, ErrUnavailable
		}
		if index == len(parts)-1 {
			return os.NewFile(uintptr(next), "private-file"), nil
		}
		_ = syscall.Close(dir)
		dir = next
	}
	return nil, ErrUnavailable
}

// SameSnapshot ignores access time, which a read itself may update.
func SameSnapshot(before, after os.FileInfo) bool {
	b, bok := before.Sys().(*syscall.Stat_t)
	a, aok := after.Sys().(*syscall.Stat_t)
	return bok && aok && os.SameFile(before, after) && before.Size() == after.Size() &&
		before.Mode() == after.Mode() && b.Uid == a.Uid && b.Gid == a.Gid &&
		b.Nlink == a.Nlink && b.Mtim == a.Mtim && b.Ctim == a.Ctim
}

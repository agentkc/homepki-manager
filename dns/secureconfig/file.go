package secureconfig

import (
	"context"
	"errors"
	"io"
	"os"
	"syscall"

	"homepki.invalid/manager/dns/internal/securefile"
)

var ErrUnsafe = errors.New("protected configuration file rejected")

// Read opens a root-owned configuration file without following
// symbolic links and checks that it did not change during reading.
//
// Only genuine absence is returned as os.ErrNotExist.
// Other filesystem failures return ErrUnsafe without exposing paths.
func Read(ctx context.Context, path string, limit int64) ([]byte, error) {
	if limit <= 0 || limit > 1<<20 {
		return nil, ErrUnsafe
	}

	f, err := securefile.Open(ctx, path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, ErrUnsafe
	}
	defer f.Close()

	before, err := f.Stat()
	if err != nil || !safe(before, limit) {
		return nil, ErrUnsafe
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, ErrUnsafe
	}

	after, err := f.Stat()
	if err != nil ||
		!safe(after, limit) ||
		!securefile.SameSnapshot(before, after) ||
		int64(len(data)) != after.Size() {
		return nil, ErrUnsafe
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return data, nil
}

func safe(info os.FileInfo, limit int64) bool {
	if info == nil || !info.Mode().IsRegular() ||
		info.Mode().Perm() != 0600 ||
		info.Size() <= 0 ||
		info.Size() > limit {
		return false
	}

	stat, ok := info.Sys().(*syscall.Stat_t)

	return ok &&
		stat.Uid == 0 &&
		stat.Gid == 0 &&
		stat.Nlink == 1
}

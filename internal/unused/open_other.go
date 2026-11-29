//go:build !unix

package unused

import (
	"errors"
	"os"
)

// openNoFollow: no O_NOFOLLOW here, so re-check with Lstat (narrow race; the
// caller's Stat-after-open still refuses anything but a regular file/dir).
func openNoFollow(path string, dir bool) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("symlink")
	}
	return os.Open(path)
}

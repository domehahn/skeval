//go:build unix

package treedigest

import (
	"os"
	"syscall"
)

// openNoFollow opens a file without following a symlink in its last component (§5.3: O_NOFOLLOW, then fstat).
func openNoFollow(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

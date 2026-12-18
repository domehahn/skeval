//go:build !unix

package treedigest

import "os"

// openNoFollow: no O_NOFOLLOW on this platform; the caller's fstat check after Lstat still refuses a non-regular file.
func openNoFollow(p string) (*os.File, error) { return os.Open(p) }

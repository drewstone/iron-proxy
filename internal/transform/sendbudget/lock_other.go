//go:build !unix

package sendbudget

import "os"

// lockFile has no advisory lock to take on this platform.
func lockFile(*os.File) error { return nil }

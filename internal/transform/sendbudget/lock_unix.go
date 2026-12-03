//go:build unix

package sendbudget

import (
	"os"
	"syscall"
)

// lockFile takes the ledger's exclusive lock, or fails at once when another
// open of the file holds it. The lock ends with the file or the process.
func lockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

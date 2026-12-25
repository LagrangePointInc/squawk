//go:build !linux

package logline

import "syscall"

// redirect makes descriptor to a copy of from (squawk is built for Linux; this
// is for running its tests elsewhere).
func redirect(from, to int) error { return syscall.Dup2(from, to) }

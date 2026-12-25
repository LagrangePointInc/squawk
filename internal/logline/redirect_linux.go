package logline

import "syscall"

// redirect makes descriptor to a copy of from.
func redirect(from, to int) error { return syscall.Dup3(from, to, 0) }

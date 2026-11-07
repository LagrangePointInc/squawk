//go:build !linux

package main

import "errors"

// The listening-socket check reads /proc, which only Linux has; on other
// systems the process tests skip it and CI on Linux is the authority.
func socketsSupported() bool { return false }

func listeningSockets(int) (int, error) { return 0, errors.New("not supported on this system") }

func listeningSocketsAt(string, int) (int, error) {
	return 0, errors.New("not supported on this system")
}

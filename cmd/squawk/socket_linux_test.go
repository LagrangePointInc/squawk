//go:build linux

package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func socketsSupported() bool { return true }

// listeningSockets counts the sockets process pid holds that listen: TCP in
// LISTEN, UDP bound with no peer, Unix sockets accepting connections, and
// any raw socket. It matches the socket inodes in /proc/<pid>/fd against the
// namespace's tables in /proc/<pid>/net.
func listeningSockets(pid int) (int, error) { return listeningSocketsAt("/proc", pid) }

// listeningSocketsAt is listeningSockets reading a proc tree at root.
func listeningSocketsAt(root string, pid int) (int, error) {
	base := filepath.Join(root, strconv.Itoa(pid))
	fds, err := os.ReadDir(filepath.Join(base, "fd"))
	if err != nil {
		return 0, err
	}
	inodes := map[string]bool{}
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(base, "fd", fd.Name()))
		if err == nil && strings.HasPrefix(link, "socket:[") {
			inodes[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = true
		}
	}
	n := 0
	scan := func(table string, listening func(f []string) bool, inodeCol int) {
		f, err := os.Open(filepath.Join(base, "net", table))
		if err != nil {
			return
		}
		defer f.Close()
		s := bufio.NewScanner(f)
		s.Scan() // header
		for s.Scan() {
			fields := strings.Fields(s.Text())
			if len(fields) > inodeCol && inodes[fields[inodeCol]] && listening(fields) {
				n++
			}
		}
	}
	tcpListen := func(f []string) bool { return f[3] == "0A" }
	udpBound := func(f []string) bool { return strings.HasSuffix(f[2], ":0000") }
	for _, t := range []string{"tcp", "tcp6"} {
		scan(t, tcpListen, 9)
	}
	for _, t := range []string{"udp", "udp6"} {
		scan(t, udpBound, 9)
	}
	for _, t := range []string{"raw", "raw6"} {
		scan(t, func([]string) bool { return true }, 9)
	}
	scan("unix", func(f []string) bool {
		flags, err := strconv.ParseUint(f[3], 16, 32)
		return err == nil && flags&0x10000 != 0 // __SO_ACCEPTCON
	}, 6)
	return n, nil
}

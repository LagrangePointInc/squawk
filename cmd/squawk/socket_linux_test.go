//go:build linux

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func socketsSupported() bool { return true }

// listeningSockets counts the sockets process pid holds that listen: TCP in
// LISTEN, UDP bound with no peer, Unix sockets accepting connections, and
// any raw socket. It matches the socket inodes in /proc/<pid>/fd against the
// namespace's tables in /proc/<pid>/net. It fails closed: any descriptor or
// table it cannot read is an error, never a clean count. The one race it
// tolerates is a descriptor closed between the listing and its readlink
// (ENOENT on that link), which leaves the descriptor uncounted.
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
		if errors.Is(err, fs.ErrNotExist) {
			continue // closed after the listing
		}
		if err != nil {
			return 0, err
		}
		if strings.HasPrefix(link, "socket:[") {
			inodes[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = true
		}
	}
	n := 0
	scan := func(table string, listening func(f []string) bool, inodeCol int) error {
		f, err := os.Open(filepath.Join(base, "net", table))
		if err != nil {
			return err
		}
		defer f.Close()
		s := bufio.NewScanner(f)
		if !s.Scan() {
			if err := s.Err(); err != nil {
				return err
			}
			return fmt.Errorf("%s: no header", table)
		}
		for s.Scan() {
			fields := strings.Fields(s.Text())
			if len(fields) <= inodeCol || len(fields) <= 3 {
				return fmt.Errorf("%s: a row of %d fields", table, len(fields))
			}
			if inodes[fields[inodeCol]] && listening(fields) {
				n++
			}
		}
		return s.Err()
	}
	tcpListen := func(f []string) bool { return f[3] == "0A" }
	udpBound := func(f []string) bool { return strings.HasSuffix(f[2], ":0000") }
	unixListen := func(f []string) bool {
		flags, err := strconv.ParseUint(f[3], 16, 32)
		return err == nil && flags&0x10000 != 0 // __SO_ACCEPTCON
	}
	tables := []struct {
		name      string
		listening func([]string) bool
		inodeCol  int
	}{
		{"tcp", tcpListen, 9}, {"tcp6", tcpListen, 9},
		{"udp", udpBound, 9}, {"udp6", udpBound, 9},
		{"raw", func([]string) bool { return true }, 9}, {"raw6", func([]string) bool { return true }, 9},
		{"unix", unixListen, 6},
	}
	for _, t := range tables {
		if err := scan(t.name, t.listening, t.inodeCol); err != nil {
			return 0, err
		}
	}
	return n, nil
}

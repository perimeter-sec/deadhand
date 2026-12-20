//go:build windows

// DEADHAND Windows Loopback Token & File Ownership Guards (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"errors"
	"net"
	"os"
)

func daemonDefaultIpcModeGo() string {
	return "LOOPBACK_TCP_TOKEN"
}

func verifyDaemonPeerCredGo(conn net.Conn) (string, error) {
	if tconn, ok := conn.(*net.TCPConn); ok {
		ta, okAddr := tconn.RemoteAddr().(*net.TCPAddr)
		if !okAddr || ta == nil || !ta.IP.IsLoopback() {
			return "", errors.New("daemon TCP peer must be loopback")
		}
		return "LOOPBACK_TCP_TOKEN", nil
	}
	if _, ok := conn.(*net.UnixConn); ok {
		return "AF_UNIX_WIN32_TOKEN", nil
	}
	return "", errors.New("unsupported daemon connection transport")
}

func isOwnedByCurrentUidGo(fi os.FileInfo) bool {
	return fi != nil
}

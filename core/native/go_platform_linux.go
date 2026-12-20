//go:build linux

// DEADHAND Linux Kernel SO_PEERCRED & File Ownership Guards (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
)

func daemonDefaultIpcModeGo() string {
	return "AF_UNIX_SO_PEERCRED"
}

func verifyDaemonPeerCredGo(conn net.Conn) (string, error) {
	if uconn, ok := conn.(*net.UnixConn); ok {
		rawConn, err := uconn.SyscallConn()
		if err != nil {
			return "", err
		}
		var cred *syscall.Ucred
		var credErr error
		ctrlErr := rawConn.Control(func(fd uintptr) {
			cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		})
		if ctrlErr != nil {
			return "", ctrlErr
		}
		if credErr != nil {
			return "", credErr
		}
		if cred == nil || cred.Uid != uint32(os.Getuid()) {
			gotUID := uint32(0)
			if cred != nil {
				gotUID = cred.Uid
			}
			return "", fmt.Errorf("SO_PEERCRED uid mismatch: peer=%d owner=%d", gotUID, os.Getuid())
		}
		return "AF_UNIX_SO_PEERCRED", nil
	}
	if tconn, ok := conn.(*net.TCPConn); ok {
		ta, okAddr := tconn.RemoteAddr().(*net.TCPAddr)
		if !okAddr || ta == nil || !ta.IP.IsLoopback() {
			return "", errors.New("daemon TCP peer must be loopback")
		}
		return "LOOPBACK_TCP_TOKEN", nil
	}
	return "", errors.New("unsupported daemon connection transport")
}

func isOwnedByCurrentUidGo(fi os.FileInfo) bool {
	if fi == nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return false
	}
	return st.Uid == uint32(os.Getuid())
}

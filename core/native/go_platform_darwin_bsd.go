//go:build darwin || freebsd || openbsd || netbsd

// DEADHAND macOS / BSD LOCAL_PEERCRED & File Ownership Guards (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

func daemonDefaultIpcModeGo() string {
	return "AF_UNIX_LOCAL_PEERCRED"
}

func verifyDaemonPeerCredGo(conn net.Conn) (string, error) {
	if uconn, ok := conn.(*net.UnixConn); ok {
		if runtime.GOOS == "darwin" {
			rawConn, err := uconn.SyscallConn()
			if err != nil {
				return "", err
			}
			var xuBuf [76]byte
			var gErr error
			ctrlErr := rawConn.Control(func(fd uintptr) {
				optLen := uint32(len(xuBuf))
				_, _, e1 := syscall.Syscall6(
					syscall.SYS_GETSOCKOPT,
					fd,
					0,     // SOL_LOCAL
					0x001, // LOCAL_PEERCRED
					uintptr(unsafe.Pointer(&xuBuf[0])),
					uintptr(unsafe.Pointer(&optLen)),
					0,
				)
				if e1 != 0 {
					gErr = e1
				} else if optLen >= 8 {
					peerUID := binary.LittleEndian.Uint32(xuBuf[4:8])
					if peerUID != uint32(os.Getuid()) {
						gErr = fmt.Errorf("LOCAL_PEERCRED uid mismatch: peer=%d owner=%d", peerUID, os.Getuid())
					}
				} else {
					gErr = fmt.Errorf("short LOCAL_PEERCRED optLen=%d", optLen)
				}
			})
			if ctrlErr != nil {
				return "", ctrlErr
			}
			if gErr != nil {
				return "", gErr
			}
			return "AF_UNIX_LOCAL_PEERCRED", nil
		}
		return "", fmt.Errorf("AF_UNIX peercred unsupported on %s; use loopback TCP token transport", runtime.GOOS)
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

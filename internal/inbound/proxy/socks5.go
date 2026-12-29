package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/aspensors/splitgate/internal/router"
)

const handshakeTimeout = 10 * time.Second

func (s *Server) handleSOCKS5(ctx context.Context, conn net.Conn) {
	closedByRelay := false
	defer func() {
		if !closedByRelay {
			_ = conn.Close()
		}
	}()

	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))

	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 0x05 {
		return
	}
	nMethods := int(hdr[1])
	if nMethods == 0 {
		return
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	if s.opts.Auth.Enabled() {
		if !containsByte(methods, 0x02) {
			_, _ = conn.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		if !s.readSOCKS5Auth(conn) {
			return
		}
	} else {
		if !containsByte(methods, 0x00) {
			_, _ = conn.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != 0x05 {
		return
	}
	if reqHdr[1] != 0x01 { // Only CONNECT supported in Stage 1.
		s.writeSOCKS5Reply(conn, 0x07)
		return
	}

	host, ok := readSOCKS5Addr(conn, reqHdr[3])
	if !ok {
		s.writeSOCKS5Reply(conn, 0x08)
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))
	if port < 1 {
		s.writeSOCKS5Reply(conn, 0x04)
		return
	}

	remote, route, err := s.opts.Router.Dial(ctx, s.peerName, host, port)
	if err != nil {
		var blocked *router.BlockedError
		if errors.As(err, &blocked) {
			s.writeSOCKS5Reply(conn, 0x02) // Connection not allowed by ruleset.
		} else {
			s.writeSOCKS5Reply(conn, 0x05) // Connection refused / unreachable.
			s.logErr(fmt.Sprintf("socks5 dial %s:%d failed: %v", host, port, err))
		}
		return
	}

	if !s.writeSOCKS5Reply(conn, 0x00) {
		_ = remote.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})

	closedByRelay = true
	_, _, _ = s.opts.Router.Relay(ctx, conn, remote, s.peerName, route, host)
}

func (s *Server) readSOCKS5Auth(conn net.Conn) bool {
	var verLen [2]byte
	if _, err := io.ReadFull(conn, verLen[:]); err != nil {
		return false
	}
	if verLen[0] != 0x01 || verLen[1] == 0 {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return false
	}
	user := make([]byte, int(verLen[1]))
	if _, err := io.ReadFull(conn, user); err != nil {
		return false
	}
	var pLen [1]byte
	if _, err := io.ReadFull(conn, pLen[:]); err != nil {
		return false
	}
	pass := make([]byte, int(pLen[0]))
	if _, err := io.ReadFull(conn, pass); err != nil {
		return false
	}
	if !s.opts.Auth.Verify(string(user), string(pass)) {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return false
	}
	_, err := conn.Write([]byte{0x01, 0x00})
	return err == nil
}

func readSOCKS5Addr(conn net.Conn, atyp byte) (string, bool) {
	switch atyp {
	case 0x01:
		var buf [4]byte
		if _, err := io.ReadFull(conn, buf[:]); err != nil {
			return "", false
		}
		return netip.AddrFrom4(buf).String(), true
	case 0x04:
		var buf [16]byte
		if _, err := io.ReadFull(conn, buf[:]); err != nil {
			return "", false
		}
		return netip.AddrFrom16(buf).String(), true
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(conn, ln[:]); err != nil {
			return "", false
		}
		if ln[0] == 0 {
			return "", false
		}
		buf := make([]byte, int(ln[0]))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return "", false
		}
		return string(buf), true
	default:
		return "", false
	}
}

func (s *Server) writeSOCKS5Reply(conn net.Conn, rep byte) bool {
	_, err := conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	return err == nil
}

func containsByte(b []byte, target byte) bool {
	for _, x := range b {
		if x == target {
			return true
		}
	}
	return false
}

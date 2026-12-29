package inspect

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	// MaxTLSRecordPayload caps TLS ClientHello inspection to the maximum TLSPlaintext fragment size (16 KiB).
	MaxTLSRecordPayload = 16 * 1024
	tlsRecordHeaderLen  = 5
	// MaxClientHelloPeekBytes is the hard upper bound allocated when peeking a TLS ClientHello.
	MaxClientHelloPeekBytes = tlsRecordHeaderLen + MaxTLSRecordPayload

	tlsContentTypeHandshake = 0x16
	tlsHandshakeClientHello = 0x01
	tlsExtServerName        = 0x0000
	tlsExtECH               = 0xFE0D
	tlsNameTypeHostName     = 0x00
)

// ParseClientHelloSNI passively parses a single TLS Handshake record containing a ClientHello
// and returns the normalized lowercase SNI hostname.
//
// It returns ("", false) for non-TLS bytes, incomplete/invalid records, missing or malformed SNI,
// IP literals in SNI, or ClientHello messages advertising Encrypted Client Hello (extension 0xFE0D)
// so outer ECH cover names are never misattributed as destination domains.
func ParseClientHelloSNI(data []byte) (string, bool) {
	if len(data) < tlsRecordHeaderLen {
		return "", false
	}
	if data[0] != tlsContentTypeHandshake {
		return "", false
	}
	if data[1] != 0x03 || data[2] > 0x04 {
		return "", false
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	if recLen < 4 || recLen > MaxTLSRecordPayload {
		return "", false
	}
	if len(data) < tlsRecordHeaderLen+recLen {
		return "", false
	}

	payload := data[tlsRecordHeaderLen : tlsRecordHeaderLen+recLen]
	if payload[0] != tlsHandshakeClientHello {
		return "", false
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if hsLen == 0 || 4+hsLen > len(payload) {
		return "", false
	}
	msg := payload[4 : 4+hsLen]

	// Legacy version (2 bytes) + Random (32 bytes).
	if len(msg) < 34 {
		return "", false
	}
	if msg[0] != 0x03 || msg[1] > 0x04 {
		return "", false
	}
	pos := 34

	// Legacy session ID.
	if pos+1 > len(msg) {
		return "", false
	}
	sidLen := int(msg[pos])
	pos++
	if sidLen > 32 || pos+sidLen > len(msg) {
		return "", false
	}
	pos += sidLen

	// Cipher suites.
	if pos+2 > len(msg) {
		return "", false
	}
	csLen := int(binary.BigEndian.Uint16(msg[pos : pos+2]))
	pos += 2
	if csLen == 0 || csLen%2 != 0 || pos+csLen > len(msg) {
		return "", false
	}
	pos += csLen

	// Compression methods.
	if pos+1 > len(msg) {
		return "", false
	}
	cmLen := int(msg[pos])
	pos++
	if cmLen == 0 || pos+cmLen > len(msg) {
		return "", false
	}
	pos += cmLen

	// Extensions are required to carry SNI.
	if pos == len(msg) || pos+2 > len(msg) {
		return "", false
	}
	extTotal := int(binary.BigEndian.Uint16(msg[pos : pos+2]))
	pos += 2
	if pos+extTotal != len(msg) {
		return "", false
	}
	extEnd := pos + extTotal

	var sni string
	seenSNI := false
	for pos < extEnd {
		if pos+4 > extEnd {
			return "", false
		}
		extType := binary.BigEndian.Uint16(msg[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(msg[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return "", false
		}
		extData := msg[pos : pos+extLen]
		pos += extLen

		// Do not trust the outer SNI when ECH is present.
		if extType == tlsExtECH {
			return "", false
		}
		if extType == tlsExtServerName {
			if seenSNI {
				return "", false
			}
			seenSNI = true
			name, ok := parseServerNameExtension(extData)
			if !ok {
				return "", false
			}
			sni = name
		}
	}
	if sni == "" {
		return "", false
	}
	return sni, true
}

func parseServerNameExtension(extData []byte) (string, bool) {
	if len(extData) < 2 {
		return "", false
	}
	listLen := int(binary.BigEndian.Uint16(extData[0:2]))
	if listLen == 0 || 2+listLen != len(extData) {
		return "", false
	}

	pos := 2
	end := 2 + listLen
	var host string
	seenHost := false
	for pos < end {
		if pos+3 > end {
			return "", false
		}
		nameType := extData[pos]
		nameLen := int(binary.BigEndian.Uint16(extData[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > end {
			return "", false
		}
		rawName := extData[pos : pos+nameLen]
		pos += nameLen

		if nameType != tlsNameTypeHostName {
			continue
		}
		if seenHost {
			return "", false
		}
		seenHost = true
		norm, ok := normalizeSNIHostname(string(rawName))
		if !ok {
			return "", false
		}
		host = norm
	}
	if host == "" {
		return "", false
	}
	return host, true
}

func normalizeSNIHostname(raw string) (string, bool) {
	if raw == "" || len(raw) > 253 {
		return "", false
	}
	h := strings.TrimSuffix(strings.ToLower(raw), ".")
	if h == "" || len(h) > 253 {
		return "", false
	}
	// RFC 6066 disallows IP literals in SNI.
	if _, err := netip.ParseAddr(h); err == nil {
		return "", false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-') {
				return "", false
			}
		}
	}
	return h, true
}

// PeekClientHelloSNI reads at most MaxClientHelloPeekBytes from conn within timeout
// without modifying the stream or completing the handshake. All read bytes are returned
// so callers can replay them verbatim to the upstream/direct connection.
func PeekClientHelloSNI(conn net.Conn, timeout time.Duration) (peeked []byte, sni string, ok bool) {
	if timeout <= 0 {
		timeout = 300 * time.Millisecond
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var hdr [tlsRecordHeaderLen]byte
	nRead := 0
	for nRead < tlsRecordHeaderLen {
		n, err := conn.Read(hdr[nRead:])
		if n > 0 {
			nRead += n
		}
		if err != nil {
			if nRead > 0 {
				return hdr[:nRead], "", false
			}
			return nil, "", false
		}
		// Abort immediately for non-TLS traffic (e.g. HTTP/SSH) without waiting for 5 bytes.
		if nRead >= 1 && hdr[0] != tlsContentTypeHandshake {
			return hdr[:nRead], "", false
		}
	}
	if hdr[1] != 0x03 || hdr[2] > 0x04 {
		return hdr[:nRead], "", false
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 4 || recLen > MaxTLSRecordPayload {
		return hdr[:nRead], "", false
	}

	total := tlsRecordHeaderLen + recLen
	buf := make([]byte, total)
	copy(buf, hdr[:])
	pos := tlsRecordHeaderLen
	for pos < total {
		n, err := conn.Read(buf[pos:])
		if n > 0 {
			pos += n
		}
		if err != nil {
			return buf[:pos], "", false
		}
	}
	name, valid := ParseClientHelloSNI(buf)
	return buf, name, valid
}

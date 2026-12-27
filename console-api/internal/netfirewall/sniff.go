package netfirewall

import (
	"bytes"
	"encoding/binary"
	"strings"
)

// MaxSniff is the most a client's first bytes are read for its application layer.
const MaxSniff = 16 << 10

// Sniffed is what a client's first bytes say about its application layer.
type Sniffed struct {
	App  string // "tls", "http" or ""
	Host string // the TLS server name or HTTP Host, lower case, no port or trailing dot
	// More: the bytes so far are the start of a TLS ClientHello or an HTTP request that is not complete.
	More bool
}

var httpMethods = []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "}

// Sniff reads the application layer from a client's first bytes.
func Sniff(b []byte) Sniffed {
	if len(b) == 0 {
		return Sniffed{More: true}
	}
	if b[0] == 0x16 {
		return sniffTLS(b)
	}
	for _, m := range httpMethods {
		if len(b) < len(m) {
			if strings.HasPrefix(m, string(b)) {
				return Sniffed{More: true}
			}
			continue
		}
		if string(b[:len(m)]) == m {
			return sniffHTTP(b)
		}
	}
	return Sniffed{}
}

func sniffHTTP(b []byte) Sniffed {
	end := bytes.Index(b, []byte("\r\n\r\n"))
	if end < 0 {
		if len(b) >= MaxSniff {
			return Sniffed{App: "http"}
		}
		return Sniffed{App: "http", More: true}
	}
	for _, line := range strings.Split(string(b[:end]), "\r\n")[1:] {
		k, v, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "host") {
			continue
		}
		return Sniffed{App: "http", Host: normHost(v, true)}
	}
	return Sniffed{App: "http"}
}

func normHost(h string, stripPort bool) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if stripPort {
		if strings.HasPrefix(h, "[") {
			if i := strings.Index(h, "]"); i > 0 {
				h = h[1:i]
			}
		} else if i := strings.LastIndex(h, ":"); i >= 0 && strings.Count(h, ":") == 1 {
			h = h[:i]
		}
	}
	return strings.TrimSuffix(h, ".")
}

// sniffTLS reassembles the handshake from consecutive handshake records and reads the ClientHello's
// server_name extension.
func sniffTLS(b []byte) Sniffed {
	var hs []byte
	for len(b) > 0 {
		if len(b) < 5 {
			return tlsMore(len(hs) + len(b))
		}
		if b[0] != 0x16 || b[1] != 0x03 {
			return Sniffed{}
		}
		n := int(binary.BigEndian.Uint16(b[3:5]))
		if n == 0 || n > 1<<14+256 {
			return Sniffed{}
		}
		if len(b) < 5+n {
			return tlsMore(len(hs) + len(b))
		}
		hs = append(hs, b[5:5+n]...)
		b = b[5+n:]
		if len(hs) >= 4 {
			if hs[0] != 0x01 {
				return Sniffed{}
			}
			if need := 4 + (int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])); len(hs) >= need {
				return Sniffed{App: "tls", Host: serverName(hs[4:need])}
			}
		}
	}
	return tlsMore(len(hs))
}

func tlsMore(have int) Sniffed {
	if have >= MaxSniff {
		return Sniffed{App: "tls"}
	}
	return Sniffed{App: "tls", More: true}
}

// serverName reads the host_name from a ClientHello body's server_name extension ("" when it has none).
func serverName(h []byte) string {
	p := 2 + 32 // client_version, random
	if len(h) < p+1 {
		return ""
	}
	p += 1 + int(h[p]) // session_id
	if len(h) < p+2 {
		return ""
	}
	p += 2 + int(binary.BigEndian.Uint16(h[p:])) // cipher_suites
	if len(h) < p+1 {
		return ""
	}
	p += 1 + int(h[p]) // compression_methods
	if len(h) < p+2 {
		return ""
	}
	end := p + 2 + int(binary.BigEndian.Uint16(h[p:]))
	p += 2
	if end > len(h) {
		return ""
	}
	for p+4 <= end {
		typ := binary.BigEndian.Uint16(h[p:])
		n := int(binary.BigEndian.Uint16(h[p+2:]))
		p += 4
		if p+n > end {
			return ""
		}
		if typ == 0 { // server_name
			ext := h[p : p+n]
			if len(ext) < 2 {
				return ""
			}
			list := ext[2:]
			if int(binary.BigEndian.Uint16(ext)) < len(list) {
				list = list[:binary.BigEndian.Uint16(ext)]
			}
			for len(list) >= 3 {
				kind := list[0]
				l := int(binary.BigEndian.Uint16(list[1:]))
				if 3+l > len(list) {
					return ""
				}
				if kind == 0 {
					return normHost(string(list[3:3+l]), false)
				}
				list = list[3+l:]
			}
			return ""
		}
		p += n
	}
	return ""
}

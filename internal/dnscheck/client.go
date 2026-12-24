// Package dnscheck verifies the DNS records of a mail server. It brings a
// minimal DNS client, because the Go resolver neither knows TLSA records nor
// lets one bypass the local cache.
package dnscheck

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Record types used here.
const (
	TypeA     = 1
	TypeCNAME = 5
	TypePTR   = 12
	TypeMX    = 15
	TypeTXT   = 16
	TypeAAAA  = 28
	TypeSRV   = 33
	TypeTLSA  = 52
)

// RR is one answer. Data is in presentation format.
type RR struct {
	Type uint16
	Data string
	Pref int // MX
}

// ErrNX means the name does not exist.
var ErrNX = errors.New("nxdomain")

// Client asks one or more recursive resolvers.
type Client struct {
	Servers []string // host:port
	Timeout time.Duration
}

func packName(name string) ([]byte, error) {
	var b []byte
	name = strings.TrimSuffix(name, ".")
	if name != "" {
		for _, l := range strings.Split(name, ".") {
			if len(l) == 0 || len(l) > 63 {
				return nil, fmt.Errorf("invalid name %q", name)
			}
			b = append(append(b, byte(len(l))), l...)
		}
	}
	return append(b, 0), nil
}

func unpackName(msg []byte, off int) (string, int, error) {
	var parts []string
	end, jumps := -1, 0
	for {
		if off >= len(msg) {
			return "", 0, io.ErrUnexpectedEOF
		}
		n := int(msg[off])
		switch {
		case n == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.Join(parts, "."), end, nil
		case n&0xc0 == 0xc0:
			if off+1 >= len(msg) || jumps > 20 {
				return "", 0, errors.New("bad compression")
			}
			if end < 0 {
				end = off + 2
			}
			off = (n&0x3f)<<8 | int(msg[off+1])
			jumps++
		case n > 63 || off+1+n > len(msg):
			return "", 0, errors.New("bad label")
		default:
			parts = append(parts, string(msg[off+1:off+1+n]))
			off += 1 + n
		}
	}
}

// Lookup returns all records of the type. An existing name without such
// records gives an empty list.
func (c *Client) Lookup(ctx context.Context, name string, typ uint16) ([]RR, error) {
	qn, err := packName(name)
	if err != nil {
		return nil, err
	}
	err = errors.New("no resolver configured")
	for range 2 {
		for _, s := range c.Servers {
			var res []RR
			if res, err = c.ask(ctx, s, qn, typ); err == nil || errors.Is(err, ErrNX) {
				return res, err
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
	}
	return nil, err
}

func (c *Client) ask(ctx context.Context, server string, qn []byte, typ uint16) ([]RR, error) {
	id := make([]byte, 2)
	rand.Read(id)
	q := append([]byte{id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}, qn...)
	q = binary.BigEndian.AppendUint16(q, typ)
	q = append(q, 0, 1)
	// EDNS0 with a payload size that avoids fragmentation
	q = append(q, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0)

	to := c.Timeout
	if to == 0 {
		to = 4 * time.Second
	}
	for _, network := range []string{"udp", "tcp"} {
		dctx, cancel := context.WithTimeout(ctx, to)
		var d net.Dialer
		conn, err := d.DialContext(dctx, network, server)
		cancel()
		if err != nil {
			return nil, err
		}
		conn.SetDeadline(time.Now().Add(to))
		msg, err := exchange(conn, network, q)
		conn.Close()
		if err != nil {
			return nil, err
		}
		if msg[2]&2 != 0 && network == "udp" {
			continue // truncated, repeat over TCP
		}
		return parseAnswer(msg, len(qn), typ)
	}
	return nil, errors.New("truncated answer")
}

func exchange(conn net.Conn, network string, q []byte) ([]byte, error) {
	if network == "tcp" {
		if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			return nil, err
		}
		var l [2]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return nil, err
		}
		b := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return nil, err
		}
		if len(b) < 12 {
			return nil, io.ErrUnexpectedEOF
		}
		return b, nil
	}
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}
	b := make([]byte, 4096)
	for {
		n, err := conn.Read(b)
		if err != nil {
			return nil, err
		}
		if n >= 12 && b[0] == q[0] && b[1] == q[1] && b[2]&0x80 != 0 {
			return b[:n], nil
		}
	}
}

func parseAnswer(msg []byte, qnLen int, typ uint16) ([]RR, error) {
	switch msg[3] & 15 {
	case 0:
	case 3:
		return nil, ErrNX
	default:
		return nil, fmt.Errorf("resolver error %d", msg[3]&15)
	}
	n := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12 + qnLen + 4
	var out []RR
	for range n {
		_, o, err := unpackName(msg, off)
		if err != nil {
			return nil, err
		}
		if o+10 > len(msg) {
			return nil, io.ErrUnexpectedEOF
		}
		t := binary.BigEndian.Uint16(msg[o:])
		l := int(binary.BigEndian.Uint16(msg[o+8:]))
		p := o + 10
		if p+l > len(msg) {
			return nil, io.ErrUnexpectedEOF
		}
		d := msg[p : p+l]
		off = p + l
		if t != typ {
			continue
		}
		r := RR{Type: t}
		switch t {
		case TypeA, TypeAAAA:
			a, ok := netip.AddrFromSlice(d)
			if !ok {
				continue
			}
			r.Data = a.String()
		case TypeCNAME, TypePTR:
			r.Data, _, err = unpackName(msg, p)
		case TypeMX:
			if l < 3 {
				continue
			}
			r.Pref = int(binary.BigEndian.Uint16(d))
			r.Data, _, err = unpackName(msg, p+2)
		case TypeSRV:
			if l < 7 {
				continue
			}
			var h string
			h, _, err = unpackName(msg, p+6)
			r.Data = fmt.Sprintf("%d %s", binary.BigEndian.Uint16(d[4:]), h)
		case TypeTXT:
			var b strings.Builder
			for i := 0; i < l; {
				k := int(d[i])
				if i+1+k > l {
					break
				}
				b.Write(d[i+1 : i+1+k])
				i += 1 + k
			}
			r.Data = b.String()
		case TypeTLSA:
			if l < 4 {
				continue
			}
			r.Data = fmt.Sprintf("%d %d %d %s", d[0], d[1], d[2], hex.EncodeToString(d[3:]))
		}
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// ReverseName returns the in-addr.arpa or ip6.arpa name of an address.
func ReverseName(a netip.Addr) string {
	a = a.Unmap()
	b := a.AsSlice()
	var s strings.Builder
	for i := len(b) - 1; i >= 0; i-- {
		if a.Is4() {
			fmt.Fprintf(&s, "%d.", b[i])
		} else {
			fmt.Fprintf(&s, "%x.%x.", b[i]&15, b[i]>>4)
		}
	}
	if a.Is4() {
		return s.String() + "in-addr.arpa"
	}
	return s.String() + "ip6.arpa"
}

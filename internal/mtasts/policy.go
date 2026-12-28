// Package mtasts reads and writes policies for MTA-STS (RFC 8461).
package mtasts

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"xzit.de/maddy-xzitgui/internal/util"
)

// Modes of a policy.
const (
	Testing = "testing"
	Enforce = "enforce"
	None    = "none"
)

const maxAge = 31557600 // one year, the limit of RFC 8461

// Policy is the content of mta-sts.txt plus what belongs into the DNS.
type Policy struct {
	Mode    string    `json:"mode"`
	MX      []string  `json:"mx"`
	MaxAge  int       `json:"max_age"`
	ID      string    `json:"id"`
	Changed time.Time `json:"changed"`
}

// Text renders the file.
func (p Policy) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "version: STSv1\nmode: %s\n", p.Mode)
	for _, m := range p.MX {
		fmt.Fprintf(&b, "mx: %s\n", m)
	}
	fmt.Fprintf(&b, "max_age: %d\n", p.MaxAge)
	return b.String()
}

// Record is the TXT record that announces the policy.
func (p Policy) Record() string { return "v=STSv1; id=" + p.ID }

// Covers reports whether mail may be delivered to host.
func (p Policy) Covers(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return slices.ContainsFunc(p.MX, func(m string) bool {
		if s, ok := strings.CutPrefix(m, "*."); ok {
			// The asterisk stands for exactly one label.
			_, rest, _ := strings.Cut(host, ".")
			return rest == s
		}
		return m == host
	})
}

// Parse reads a file typed by hand. Anything unknown is an error, because
// other servers would silently ignore a typo. The error starts with a code,
// followed by ": " and the line.
func Parse(text string) (Policy, error) {
	p := Policy{MX: []string{}}
	seen := map[string]bool{}
	if len(text) > 16<<10 {
		return p, errors.New("sts_long")
	}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		bad := func(code string) (Policy, error) { return p, errors.New(code + ": " + l) }
		k, v, ok := strings.Cut(l, ":")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || v == "" {
			return bad("sts_line")
		}
		if seen[k] && k != "mx" {
			return bad("sts_twice")
		}
		seen[k] = true
		switch k {
		case "version":
			if v != "STSv1" {
				return bad("sts_version")
			}
		case "mode":
			if v != Testing && v != Enforce && v != None {
				return bad("sts_mode")
			}
			p.Mode = v
		case "mx":
			m := strings.ToLower(strings.TrimSuffix(v, "."))
			name := util.NormDomain(strings.TrimPrefix(m, "*."))
			if !util.ValidDomain(name) {
				return bad("sts_mx")
			}
			if strings.HasPrefix(m, "*.") {
				name = "*." + name
			}
			if !slices.Contains(p.MX, name) {
				p.MX = append(p.MX, name)
			}
		case "max_age":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > maxAge {
				return bad("sts_age")
			}
			p.MaxAge = n
		default:
			return bad("sts_line")
		}
	}
	for _, k := range []string{"version", "mode", "max_age"} {
		if !seen[k] {
			return p, errors.New("sts_need: " + k)
		}
	}
	if len(p.MX) == 0 && p.Mode != None {
		return p, errors.New("sts_need: mx")
	}
	if len(p.MX) > 50 {
		return p, errors.New("sts_long")
	}
	return p, nil
}

// NewID returns an id for the DNS record that differs from the old one, so
// that other servers fetch the file again.
func NewID(old string, now time.Time) string {
	for {
		if id := now.UTC().Format("20060102150405"); id != old {
			return id
		}
		now = now.Add(time.Second)
	}
}

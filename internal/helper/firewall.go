package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	portRe    = regexp.MustCompile(`^\d{1,5}(:\d{1,5})?$`)
	commentRe = regexp.MustCompile(`^[\p{L}\p{N} ._()/+-]{0,60}$`)
)

// guiListen returns the port of the web interface and whether it is reachable
// from outside.
func (h *Helper) guiListen() (port int, public bool) {
	c := struct {
		Listen string `json:"listen"`
		Port   int    `json:"port"`
	}{Port: 8088}
	if b, err := os.ReadFile(h.c.GUIConf); err == nil {
		json.Unmarshal(b, &c)
	}
	if c.Port < 1 || c.Port > 65535 {
		c.Port = 8088
	}
	ip := net.ParseIP(c.Listen)
	return c.Port, ip == nil || !ip.IsLoopback()
}

func (h *Helper) sshPorts(ctx context.Context) []int {
	var out []int
	if s, err := h.run(ctx, runOpts{}, h.c.SSHD, "-T"); err == nil {
		for _, l := range lines(s) {
			if v, ok := strings.CutPrefix(l, "port "); ok {
				if n, err := strconv.Atoi(v); err == nil {
					out = append(out, n)
				}
			}
		}
	}
	if len(out) == 0 {
		out = []int{22}
	}
	return out
}

// split breaks a "ufw ..." line into words, honouring quotes.
func split(s string) []string {
	var out []string
	var cur strings.Builder
	var q rune
	has := false
	for _, r := range s {
		switch {
		case q != 0 && r == q:
			q = 0
		case q == 0 && (r == '\'' || r == '"'):
			q, has = r, true
		case q == 0 && r == ' ':
			if has {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(r)
			has = true
		}
	}
	if has {
		out = append(out, cur.String())
	}
	return out
}

func parseRule(raw string) FWRule {
	r := FWRule{Raw: raw}
	w := split(strings.TrimPrefix(raw, "ufw "))
	if len(w) == 0 {
		return r
	}
	if i := slices.Index(w, "comment"); i > 0 && i+1 < len(w) {
		r.Comment = w[i+1]
		w = append(w[:i:i], w[i+2:]...)
	}
	if w[0] == "route" {
		r.Action, r.Other = "route", strings.Join(w[1:], " ")
		return r
	}
	r.Action = w[0]
	w = w[1:]
	if len(w) == 1 {
		p, proto, _ := strings.Cut(w[0], "/")
		if portListRe.MatchString(p) {
			r.Port, r.Proto = p, proto
		} else {
			r.App = w[0]
		}
		return r
	}
	var other []string
	side := "to"
	for i := 0; i < len(w); i++ {
		next := func() string {
			if i+1 < len(w) {
				i++
				return w[i]
			}
			return ""
		}
		switch w[i] {
		case "in":
		case "out":
			other = append(other, "out")
		case "on":
			other = append(other, "on "+next())
		case "from":
			side = "from"
			if v := next(); v != "any" {
				r.From = v
			}
		case "to":
			side = "to"
			if v := next(); v != "any" {
				other = append(other, "to "+v)
			}
		case "port":
			v := next()
			if side == "to" {
				r.Port = v
			} else {
				other = append(other, "from port "+v)
			}
		case "app":
			r.App = next()
		case "proto":
			r.Proto = next()
		default:
			other = append(other, w[i])
		}
	}
	r.Other = strings.Join(other, " ")
	return r
}

var portListRe = regexp.MustCompile(`^\d{1,5}([:,]\d{1,5})*$`)

func portMatch(spec string, port int) bool {
	for _, p := range strings.Split(spec, ",") {
		a, b, ok := strings.Cut(p, ":")
		lo, _ := strconv.Atoi(a)
		hi := lo
		if ok {
			hi, _ = strconv.Atoi(b)
		}
		if lo <= port && port <= hi {
			return true
		}
	}
	return false
}

func (r FWRule) covers(port int) bool {
	if r.Action != "allow" && r.Action != "limit" || r.Other != "" || r.Proto == "udp" {
		return false
	}
	if r.App != "" {
		return port == 22 && r.App == "OpenSSH"
	}
	if r.Port == "" {
		return r.From != ""
	}
	return portMatch(r.Port, port)
}

func covered(rules []FWRule, port int) bool {
	return slices.ContainsFunc(rules, func(r FWRule) bool { return r.covers(port) })
}

// Profiles that web servers bring along and that open port 443.
var webApps = []string{"Nginx Full", "Nginx HTTPS", "Apache Full", "Apache Secure", "WWW Full", "WWW Secure"}

// webOpen reports whether everybody reaches port 443.
func webOpen(rules []FWRule) bool {
	return slices.ContainsFunc(rules, func(r FWRule) bool {
		return r.From == "" && (r.covers(443) || r.Action == "allow" && r.Other == "" && slices.Contains(webApps, r.App))
	})
}

func (h *Helper) firewall(ctx context.Context) (Firewall, error) {
	fw := Firewall{Rules: []FWRule{}}
	if !fileExists(h.c.UFW) {
		return fw, nil
	}
	fw.Installed = true
	fw.SSHPorts = h.sshPorts(ctx)
	fw.GUIPort, _ = h.guiListen()
	st, err := h.run(ctx, runOpts{}, h.c.UFW, "status", "verbose")
	if err != nil {
		return fw, fail("fw_failed", err)
	}
	for _, l := range lines(st) {
		if v, ok := strings.CutPrefix(l, "Status: "); ok {
			fw.Active = v == "active"
		}
		if v, ok := strings.CutPrefix(l, "Default: "); ok {
			for _, p := range strings.Split(v, ", ") {
				a, dir, _ := strings.Cut(p, " ")
				switch dir {
				case "(incoming)":
					fw.Incoming = a
				case "(outgoing)":
					fw.Outgoing = a
				}
			}
		}
	}
	// "show added" also works while the firewall is off.
	added, err := h.run(ctx, runOpts{}, h.c.UFW, "show", "added")
	if err != nil {
		return fw, fail("fw_failed", err)
	}
	for _, l := range lines(added) {
		if strings.HasPrefix(l, "ufw ") {
			fw.Rules = append(fw.Rules, parseRule(l))
		}
	}
	return fw, nil
}

// protected lists the ports that must stay open and why.
func (h *Helper) protected(fw Firewall) map[int]string {
	m := map[int]string{}
	if port, public := h.guiListen(); public {
		m[port] = "gui"
	}
	for _, p := range fw.SSHPorts {
		m[p] = "ssh"
	}
	return m
}

func (h *Helper) fwShow(ctx context.Context, _ none) (any, error) {
	fw, err := h.firewall(ctx)
	if err != nil {
		return nil, err
	}
	fw.HTTPS = !fw.Active || fw.Incoming == "allow" || webOpen(fw.Rules)
	for port, why := range h.protected(fw) {
		n := 0
		for i := range fw.Rules {
			if fw.Rules[i].covers(port) {
				n++
			}
		}
		for i := range fw.Rules {
			if n == 1 && fw.Rules[i].covers(port) {
				fw.Rules[i].Protect = why
			}
		}
	}
	return fw, nil
}

func (h *Helper) fwEnable(ctx context.Context, _ none) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	fw, err := h.firewall(ctx)
	if err != nil {
		return nil, err
	}
	if !fw.Installed {
		return nil, fail("fw_missing", nil)
	}
	for port, why := range h.protected(fw) {
		if !covered(fw.Rules, port) {
			if _, err := h.run(ctx, runOpts{}, h.c.UFW, "allow", fmt.Sprintf("%d/tcp", port), "comment", map[string]string{"ssh": "SSH", "gui": "maddy xzitgui"}[why]); err != nil {
				return nil, fail("fw_failed", err)
			}
		}
	}
	if _, err := h.run(ctx, runOpts{}, h.c.UFW, "--force", "enable"); err != nil {
		return nil, fail("fw_failed", err)
	}
	return none{}, nil
}

func (h *Helper) fwDisable(ctx context.Context, _ none) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, err := h.run(ctx, runOpts{}, h.c.UFW, "disable"); err != nil {
		return nil, fail("fw_failed", err)
	}
	return none{}, nil
}

func (h *Helper) fwAdd(ctx context.Context, r FWReq) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !slices.Contains([]string{"allow", "deny", "reject", "limit"}, r.Action) ||
		!slices.Contains([]string{"tcp", "udp", ""}, r.Proto) || !portRe.MatchString(r.Port) || !commentRe.MatchString(r.Comment) {
		return nil, fail("bad_request", nil)
	}
	lo, hi, isRange := strings.Cut(r.Port, ":")
	a, _ := strconv.Atoi(lo)
	b := a
	if isRange {
		b, _ = strconv.Atoi(hi)
	}
	if a < 1 || b > 65535 || a > b || (isRange && r.Proto == "") {
		return nil, fail("bad_port", nil)
	}
	var from netip.Prefix
	if r.From != "" {
		p, err := netip.ParsePrefix(r.From)
		if err != nil {
			ip, err := netip.ParseAddr(r.From)
			if err != nil || ip.Zone() != "" {
				return nil, fail("bad_ip", nil)
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		from = p.Masked()
	}
	fw, err := h.firewall(ctx)
	if err != nil {
		return nil, err
	}
	if r.Action == "deny" || r.Action == "reject" {
		for port := range h.protected(fw) {
			if r.Proto == "udp" || port < a || port > b {
				continue
			}
			client, err := netip.ParseAddr(r.ClientIP)
			if !from.IsValid() || err != nil || from.Contains(client.Unmap()) {
				return nil, fail("fw_lockout", errors.New(strconv.Itoa(port)))
			}
		}
	}
	args := []string{r.Action}
	switch {
	case from.IsValid():
		args = append(args, "from", from.String(), "to", "any", "port", r.Port)
		if r.Proto != "" {
			args = append(args, "proto", r.Proto)
		}
	case r.Proto != "":
		args = append(args, r.Port+"/"+r.Proto)
	default:
		args = append(args, r.Port)
	}
	if c := strings.TrimSpace(r.Comment); c != "" {
		args = append(args, "comment", c)
	}
	if _, err := h.run(ctx, runOpts{}, h.c.UFW, args...); err != nil {
		return nil, fail("fw_failed", err)
	}
	return none{}, nil
}

func (h *Helper) fwDelete(ctx context.Context, r FWReq) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	fw, err := h.firewall(ctx)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(fw.Rules, func(x FWRule) bool { return x.Raw == r.Raw })
	if i < 0 {
		return nil, fail("not_found", nil)
	}
	rule := fw.Rules[i]
	rest := slices.Delete(slices.Clone(fw.Rules), i, i+1)
	for port := range h.protected(fw) {
		if rule.covers(port) && !covered(rest, port) {
			return nil, fail("fw_lockout", errors.New(strconv.Itoa(port)))
		}
	}
	w := split(strings.TrimPrefix(rule.Raw, "ufw "))
	if k := slices.Index(w, "comment"); k > 0 {
		w = w[:k]
	}
	args := append([]string{"--force"}, "delete")
	if w[0] == "route" {
		args, w = []string{"--force", "route", "delete"}, w[1:]
	}
	if _, err := h.run(ctx, runOpts{}, h.c.UFW, append(args, w...)...); err != nil {
		return nil, fail("fw_failed", err)
	}
	return none{}, nil
}

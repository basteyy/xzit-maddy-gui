package maddyconf

import (
	"fmt"
	"slices"
	"strings"

	"github.com/basteyy/xzit-maddy-gui/internal/util"
)

// Alias forwards mail for Address to Targets.
type Alias struct {
	Address string   `json:"address"`
	Targets []string `json:"targets"`
	Enabled bool     `json:"enabled"`
	Note    string   `json:"note,omitempty"`
}

// Rules is the state behind the switches and the alias list. Blocked entries
// are "*" (whole server), a domain or an address.
type Rules struct {
	Aliases     []Alias  `json:"aliases"`
	RecvBlocked []string `json:"recv_blocked"`
	SendBlocked []string `json:"send_blocked"`
}

// Validate normalises r and rejects anything that could break the text files.
func (r *Rules) Validate() error {
	norm := func(in []string) ([]string, error) {
		out := []string{}
		for _, e := range in {
			e = util.NormAddr(e)
			if e != "*" && !util.ValidDomain(e) && !util.ValidAddr(e) {
				return nil, fmt.Errorf("invalid entry %q", e)
			}
			if !slices.Contains(out, e) {
				out = append(out, e)
			}
		}
		slices.Sort(out)
		return out, nil
	}
	var err error
	if r.RecvBlocked, err = norm(r.RecvBlocked); err != nil {
		return err
	}
	if r.SendBlocked, err = norm(r.SendBlocked); err != nil {
		return err
	}
	if r.Aliases == nil {
		r.Aliases = []Alias{}
	}
	seen := map[string]bool{}
	for i := range r.Aliases {
		a := &r.Aliases[i]
		a.Address = util.NormAddr(a.Address)
		if !util.ValidAddr(a.Address) {
			return fmt.Errorf("invalid alias %q", a.Address)
		}
		if seen[a.Address] {
			return fmt.Errorf("duplicate alias %q", a.Address)
		}
		seen[a.Address] = true
		var ts []string
		for _, t := range a.Targets {
			t = util.NormAddr(t)
			if !util.ValidTarget(t) {
				return fmt.Errorf("invalid target %q", t)
			}
			if !slices.Contains(ts, t) {
				ts = append(ts, t)
			}
		}
		if len(ts) == 0 || len(ts) > 100 {
			return fmt.Errorf("alias %q needs 1 to 100 targets", a.Address)
		}
		a.Targets = ts
		if len(a.Note) > 200 || strings.ContainsAny(a.Note, "\r\n") {
			return fmt.Errorf("invalid note for %q", a.Address)
		}
	}
	slices.SortFunc(r.Aliases, func(a, b Alias) int { return strings.Compare(a.Address, b.Address) })
	return nil
}

const fileHead = "# Written by xzit maddy gui. Changes made by hand will be overwritten.\n"

// expandManual turns entries without a domain ("sales: anna"), which apply to
// every local domain, into full addresses.
func expandManual(manual map[string][]string, domains []string) map[string][]string {
	out := map[string][]string{}
	for k, ts := range manual {
		if strings.Contains(k, "@") {
			out[util.NormAddr(k)] = ts
		}
	}
	for k, ts := range manual {
		if strings.Contains(k, "@") {
			continue
		}
		for _, d := range domains {
			addr := util.NormAddr(k + "@" + d)
			if _, ok := out[addr]; ok {
				continue // the full address wins
			}
			var full []string
			for _, t := range ts {
				if !strings.Contains(t, "@") {
					t += "@" + d
				}
				full = append(full, util.NormAddr(t))
			}
			out[addr] = full
		}
	}
	return out
}

// Files renders the three table files. manual contains the entries of the
// administrator's own alias file; they are only needed to extend blocks and
// to follow aliases that point there.
func (r *Rules) Files(manual map[string][]string, domains []string) (aliases, recv, send string) {
	short := map[string]bool{} // entries without a domain
	for k := range manual {
		for _, d := range domains {
			addr := util.NormAddr(k + "@" + d)
			_, full := manual[addr]
			short[addr] = !full && !strings.Contains(k, "@")
		}
	}
	manual = expandManual(manual, domains)
	recvSet := map[string]bool{}
	for _, e := range r.RecvBlocked {
		recvSet[e] = true
	}
	sendSet := map[string]bool{}
	for _, e := range r.SendBlocked {
		sendSet[e] = true
	}
	blocked := func(set map[string]bool, addr string) bool {
		_, d, _ := util.SplitAddr(addr)
		return set[addr] || set[d]
	}

	active := map[string][]string{}
	for k, v := range manual {
		active[k] = v
	}
	for _, a := range r.Aliases {
		if a.Enabled {
			active[a.Address] = a.Targets
		}
	}
	// maddy resolves an alias only once, so aliases that point to other
	// aliases are flattened here.
	var resolve func(addr string, path []string) []string
	resolve = func(addr string, path []string) []string {
		ts, ok := active[addr]
		if !ok || slices.Contains(path, addr) {
			return []string{addr}
		}
		var out []string
		for _, t := range ts {
			for _, x := range resolve(t, append(path, addr)) {
				if !slices.Contains(out, x) {
					out = append(out, x)
				}
			}
		}
		return out
	}

	recvOut, sendOut := slices.Clone(r.RecvBlocked), slices.Clone(r.SendBlocked)
	var al strings.Builder
	al.WriteString(fileHead)
	extend := func(addr string, targets []string) []string {
		var left []string
		for _, t := range targets {
			if !blocked(recvSet, t) {
				left = append(left, t)
			}
			// The owner of a blocked mailbox must not get around the
			// block by using one of its aliases as sender.
			if blocked(sendSet, t) && !slices.Contains(sendOut, addr) {
				sendOut = append(sendOut, addr)
			}
		}
		// Nobody left to receive the mail: refuse it instead of losing it.
		if len(left) == 0 && len(targets) > 0 && !slices.Contains(recvOut, addr) {
			recvOut = append(recvOut, addr)
		}
		return left
	}
	for _, a := range r.Aliases {
		if !a.Enabled {
			continue
		}
		full := resolve(a.Address, nil)
		left := extend(a.Address, full)
		if len(left) == 0 {
			left = full
		}
		fmt.Fprintf(&al, "%s: %s\n", a.Address, strings.Join(left, ", "))
	}
	for addr, ts := range manual {
		if !util.ValidAddr(addr) {
			continue
		}
		if !short[addr] {
			// maddy looks up the result in our file as well. With short
			// entries it does not, because the domain is missing.
			ts = resolve(addr, nil)
		}
		extend(addr, ts)
	}
	list := func(es []string) string {
		slices.Sort(es)
		var b strings.Builder
		b.WriteString(fileHead)
		for _, e := range es {
			fmt.Fprintf(&b, "%s: off\n", e)
		}
		return b.String()
	}
	return al.String(), list(recvOut), list(sendOut)
}

// ParseAliases reads the format of maddy's table.file.
func ParseAliases(text string) map[string][]string {
	out := map[string][]string{}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, _ := strings.Cut(l, ":")
		k = strings.TrimSpace(k)
		for _, t := range strings.Split(v, ",") {
			if t = strings.TrimSpace(t); t != "" && k != "" {
				out[k] = append(out[k], t)
			}
		}
	}
	return out
}

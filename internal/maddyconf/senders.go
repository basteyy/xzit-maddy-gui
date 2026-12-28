package maddyconf

import (
	"fmt"
	"slices"
	"strings"

	"xzit.de/maddy-xzitgui/internal/util"
)

// maddy checks with prepare_email who may use an address as sender. The
// default is the table that also distributes incoming mail. That is wrong as
// soon as a mailbox forwards its mail: its owner could no longer send, and the
// target could send in its name. So there is a table of its own.

const sendersName = "xzit_senders"

// owners returns the mailboxes that may send as addr.
func (r *Rules) owners(addr string, path []string) []string {
	i := slices.IndexFunc(r.Aliases, func(a Alias) bool { return a.Address == addr && a.Enabled })
	if i < 0 || r.Aliases[i].Own || r.Aliases[i].NoSendAs || slices.Contains(path, addr) {
		return []string{addr}
	}
	out := []string{addr}
	for _, t := range r.Aliases[i].Targets {
		for _, o := range r.owners(t, append(path, addr)) {
			if !slices.Contains(out, o) {
				out = append(out, o)
			}
		}
	}
	return out
}

// SendersFile renders the table for prepare_email.
func (r *Rules) SendersFile() string {
	var b strings.Builder
	b.WriteString(fileHead)
	for _, a := range r.Aliases {
		if a.Enabled {
			who := r.owners(a.Address, nil)
			for i := range who {
				who[i] = util.MaddyName(who[i])
			}
			fmt.Fprintf(&b, "%s: %s\n", util.MaddyName(a.Address), strings.Join(who, ", "))
		}
	}
	return b.String()
}

// SenderAddresses returns the addresses a mailbox may send with besides its
// own. manual are the entries of the administrator's alias file; those without
// a domain only count for incoming mail.
func (r *Rules) SenderAddresses(manual map[string][]string, box string) []string {
	out := []string{}
	add := func(a string) {
		if a != box && util.ValidAddr(a) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	for _, a := range r.Aliases {
		if a.Enabled && slices.Contains(r.owners(a.Address, nil), box) {
			add(a.Address)
		}
	}
	for a, ts := range manual {
		if slices.ContainsFunc(ts, func(t string) bool { return slices.Contains(r.owners(t, nil), box) }) {
			add(a)
		}
	}
	slices.Sort(out)
	return out
}

// authorize returns the sender checks of all submission endpoints.
func authorize(f *File) (out []*Node) {
	var walk func([]*Node)
	walk = func(ns []*Node) {
		for _, n := range ns {
			if n.Name == "authorize_sender" {
				out = append(out, n)
			}
			walk(n.Children)
		}
	}
	for _, n := range f.Nodes {
		if n.Name == "submission" {
			walk(n.Children)
		}
	}
	return
}

// HasSenders reports whether maddy.conf uses the table for senders.
func HasSenders(f *File) bool {
	l := authorize(f)
	return len(l) > 0 && f.Top("table.chain", sendersName) != nil &&
		!slices.ContainsFunc(l, func(n *Node) bool { return n.Child("prepare_email", "&"+sendersName) == nil })
}

func integrateSenders(f *File, dir string) (string, error) {
	if HasSenders(f) {
		return f.Src, nil
	}
	rw, subm, checks := f.Top("table.chain", "local_rewrites"), f.Top("submission"), authorize(f)
	if rw == nil || !rw.Block || subm == nil || len(checks) == 0 || f.Top("table.chain", sendersName) != nil {
		return "", ErrLayout
	}
	edits := []Edit{}
	for _, c := range checks {
		p := c.Child("prepare_email", "&local_rewrites")
		if p == nil || p.Block || len(p.Args) != 1 {
			return "", ErrLayout
		}
		edits = append(edits, Edit{p.Start, p.HeadEnd, "prepare_email &" + sendersName})
	}
	// The same steps as for incoming mail, except for our aliases.
	steps := ""
	for _, c := range rw.Children {
		if !slices.Contains(c.Args, dir+"/aliases") {
			steps += "    " + strings.TrimSpace(f.Src[c.Start:c.End]) + "\n"
		}
	}
	at := lineStart(f.Src, subm.Start)
	return Apply(f.Src, append(edits, Edit{at, at, markOpen + " - who may send with which address, managed by the web interface\n" +
		"table.chain " + sendersName + " {\n" + steps + "    optional_step file " + dir + "/senders\n}\n" + markClose + "\n\n"})), nil
}

// HasPlus reports whether mail for name+anything@domain arrives at name@domain.
func HasPlus(f *File) bool {
	rw := f.Top("table.chain", "local_rewrites")
	return rw != nil && slices.ContainsFunc(rw.Children, func(n *Node) bool {
		return len(n.Args) == 3 && n.Args[0] == "regexp" && strings.Contains(n.Args[1], `\+`) && n.Args[2] == "$1@$3"
	})
}

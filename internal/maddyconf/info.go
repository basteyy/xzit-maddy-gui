package maddyconf

import (
	"errors"
	"path/filepath"
	"strings"

	"xzit.de/maddy-xzitgui/internal/util"
)

// Info is the part of maddy.conf the GUI needs to know.
type Info struct {
	Hostname      string   `json:"hostname"`
	Primary       string   `json:"primary"`
	Domains       []string `json:"domains"`
	StateDir      string   `json:"state_dir"`
	CertFile      string   `json:"cert_file"`
	KeyFile       string   `json:"key_file"`
	Selector      string   `json:"selector"`
	DKIMPath      string   `json:"dkim_path"`
	QueueDirs     []string `json:"-"`
	SMTPPorts     []string `json:"smtp_ports"`
	SubmPorts     []string `json:"submission_ports"`
	IMAPPorts     []string `json:"imap_ports"`
	StorageDriver string   `json:"storage_driver"`
	StorageDSN    string   `json:"-"`
	AuthDriver    string   `json:"auth_driver"`
	AuthDSN       string   `json:"-"`
	AuthTable     string   `json:"-"`
	AuthKey       string   `json:"-"`
	AuthValue     string   `json:"-"`
	CanDomains    bool     `json:"can_domains"`
	Integrated    bool     `json:"integrated"`
	AppPasswords  bool     `json:"app_passwords"`
	Filters       bool     `json:"filters"`
	Senders       bool     `json:"senders"`
	Plus          bool     `json:"plus"`
	ManualAliases string   `json:"-"`

	spelled map[string]string // see Spelled
}

// Spelled returns a domain the way it is written in maddy.conf. maddy names the
// file of the DKIM key after it, so it must not change.
func (in Info) Spelled(domain string) string {
	if s := in.spelled[domain]; s != "" {
		return s
	}
	return domain
}

const defaultStateDir = "/var/lib/maddy"

// Describe extracts Info from a parsed file.
func Describe(f *File) Info {
	in := Info{StateDir: defaultStateDir, Selector: "default", DKIMPath: "dkim_keys/{domain}_{selector}.key", spelled: map[string]string{}}
	first := func(v []string) string {
		if len(v) == 0 {
			return ""
		}
		return v[0]
	}
	if n := f.Top("state_dir"); n != nil {
		in.StateDir = first(f.Expand(n.Args))
	}
	if n := f.Top("hostname"); n != nil {
		in.Hostname = util.NormDomain(first(f.Expand(n.Args)))
	}
	if in.Hostname == "" {
		m, _ := f.Macro("hostname")
		in.Hostname = util.NormDomain(first(f.Expand(m)))
	}
	m, _ := f.Macro("primary_domain")
	domain := func(raw string) string {
		d := util.NormDomain(raw)
		if in.spelled[d] == "" {
			in.spelled[d] = raw
		}
		return d
	}
	in.Primary = domain(first(f.Expand(m)))
	if m, ok := f.Macro("local_domains"); ok {
		in.CanDomains = true
		seen := map[string]bool{}
		for _, d := range f.Expand(m) {
			if d = domain(d); d != "" && !seen[d] {
				seen[d] = true
				in.Domains = append(in.Domains, d)
			}
		}
	} else if in.Primary != "" {
		in.Domains = []string{in.Primary}
	}
	if n := f.Top("tls", "file"); n != nil {
		if a := f.Expand(n.Args[1:]); len(a) >= 2 {
			in.CertFile, in.KeyFile = a[0], a[1]
		} else if n.Block {
			if c := n.Child("certs"); c != nil {
				if a := f.Expand(c.Args); len(a) >= 2 {
					in.CertFile, in.KeyFile = a[0], a[1]
				}
			}
		}
	}
	abs := func(p string) string {
		if p != "" && !filepath.IsAbs(p) {
			return filepath.Join(in.StateDir, p)
		}
		return p
	}
	var walk func([]*Node)
	walk = func(ns []*Node) {
		for _, n := range ns {
			switch n.Name {
			case "dkim":
				if a := f.Expand(n.Args); len(a) >= 2 {
					in.Selector = a[len(a)-1]
				}
				if c := n.Child("selector"); c != nil {
					in.Selector = first(f.Expand(c.Args))
				}
				if c := n.Child("key_path"); c != nil {
					in.DKIMPath = first(f.Expand(c.Args))
				}
			case "table.chain":
				if first(n.Args) == "local_rewrites" {
					for _, c := range n.Children {
						if len(c.Args) == 2 && c.Args[0] == "file" && !strings.Contains(c.Args[1], "/xzitgui/") && !strings.Contains(c.Args[1], "/"+firstName+"/") {
							in.ManualAliases = abs(first(f.Expand(c.Args[1:])))
						}
					}
				}
			}
			walk(n.Children)
		}
	}
	walk(f.Nodes)
	in.DKIMPath = abs(in.DKIMPath)

	ports := func(args []string) (out []string) {
		for _, a := range f.Expand(args) {
			if i := strings.LastIndexByte(a, ':'); i >= 0 {
				out = append(out, a[i+1:])
			}
		}
		return
	}
	dbOf := func(n *Node) (drv, dsn string) {
		if n == nil {
			return "", ""
		}
		if c := n.Child("driver"); c != nil {
			drv = first(f.Expand(c.Args))
		}
		if c := n.Child("dsn"); c != nil {
			dsn = strings.Join(f.Expand(c.Args), " ")
		}
		if drv == "sqlite3" {
			dsn = strings.TrimPrefix(dsn, "file:")
			if i := strings.IndexByte(dsn, '?'); i >= 0 {
				dsn = dsn[:i]
			}
			dsn = abs(dsn)
		}
		return
	}
	for _, n := range f.Nodes {
		switch n.Name {
		case "smtp":
			in.SMTPPorts = append(in.SMTPPorts, ports(n.Args)...)
		case "submission":
			in.SubmPorts = append(in.SubmPorts, ports(n.Args)...)
		case "imap":
			in.IMAPPorts = append(in.IMAPPorts, ports(n.Args)...)
		case "target.queue", "queue":
			loc := first(n.Args)
			if c := n.Child("location"); c != nil {
				loc = first(f.Expand(c.Args))
			}
			if loc != "" {
				in.QueueDirs = append(in.QueueDirs, abs(loc))
			}
		case "storage.imapsql", "imapsql":
			if first(n.Args) == "local_mailboxes" {
				in.StorageDriver, in.StorageDSN = dbOf(n)
			}
		case "auth.pass_table", "pass_table":
			if first(n.Args) == "local_authdb" {
				t := n.Child("table")
				in.AuthDriver, in.AuthDSN = dbOf(t)
				in.AuthTable, in.AuthKey, in.AuthValue = "", "key", "value"
				for name, to := range map[string]*string{"table_name": &in.AuthTable, "key_column": &in.AuthKey, "value_column": &in.AuthValue} {
					if t != nil && t.Child(name) != nil {
						*to = first(f.Expand(t.Child(name).Args))
					}
				}
			}
		}
	}
	in.Integrated = IsIntegrated(f)
	in.AppPasswords = HasAppPasswords(f)
	in.Filters, in.Senders, in.Plus = HasFilters(f), HasSenders(f), HasPlus(f)
	return in
}

// SetDomains rewrites the local_domains macro. The primary domain always
// stays in the list.
func SetDomains(f *File, domains []string) (string, error) {
	n := f.Top("$(local_domains)", "=")
	if n == nil {
		return "", errors.New("maddy.conf has no $(local_domains) variable")
	}
	in := Describe(f)
	parts := []string{"$(local_domains)", "="}
	if in.Primary != "" {
		parts = append(parts, "$(primary_domain)")
	}
	for _, d := range domains {
		if d != in.Primary {
			parts = append(parts, in.Spelled(d))
		}
	}
	return Apply(f.Src, []Edit{{n.Start, n.HeadEnd, strings.Join(parts, " ")}}), nil
}

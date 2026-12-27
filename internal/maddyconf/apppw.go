package maddyconf

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// maddy stores one password per mailbox, but asks several password sources in
// turn. App passwords use that: every slot is a source of its own with at most
// one password per mailbox.

// AppSlots is the number of app passwords a mailbox can have.
const AppSlots = 10

const appName = "xzit_app_passwords"

// AppFile returns the name of the table file of a slot, counted from 1.
func AppFile(slot int) string { return fmt.Sprintf("app_passwords_%d", slot) }

// AppPassword is an additional password of a mailbox.
type AppPassword struct {
	ID      string    `json:"id"`
	Address string    `json:"address"`
	Name    string    `json:"name"`
	By      string    `json:"by,omitempty"`
	Created time.Time `json:"created"`
	Slot    int       `json:"slot,omitempty"`
	Hash    string    `json:"hash,omitempty"`
}

// FreeSlot returns the lowest unused slot of a mailbox or 0. Passwords keep
// their slot, so that removing one never interrupts another.
func FreeSlot(list []AppPassword, addr string) int {
	for s := 1; s <= AppSlots; s++ {
		if !slices.ContainsFunc(list, func(p AppPassword) bool { return p.Address == addr && p.Slot == s }) {
			return s
		}
	}
	return 0
}

// AppFiles renders the table files, one per slot.
func AppFiles(list []AppPassword) [AppSlots]string {
	var out [AppSlots]string
	for i := range out {
		var ls []string
		for _, p := range list {
			if p.Slot == i+1 {
				ls = append(ls, p.Address+": "+p.Hash+"\n")
			}
		}
		slices.Sort(ls)
		out[i] = fileHead + strings.Join(ls, "")
	}
	return out
}

func appBlock(dir, auth string) string {
	var b strings.Builder
	b.WriteString(markOpen + " - app passwords, managed by the web interface\n")
	// Without "user", an app password would survive the deletion of its
	// mailbox on the command line.
	b.WriteString("auth.plain_separate " + appName + " {\n    user &" + auth + "\n")
	for s := 1; s <= AppSlots; s++ {
		b.WriteString("    pass pass_table file " + dir + "/" + AppFile(s) + "\n")
	}
	b.WriteString("}\n" + markClose + "\n\n")
	return b.String()
}

const appUse = "    " + markOpen + "\n    auth &" + appName + "\n    " + markClose + "\n"

// logins returns the endpoints that ask for a password.
func logins(f *File) (out []*Node) {
	for _, n := range f.Nodes {
		if (n.Name == "submission" || n.Name == "imap") && n.Block {
			out = append(out, n)
		}
	}
	return
}

// HasAppPasswords reports whether maddy.conf uses the app passwords.
func HasAppPasswords(f *File) bool {
	if f.Top("auth.plain_separate", appName) == nil {
		return false
	}
	eps := logins(f)
	if len(eps) == 0 {
		return false
	}
	// We consider it working if at least one submission or imap endpoint uses it.
	for _, n := range eps {
		if n.Child("auth", "&"+appName) != nil {
			return true
		}
	}
	return false
}

// integrateApp adds the block for app passwords. It is asked before the normal
// password: this costs next to nothing, and if both fail, the log contains the
// reason of the normal one.
func integrateApp(f *File, dir string) (string, error) {
	if HasAppPasswords(f) {
		return f.Src, nil
	}
	if f.Top("auth.plain_separate", appName) != nil {
		return "", ErrLayout
	}
	name, edits := "", []Edit{}
	for _, ep := range logins(f) {
		a := ep.Child("auth")
		if a == nil || len(a.Args) != 1 || !strings.HasPrefix(a.Args[0], "&") {
			continue
		}
		if name != "" && a.Args[0][1:] != name {
			return "", fmt.Errorf("%w: inconsistent auth sources (%s vs %s)", ErrLayout, name, a.Args[0][1:])
		}
		name = a.Args[0][1:]
		at := lineStart(f.Src, a.Start)
		if strings.TrimSpace(f.Src[at:a.Start]) != "" {
			return "", fmt.Errorf("%w: auth directive is not on its own line", ErrLayout)
		}
		edits = append(edits, Edit{at, at, appUse})
	}
	db := f.Top("auth.pass_table", name)
	if name == "" || db == nil {
		return "", fmt.Errorf("%w: could not find auth source for submission/imap", ErrLayout)
	}
	at := lineStart(f.Src, db.Start)
	return Apply(f.Src, append(edits, Edit{at, at, appBlock(dir, name)})), nil
}

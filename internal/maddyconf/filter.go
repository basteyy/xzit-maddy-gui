package maddyconf

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"xzit.de/maddy-xzitgui/internal/util"
)

// Limits of the filters of one mailbox.
const (
	MaxBlocked = 500
	MaxSorts   = 50
)

// Filter holds the blocked senders and sorting rules of one mailbox. maddy
// runs a small script for every mail; it reads the file of the mailbox.
type Filter struct {
	Junk    string   `json:"junk"`
	Blocked []string `json:"blocked"` // addresses or domains
	Rules   []Sort   `json:"rules"`   // the first match wins
}

// Sort moves matching mail to a folder.
type Sort struct {
	Field  string `json:"field"` // from, to or subject
	Value  string `json:"value"`
	Folder string `json:"folder"`
	Seen   bool   `json:"seen,omitempty"`
}

// ValidFolder reports whether a folder name is safe for maddy and IMAP. The
// dot separates subfolders.
func ValidFolder(n string) bool {
	if n == "" || utf8.RuneCountInString(n) > 100 || !utf8.ValidString(n) || n != strings.TrimSpace(n) {
		return false
	}
	if strings.HasPrefix(n, "-") || strings.HasPrefix(n, ".") || strings.HasSuffix(n, ".") || strings.Contains(n, "..") {
		return false
	}
	return !strings.ContainsFunc(n, func(r rune) bool { return r < 0x20 || r == 0x7f || strings.ContainsRune(`*%\"`, r) })
}

// Validate normalises the filter. The errors are codes for the interface.
func (f *Filter) Validate() error {
	out := []string{}
	for _, b := range f.Blocked {
		b = strings.TrimPrefix(util.NormAddr(b), "@")
		if b == "" {
			continue
		}
		if !util.ValidDomain(b) && !util.ValidTarget(b) {
			return fmt.Errorf("bad_sender: %s", b)
		}
		if !slices.Contains(out, b) {
			out = append(out, b)
		}
	}
	slices.Sort(out)
	f.Blocked = out
	if f.Rules == nil {
		f.Rules = []Sort{}
	}
	if len(f.Blocked) > MaxBlocked || len(f.Rules) > MaxSorts {
		return errors.New("filter_limit")
	}
	for i := range f.Rules {
		r := &f.Rules[i]
		r.Value, r.Folder = strings.TrimSpace(r.Value), strings.TrimSpace(r.Folder)
		if !slices.Contains([]string{"from", "to", "subject"}, r.Field) {
			return errors.New("bad_request")
		}
		if r.Value == "" || utf8.RuneCountInString(r.Value) > 200 || strings.ContainsFunc(r.Value, func(c rune) bool { return c < 0x20 }) {
			return errors.New("bad_rule")
		}
		if strings.EqualFold(r.Folder, "INBOX") {
			r.Folder = "INBOX"
		}
		if !ValidFolder(r.Folder) {
			return fmt.Errorf("bad_folder: %s", r.Folder)
		}
	}
	return nil
}

// Empty reports whether there is nothing to do.
func (f *Filter) Empty() bool { return len(f.Blocked) == 0 && len(f.Rules) == 0 }

// Apply returns the folder and flags for a mail, both empty for the inbox.
// sender comes from the SMTP envelope.
func (f *Filter) Apply(sender string, h mail.Header) (folder string, flags []string) {
	from := decode(h.Get("From"))
	senders := []string{util.NormAddr(sender)}
	if l, err := mail.ParseAddressList(h.Get("From")); err == nil {
		for _, a := range l {
			senders = append(senders, util.NormAddr(a.Address))
		}
	} else if i, j := strings.LastIndexByte(from, '<'), strings.LastIndexByte(from, '>'); i >= 0 && j > i {
		senders = append(senders, util.NormAddr(from[i+1:j]))
	}
	for _, s := range senders {
		_, d, ok := util.SplitAddr(s)
		if !ok {
			continue
		}
		for _, b := range f.Blocked {
			if b == s || (!strings.Contains(b, "@") && (d == b || strings.HasSuffix(d, "."+b))) {
				return f.Junk, nil
			}
		}
	}
	text := map[string]string{
		"from":    strings.ToLower(from + " " + strings.Join(senders, " ")),
		"to":      strings.ToLower(decode(h.Get("To")) + " " + decode(h.Get("Cc"))),
		"subject": strings.ToLower(decode(h.Get("Subject"))),
	}
	for _, r := range f.Rules {
		if strings.Contains(text[r.Field], strings.ToLower(r.Value)) {
			if r.Seen {
				flags = []string{`\Seen`}
			}
			return r.Folder, flags
		}
	}
	return "", nil
}

// cp1252 maps the bytes 0x80 to 0x9f of Windows-1252.
var cp1252 = []rune("€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008dŽ\u008f\u0090‘’“”•–—˜™š›œ\u009džŸ")

var words = mime.WordDecoder{CharsetReader: func(charset string, in io.Reader) (io.Reader, error) {
	b, err := io.ReadAll(in)
	if err != nil {
		return nil, err
	}
	win := strings.EqualFold(charset, "windows-1252") || strings.EqualFold(charset, "cp1252")
	if !win && !strings.HasPrefix(strings.ToLower(charset), "iso-8859-") {
		return nil, fmt.Errorf("charset %s", charset)
	}
	var s strings.Builder
	for _, c := range b {
		switch {
		case win && c >= 0x80 && c < 0xa0:
			s.WriteRune(cp1252[c-0x80])
		case strings.EqualFold(charset, "iso-8859-15") && c == 0xa4:
			s.WriteRune('€')
		default:
			s.WriteRune(rune(c))
		}
	}
	return strings.NewReader(s.String()), nil
}}

func decode(s string) string {
	if d, err := words.DecodeHeader(s); err == nil {
		return d
	}
	return s
}

// readHeader reads the header tolerantly: lines it does not understand are
// skipped instead of ending the search.
func readHeader(r io.Reader) mail.Header {
	h, last := mail.Header{}, ""
	sc := bufio.NewScanner(io.LimitReader(r, 1<<20))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		l := strings.TrimRight(sc.Text(), "\r")
		if l == "" {
			break
		}
		if l[0] == ' ' || l[0] == '\t' {
			if v := h[last]; len(v) > 0 {
				v[len(v)-1] += " " + strings.TrimSpace(l)
			}
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			last = ""
			continue
		}
		// mail.Header.Get expects the canonical form.
		last = ""
		for _, c := range []string{"From", "To", "Cc", "Subject"} {
			if strings.EqualFold(strings.TrimSpace(k), c) {
				last = c
				h[c] = append(h[c], strings.TrimSpace(v))
			}
		}
	}
	return h
}

// FilterDir is the folder with one file per mailbox.
func FilterDir(dir string) string { return filepath.Join(dir, "filters") }

// RunFilter is the program maddy starts for a mailbox that has filters. args
// are the account and the sender, the mail comes from in. Whatever goes wrong,
// the mail ends up in the inbox.
func RunFilter(dir string, args []string, in io.Reader, out io.Writer) error {
	if len(args) < 2 || strings.ContainsAny(args[0], "/\x00") {
		return errors.New("filter: wrong arguments")
	}
	b, err := os.ReadFile(filepath.Join(FilterDir(dir), args[0]+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var f Filter
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	folder, flags := f.Apply(args[1], readHeader(in))
	if folder != "" {
		fmt.Fprintln(out, folder)
		for _, x := range flags {
			fmt.Fprintln(out, x)
		}
	}
	return nil
}

// FilterScript is what maddy.conf points to. It is a shell script and not the
// program itself, because maddy refuses to start if the program is missing. So
// mail keeps flowing after the interface was uninstalled.
func FilterScript(dir, program string) string {
	return `#!/bin/sh
# Written by maddy xzitgui. maddy runs this for every mail that is delivered to
# a mailbox. Arguments: mailbox, sender.
case "$1" in */*) exit 0 ;; esac
[ -s "` + FilterDir(dir) + `/$1.json" ] || exit 0
[ -x "` + program + `" ] || exit 0
exec "` + program + `" filter "$1" "$2"
`
}

// ScriptFile is the name of the script in the rules folder.
const ScriptFile = "filter.sh"

// filterCmd must not use {original_rcpt_to}: maddy 0.9.8 never returns from
// expanding it if one mail goes to two addresses that point to each other.
func filterCmd(dir string) string {
	return `command /bin/sh ` + dir + "/" + ScriptFile + ` {account_name} {sender} {
            timeout 20s
            interrupt_timeout 5s
        }`
}

func mailboxes(f *File) *Node {
	for _, n := range []string{"storage.imapsql", "imapsql"} {
		if s := f.Top(n, "local_mailboxes"); s != nil && s.Block {
			return s
		}
	}
	return nil
}

// HasFilters reports whether maddy.conf runs the filters.
func HasFilters(f *File) bool {
	s := mailboxes(f)
	if s == nil {
		return false
	}
	g := s.Child("imap_filter")
	if g == nil {
		return false
	}
	return slices.ContainsFunc(g.Children, func(n *Node) bool {
		return n.Name == "command" && slices.ContainsFunc(n.Args, func(a string) bool { return strings.HasSuffix(a, "/xzitgui/"+ScriptFile) })
	})
}

func integrateFilters(f *File, dir string) (string, error) {
	if HasFilters(f) {
		return f.Src, nil
	}
	s := mailboxes(f)
	if s == nil {
		return "", ErrLayout
	}
	if g := s.Child("imap_filter"); g != nil {
		if !g.Block {
			return "", ErrLayout
		}
		// Filters of the administrator come first and win.
		at := lineStart(f.Src, g.BodyEnd)
		return Apply(f.Src, []Edit{{at, at, "        " + markOpen + "\n        " + filterCmd(dir) + "\n        " + markClose + "\n"}}), nil
	}
	at := lineStart(f.Src, s.BodyEnd)
	return Apply(f.Src, []Edit{{at, at, "\n    " + markOpen + " - sorting rules and blocked senders\n    imap_filter {\n        " + filterCmd(dir) + "\n    }\n    " + markClose + "\n"}}), nil
}

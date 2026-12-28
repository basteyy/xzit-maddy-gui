package maddyconf

import (
	"errors"
	"strings"
)

// Dir holds the files the GUI writes and maddy reads.
const Dir = "/etc/maddy/xzitgui"

const (
	markOpen  = "# >>> maddy xzitgui"
	markClose = "# <<< maddy xzitgui"
)

// ErrLayout is returned when maddy.conf differs too much from the default
// layout to be extended automatically.
var ErrLayout = errors.New("maddy.conf does not use the default layout")

// The tables look up "*", the domain and the address in one small text file.
// maddy re-reads these files on its own every 15 seconds.
func tables(dir string) string {
	t := func(kind, file string) string {
		return `table.chain xzit_` + kind + `_all {
    step regexp ".*" "*"
    step file ` + dir + "/" + file + `
}
table.chain xzit_` + kind + `_domain {
    step regexp "(.+)@(.+)" "$2"
    step file ` + dir + "/" + file + `
}
table.chain xzit_` + kind + `_address {
    optional_step regexp "([^+]+)\+(.+)@(.+)" "$1@$3"
    step file ` + dir + "/" + file + `
}
`
	}
	return markOpen + " - switches for receiving and sending, managed by the web interface\n" +
		t("recv", "recv_blocked") + t("send", "send_blocked") + markClose + "\n\n"
}

const recvBlock = `
    ` + markOpen + `
    destination_in &xzit_recv_all {
        reject 451 4.3.2 "Mail reception is paused, please try again later"
    }
    destination_in &xzit_recv_domain {
        reject 550 5.2.1 "This domain does not accept mail at the moment"
    }
    destination_in &xzit_recv_address {
        reject 550 5.2.1 "This mailbox does not accept mail at the moment"
    }
    ` + markClose + `
`

const sendBlock = `
    ` + markOpen + `
    source_in &xzit_send_all {
        reject 451 4.3.2 "Sending is switched off on this server"
    }
    source_in &xzit_send_domain {
        reject 550 5.7.1 "Sending is switched off for this domain"
    }
    source_in &xzit_send_address {
        reject 550 5.7.1 "Sending is switched off for this address"
    }
    ` + markClose + `
`

// Rewritten recipients are routed once more: local ones go to the mailbox,
// foreign ones to the outgoing queue. A foreign address can only get here
// through an alias, so this does not create an open relay. A blocked mailbox
// can only show up here as one of several targets of an alias; its copy is
// dropped while the others are delivered.
const forwardBlock = markOpen + `
        reroute {
            destination_in &xzit_recv_domain {
                deliver_to dummy
            }
            destination_in &xzit_recv_address {
                deliver_to dummy
            }
            destination postmaster $(local_domains) {
                deliver_to &local_mailboxes
            }
            default_destination {
                deliver_to &remote_queue
            }
        }
        ` + markClose

// IsIntegrated reports whether the GUI blocks are present.
func IsIntegrated(f *File) bool {
	if FirstDir(f) != "" {
		return false
	}
	for _, n := range []string{"recv", "send"} {
		for _, k := range []string{"_all", "_domain", "_address"} {
			if f.Top("table.chain", "xzit_"+n+k) == nil {
				return false
			}
		}
	}
	return true
}

// Parts that can be missing in maddy.conf.
const (
	PartRules   = "rules"
	PartApps    = "apps"
	PartFilters = "filters"
	PartSenders = "senders"
)

// Missing returns the parts maddy.conf does not contain yet.
func Missing(f *File) []string {
	out := []string{}
	for _, p := range []struct {
		name string
		has  func(*File) bool
	}{{PartRules, IsIntegrated}, {PartApps, HasAppPasswords}, {PartFilters, HasFilters}, {PartSenders, HasSenders}} {
		if !p.has(f) {
			out = append(out, p.name)
		}
	}
	return out
}

// Integrate adds the blocks for switches, aliases and forwarding. App
// passwords, filters and the table of senders are added if the layout of
// maddy.conf allows it; without them only these functions are missing.
func Integrate(f *File, dir string) (string, error) {
	if old := FirstDir(f); old != "" {
		t, err := adopt(f, old, dir)
		if err != nil {
			return "", err
		}
		if f, err = Parse(t); err != nil {
			return "", err
		}
	}
	text, err := integrateRules(f, dir)
	if err != nil {
		return "", err
	}
	if f, err = Parse(text); err != nil {
		return "", err
	}
	for _, part := range []func(*File, string) (string, error){integrateApp, integrateFilters, integrateSenders} {
		t, err := part(f, dir)
		if err != nil {
			continue
		}
		if f, err = Parse(t); err != nil {
			return "", err
		}
		text = t
	}
	return text, nil
}

func integrateRules(f *File, dir string) (string, error) {
	if IsIntegrated(f) {
		return f.Src, nil
	}
	if strings.Contains(f.Src, markOpen) {
		return "", ErrLayout
	}
	rewrites := f.Top("table.chain", "local_rewrites")
	routing := f.Top("msgpipeline", "local_routing")
	subm := f.Top("submission")
	queue := f.Top("target.queue", "remote_queue")
	if rewrites == nil || routing == nil || subm == nil || queue == nil || !routing.Block || !subm.Block || !rewrites.Block {
		return "", ErrLayout
	}
	if _, ok := f.Macro("local_domains"); !ok {
		return "", ErrLayout
	}
	var dest *Node
	for _, n := range routing.Children {
		if n.Name != "destination" {
			continue
		}
		for _, a := range n.Args {
			if a == "$(local_domains)" {
				dest = n
			}
		}
	}
	if dest == nil {
		return "", ErrLayout
	}
	mod := dest.Child("modify")
	deliver := dest.Child("deliver_to", "&local_mailboxes")
	if mod == nil || mod.Child("replace_rcpt", "&local_rewrites") == nil || deliver == nil || deliver.Block {
		return "", ErrLayout
	}
	edits := []Edit{
		{routing.Start, routing.Start, tables(dir)},
		{routing.BodyStart, routing.BodyStart, recvBlock},
		{deliver.Start, deliver.End, forwardBlock},
		{lineStart(f.Src, rewrites.BodyEnd), lineStart(f.Src, rewrites.BodyEnd),
			"\n    " + markOpen + "\n    optional_step file " + dir + "/aliases\n    " + markClose + "\n"},
	}
	for _, ep := range f.Nodes {
		if ep.Name != "submission" {
			continue
		}
		var src *Node
		for _, n := range ep.Children {
			if n.Name == "source" || n.Name == "source_in" || n.Name == "default_source" {
				src = n
				break
			}
		}
		if src == nil {
			return "", ErrLayout
		}
		at := lineStart(f.Src, src.Start)
		edits = append(edits, Edit{at, at, strings.TrimPrefix(sendBlock, "\n") + "\n"})
	}
	return Apply(f.Src, edits), nil
}

// Snippets returns the blocks for a manual installation.
func Snippets(dir string) map[string]string {
	return map[string]string{
		"tables":     strings.TrimSpace(tables(dir)),
		"recv":       strings.TrimSpace(recvBlock),
		"send":       strings.TrimSpace(sendBlock),
		"forward":    forwardBlock,
		"aliases":    "optional_step file " + dir + "/aliases",
		"app":        strings.TrimSpace(appBlock(dir, "local_authdb")),
		"app_use":    "auth &" + appName,
		"filter":     "imap_filter {\n        " + filterCmd(dir) + "\n    }",
		"senders":    "table.chain " + sendersName + " {\n    # here: the steps of local_rewrites without " + dir + "/aliases\n    optional_step file " + dir + "/senders\n}",
		"sender_use": "prepare_email &" + sendersName,
	}
}

func lineStart(s string, i int) int { return strings.LastIndexByte(s[:i], '\n') + 1 }

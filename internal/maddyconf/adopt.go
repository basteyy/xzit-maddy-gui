package maddyconf

import (
	"path"
	"slices"
	"strings"
)

// The first release was called xzit maddy gui and kept its files in a folder
// of its own. Its blocks in maddy.conf are the same apart from that folder.
const (
	firstName   = "xzit-maddy-gui"
	firstMarker = "xzit maddy gui"
)

// FirstDir returns the folder of the first release if maddy.conf still reads
// from it. Switches and aliases have no effect until Integrate changed that.
func FirstDir(f *File) string {
	for _, n := range f.Nodes {
		if n.Name != "table.chain" {
			continue
		}
		for _, c := range n.Children {
			for _, a := range c.Args {
				if path.Base(path.Dir(a)) == firstName {
					return path.Dir(a)
				}
			}
		}
	}
	return ""
}

// adopt points the blocks of the first release to dir.
func adopt(f *File, old, dir string) (string, error) {
	text := strings.ReplaceAll(f.Src, old+"/", dir+"/")
	for _, m := range []string{"# >>> ", "# <<< "} {
		text = strings.ReplaceAll(text, m+firstMarker, m+"maddy xzitgui")
	}
	f, err := Parse(text)
	if err != nil {
		return "", err
	}
	// A table of senders that was added next to the old blocks contains our
	// aliases by mistake, so the target of an alias could send in its name.
	t := f.Top("table.chain", sendersName)
	if t == nil {
		return text, nil
	}
	edits := []Edit{}
	for _, c := range t.Children {
		if slices.Contains(c.Args, dir+"/aliases") {
			end := c.End
			if i := strings.IndexByte(text[end:], '\n'); i >= 0 {
				end += i + 1
			}
			edits = append(edits, Edit{lineStart(text, c.Start), end, ""})
		}
	}
	return Apply(text, edits), nil
}

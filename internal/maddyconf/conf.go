// Package maddyconf reads maddy.conf far enough to find blocks and edit them
// in place. Comments and formatting of the administrator stay untouched.
package maddyconf

import (
	"errors"
	"fmt"
	"strings"
)

// Node is one directive. Offsets point into the source text.
type Node struct {
	Name     string
	Args     []string
	Children []*Node
	Block    bool

	Start     int // first byte of the directive
	HeadEnd   int // end of the directive line without the opening brace
	BodyStart int // first byte after "{"
	BodyEnd   int // position of the closing "}"
	End       int // first byte after the directive
}

// File is a parsed configuration file.
type File struct {
	Src   string
	Nodes []*Node
}

type token struct {
	text       string
	start, end int
	quoted     bool
	nl         bool // a line break precedes this token
}

func lex(src string) ([]token, error) {
	var out []token
	nl := true
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			nl = true
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '\\' && i+1 < len(src) && (src[i+1] == '\n' || strings.HasPrefix(src[i+1:], "\r\n")):
			// line continuation
			i += 2
			if src[i-1] == '\r' {
				i++
			}
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '"':
			start := i
			i++
			var b strings.Builder
			for {
				if i >= len(src) {
					return nil, errors.New("unterminated quote")
				}
				if src[i] == '\\' && i+1 < len(src) && src[i+1] == '"' {
					b.WriteByte('"')
					i += 2
					continue
				}
				if src[i] == '"' {
					i++
					break
				}
				b.WriteByte(src[i])
				i++
			}
			out = append(out, token{b.String(), start, i, true, nl})
			nl = false
		default:
			start := i
			for i < len(src) && !strings.ContainsRune(" \t\r\n", rune(src[i])) {
				i++
			}
			out = append(out, token{src[start:i], start, i, false, nl})
			nl = false
		}
	}
	return out, nil
}

// Parse builds the directive tree.
func Parse(src string) (*File, error) {
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	nodes, err := p.block(false)
	if err != nil {
		return nil, err
	}
	return &File{Src: src, Nodes: nodes}, nil
}

type parser struct {
	toks []token
	pos  int
}

func (p *parser) block(inner bool) ([]*Node, error) {
	var nodes []*Node
	for p.pos < len(p.toks) {
		t := p.toks[p.pos]
		if t.text == "}" && !t.quoted {
			if !inner {
				return nil, fmt.Errorf("unexpected } at offset %d", t.start)
			}
			return nodes, nil
		}
		n := &Node{Name: t.text, Start: t.start, HeadEnd: t.end, End: t.end}
		p.pos++
		for p.pos < len(p.toks) {
			t = p.toks[p.pos]
			if t.nl {
				break
			}
			if !t.quoted && t.text == "}" {
				break
			}
			if !t.quoted && t.text == "{}" {
				n.Block, n.BodyStart, n.BodyEnd, n.End = true, t.start+1, t.start+1, t.end
				p.pos++
				break
			}
			if !t.quoted && t.text == "{" {
				p.pos++
				n.Block, n.BodyStart = true, t.end
				ch, err := p.block(true)
				if err != nil {
					return nil, err
				}
				if p.pos >= len(p.toks) {
					return nil, fmt.Errorf("block %q is not closed", n.Name)
				}
				n.Children = ch
				n.BodyEnd, n.End = p.toks[p.pos].start, p.toks[p.pos].end
				p.pos++
				break
			}
			n.Args = append(n.Args, t.text)
			n.HeadEnd, n.End = t.end, t.end
			p.pos++
		}
		nodes = append(nodes, n)
	}
	if inner {
		return nil, errors.New("missing }")
	}
	return nodes, nil
}

// Top returns the first top-level directive with that name whose first
// arguments match args.
func (f *File) Top(name string, args ...string) *Node { return find(f.Nodes, name, args...) }

// Child returns the first matching child directive.
func (n *Node) Child(name string, args ...string) *Node {
	if n == nil {
		return nil
	}
	return find(n.Children, name, args...)
}

func find(nodes []*Node, name string, args ...string) *Node {
next:
	for _, n := range nodes {
		if n.Name != name || len(n.Args) < len(args) {
			continue
		}
		for i, a := range args {
			if n.Args[i] != a {
				continue next
			}
		}
		return n
	}
	return nil
}

// Macro returns the raw values of "$(name) = ...".
func (f *File) Macro(name string) ([]string, bool) {
	n := f.Top("$("+name+")", "=")
	if n == nil {
		return nil, false
	}
	return n.Args[1:], true
}

// Expand resolves macros inside values.
func (f *File) Expand(vals []string) []string { return f.expand(vals, 0) }

func (f *File) expand(vals []string, depth int) []string {
	if depth > 8 {
		return vals
	}
	var out []string
	for _, v := range vals {
		if strings.HasPrefix(v, "$(") && strings.IndexByte(v, ')') == len(v)-1 {
			m, _ := f.Macro(v[2 : len(v)-1])
			out = append(out, f.expand(m, depth+1)...)
			continue
		}
		for {
			i := strings.Index(v, "$(")
			if i < 0 {
				break
			}
			j := strings.IndexByte(v[i:], ')')
			if j < 0 {
				break
			}
			m, _ := f.Macro(v[i+2 : i+j])
			m = f.expand(m, depth+1)
			r := ""
			if len(m) > 0 {
				r = m[0]
			}
			v = v[:i] + r + v[i+j+1:]
		}
		out = append(out, v)
	}
	return out
}

// Edit is a replacement of Src[From:To].
type Edit struct {
	From, To int
	Text     string
}

// Apply performs edits. They must not overlap.
func Apply(src string, edits []Edit) string {
	for i := 1; i < len(edits); i++ {
		for j := i; j > 0 && edits[j].From < edits[j-1].From; j-- {
			edits[j], edits[j-1] = edits[j-1], edits[j]
		}
	}
	var b strings.Builder
	last := 0
	for _, e := range edits {
		b.WriteString(src[last:e.From])
		b.WriteString(e.Text)
		last = e.To
	}
	b.WriteString(src[last:])
	return b.String()
}

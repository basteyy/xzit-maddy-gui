// Package minify shrinks CSS and JavaScript without external tools. The
// JavaScript part is deliberately careful: it removes comments and white space
// but keeps line breaks where a missing semicolon could matter.
package minify

import (
	"regexp"
	"strings"
)

// CSS removes comments and white space.
func CSS(s string) string {
	b := make([]byte, 0, len(s))
	space := false
	last := byte(0)
	paren := 0 // inside (...) operators like + need their spaces
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				i = len(s)
			} else {
				if s[i+2] == '!' { // licence notes stay
					b = append(b, s[i:i+end+4]...)
				}
				i += end + 4
			}
			space = true
			continue
		case c == '"' || c == '\'':
			if space && last != 0 && !strings.ContainsRune("{};,:(>", rune(last)) {
				b = append(b, ' ')
			}
			space = false
			j := i + 1
			for j < len(s) && s[j] != c {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			j = min(j+1, len(s))
			b = append(b, s[i:j]...)
			last, i = s[j-1], j
			continue
		case c == 'u' && strings.HasPrefix(s[i:], "url(") && i+4 < len(s) && s[i+4] != '"' && s[i+4] != '\'':
			end := strings.IndexByte(s[i:], ')')
			if end > 0 {
				if space && last != 0 && !strings.ContainsRune("{};,:(", rune(last)) {
					b = append(b, ' ')
				}
				space = false
				b = append(b, s[i:i+end+1]...)
				last, i = ')', i+end+1
				continue
			}
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			space = true
			i++
			continue
		}
		if space {
			drop := last == 0 || strings.IndexByte("{};,", last) >= 0 || strings.IndexByte("{};,", c) >= 0
			if paren == 0 {
				drop = drop || last == '>' || c == '>' || last == ':' || c == '!'
			} else {
				drop = drop || last == '(' || c == ')'
			}
			if last == ':' {
				// "--name: ;" is an empty custom property and keeps its space
				drop = c != ';' && c != '}'
			}
			if !drop {
				b = append(b, ' ')
			}
			space = false
		}
		if c == '(' {
			paren++
		}
		if c == ')' && paren > 0 {
			paren--
		}
		if c == '}' && last == ';' {
			b = b[:len(b)-1]
		}
		b = append(b, c)
		last = c
		i++
	}
	return string(b)
}

var regexAfterWord = regexp.MustCompile(`(?:^|[^\w$.])(return|typeof|case|in|of|delete|void|throw|new|else|do|await|yield)$`)

func isWord(c byte) bool {
	return c == '_' || c == '$' || c == '\\' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// JS removes comments, indentation and redundant spaces.
func JS(s string) string {
	out := make([]byte, 0, len(s))
	// tail returns the last significant byte already written
	tail := func() byte {
		if len(out) == 0 || out[len(out)-1] == '\n' {
			return 0
		}
		return out[len(out)-1]
	}
	space, nl := false, false
	// Every "${" inside a template literal pushes a brace depth.
	var tmpl []int
	depth := 0

	emitGap := func(next byte) {
		l := tail()
		if (space || nl) && l != 0 {
			if nl {
				// A line break is only removed where no statement can end.
				if strings.IndexByte("{;,([:?&|=<>*%!~^", l) < 0 && strings.IndexByte("}),;]:?&|=<>*%.^", next) < 0 {
					out = append(out, '\n')
				}
			} else if isWord(l) && isWord(next) || l == next && (l == '+' || l == '-') || l == '/' && next == '/' {
				out = append(out, ' ')
			}
		}
		space, nl = false, false
	}
	template := func(i int) int { // i points behind ` or }
		for i < len(s) {
			switch {
			case s[i] == '\\':
				out = append(out, s[i])
				if i++; i < len(s) {
					out = append(out, s[i])
				}
				i++
			case s[i] == '`':
				out = append(out, '`')
				return i + 1
			case s[i] == '$' && i+1 < len(s) && s[i+1] == '{':
				out = append(out, '$', '{')
				tmpl = append(tmpl, depth)
				depth++
				return i + 2
			default:
				out = append(out, s[i])
				i++
			}
		}
		return i
	}

	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '\n' || c == '\r':
			nl = true
			i++
		case c == ' ' || c == '\t' || c == '\f' || c == '\v':
			space = true
			i++
		case c == '/' && i+1 < len(s) && s[i+1] == '/':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				i = len(s)
				break
			}
			if s[i+2] == '!' { // licence notes stay
				if len(out) > 0 {
					out = append(out, '\n')
				}
				out = append(append(out, s[i:i+end+4]...), '\n')
				space, nl = false, false
				i += end + 4
				break
			}
			if strings.Contains(s[i:i+end+4], "\n") {
				nl = true
			}
			space = true
			i += end + 4
		case c == '"' || c == '\'':
			emitGap(c)
			j := i + 1
			for j < len(s) && s[j] != c {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			j = min(j+1, len(s))
			out = append(out, s[i:j]...)
			i = j
		case c == '`':
			emitGap(c)
			out = append(out, c)
			i = template(i + 1)
		case c == '/':
			l := tail()
			ahead := out[max(0, len(out)-12):]
			isRegex := l == 0 || strings.IndexByte("(,=:[!&|?{};+-*%~^<>\n", l) >= 0 || regexAfterWord.Match(ahead)
			emitGap(c)
			if !isRegex {
				out = append(out, c)
				i++
				break
			}
			j, class := i+1, false
			for j < len(s) && s[j] != '\n' {
				if s[j] == '\\' {
					j += 2
					continue
				}
				if s[j] == '[' {
					class = true
				} else if s[j] == ']' {
					class = false
				} else if s[j] == '/' && !class {
					break
				}
				j++
			}
			j = min(j+1, len(s))
			out = append(out, s[i:j]...)
			i = j
		default:
			emitGap(c)
			if c == '{' {
				depth++
			}
			if c == '}' {
				depth--
				if n := len(tmpl); n > 0 && tmpl[n-1] == depth {
					tmpl = tmpl[:n-1]
					out = append(out, '}')
					i = template(i + 1)
					break
				}
			}
			out = append(out, c)
			i++
		}
	}
	return string(out)
}

var htmlComment = regexp.MustCompile(`(?s)<!--.*?-->`)
var htmlGap = regexp.MustCompile(`>\s+<`)
var spaces = regexp.MustCompile(`\s+`)

// HTML shrinks the page shell. It must not contain <pre> or inline scripts.
func HTML(s string) string {
	s = htmlComment.ReplaceAllString(s, "")
	s = htmlGap.ReplaceAllString(s, "> <")
	return strings.TrimSpace(spaces.ReplaceAllString(s, " "))
}

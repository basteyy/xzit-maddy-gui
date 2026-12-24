package auth

import (
	"errors"
	"fmt"
	"strings"
)

// A small QR encoder (byte mode, error correction level M, versions 1-15).
// It is enough for otpauth links and avoids sending the secret anywhere.

type qrBlock struct{ ec, n1, k1, n2, k2 int }

// ISO/IEC 18004 table 9, level M
var qrM = []qrBlock{{}, {10, 1, 16, 0, 0}, {16, 1, 28, 0, 0}, {26, 1, 44, 0, 0}, {18, 2, 32, 0, 0},
	{24, 2, 43, 0, 0}, {16, 4, 27, 0, 0}, {18, 4, 31, 0, 0}, {22, 2, 38, 2, 39}, {22, 3, 36, 2, 37},
	{26, 4, 43, 1, 44}, {30, 1, 50, 4, 51}, {22, 6, 36, 2, 37}, {22, 8, 37, 1, 38}, {24, 4, 40, 5, 41}, {24, 5, 41, 5, 42}}

var qrAlign = [][]int{{}, {}, {6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34}, {6, 22, 38}, {6, 24, 42}, {6, 26, 46},
	{6, 28, 50}, {6, 30, 54}, {6, 32, 58}, {6, 34, 62}, {6, 26, 46, 66}, {6, 26, 48, 70}}

var gfExp [512]byte
var gfLog [256]int

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = i
		x <<= 1
		if x > 255 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[gfLog[a]+gfLog[b]]
}

func rsEC(data []byte, n int) []byte {
	gen := []byte{1}
	for i := 0; i < n; i++ {
		next := make([]byte, len(gen)+1)
		for j, g := range gen {
			next[j] ^= g
			next[j+1] ^= gfMul(g, gfExp[i])
		}
		gen = next
	}
	rem := make([]byte, n)
	for _, d := range data {
		f := d ^ rem[0]
		copy(rem, rem[1:])
		rem[n-1] = 0
		for j := 0; j < n; j++ {
			rem[j] ^= gfMul(gen[j+1], f)
		}
	}
	return rem
}

func bch(v, poly, bits int) int {
	r := v << bits
	top := 0
	for p := poly; p > 1; p >>= 1 {
		top++
	}
	for i := 31; i >= top; i-- {
		if r>>i&1 == 1 {
			r ^= poly << (i - top)
		}
	}
	return v<<bits | r
}

// QR returns the module matrix for text.
func QR(text string) ([][]bool, error) {
	data := []byte(text)
	ver := 0
	for v := 1; v < len(qrM); v++ {
		b := qrM[v]
		lenBits := 8
		if v >= 10 {
			lenBits = 16
		}
		if 4+lenBits+8*len(data) <= 8*(b.n1*b.k1+b.n2*b.k2) {
			ver = v
			break
		}
	}
	if ver == 0 {
		return nil, errors.New("text too long for QR code")
	}
	b := qrM[ver]
	capacity := b.n1*b.k1 + b.n2*b.k2

	var bits []bool
	put := func(v, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, v>>i&1 == 1)
		}
	}
	put(4, 4)
	if ver >= 10 {
		put(len(data), 16)
	} else {
		put(len(data), 8)
	}
	for _, c := range data {
		put(int(c), 8)
	}
	for i := 0; i < 4 && len(bits) < capacity*8; i++ {
		bits = append(bits, false)
	}
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}
	for pad := 0xec; len(bits) < capacity*8; pad ^= 0xec ^ 0x11 {
		put(pad, 8)
	}
	cw := make([]byte, capacity)
	for i, v := range bits {
		if v {
			cw[i/8] |= 128 >> (i % 8)
		}
	}

	var blocks, ecs [][]byte
	for i, p := 0, 0; i < b.n1+b.n2; i++ {
		k := b.k1
		if i >= b.n1 {
			k = b.k2
		}
		blocks = append(blocks, cw[p:p+k])
		ecs = append(ecs, rsEC(cw[p:p+k], b.ec))
		p += k
	}
	var out []byte
	for i := 0; i < max(b.k1, b.k2); i++ {
		for _, bl := range blocks {
			if i < len(bl) {
				out = append(out, bl[i])
			}
		}
	}
	for i := 0; i < b.ec; i++ {
		for _, e := range ecs {
			out = append(out, e[i])
		}
	}

	n := 17 + 4*ver
	m := make([][]bool, n)
	fixed := make([][]bool, n)
	for i := range m {
		m[i], fixed[i] = make([]bool, n), make([]bool, n)
	}
	set := func(r, c int, v bool) { m[r][c], fixed[r][c] = v, true }
	finder := func(r, c int) {
		for y := -1; y <= 7; y++ {
			for x := -1; x <= 7; x++ {
				if r+y < 0 || c+x < 0 || r+y >= n || c+x >= n {
					continue
				}
				in := y >= 0 && y <= 6 && x >= 0 && x <= 6
				ring := in && (y == 0 || y == 6 || x == 0 || x == 6)
				core := y >= 2 && y <= 4 && x >= 2 && x <= 4
				set(r+y, c+x, ring || core)
			}
		}
	}
	finder(0, 0)
	finder(0, n-7)
	finder(n-7, 0)
	for i := 8; i < n-8; i++ {
		set(6, i, i%2 == 0)
		set(i, 6, i%2 == 0)
	}
	al := qrAlign[ver]
	for i, r := range al {
		for j, c := range al {
			if (i == 0 && j == 0) || (i == 0 && j == len(al)-1) || (i == len(al)-1 && j == 0) {
				continue
			}
			for y := -2; y <= 2; y++ {
				for x := -2; x <= 2; x++ {
					set(r+y, c+x, y == -2 || y == 2 || x == -2 || x == 2 || (x == 0 && y == 0))
				}
			}
		}
	}
	format := func(mask int) {
		// level M = 00
		f := bch(mask, 0x537, 10) ^ 0x5412
		for i := 0; i < 15; i++ {
			v := f>>i&1 == 1
			switch {
			case i < 6:
				set(i, 8, v)
			case i < 8:
				set(i+1, 8, v)
			case i == 8:
				set(8, 7, v)
			default:
				set(8, 14-i, v)
			}
			if i < 8 {
				set(8, n-1-i, v)
			} else {
				set(n-15+i, 8, v)
			}
		}
		set(n-8, 8, true)
	}
	format(0)
	if ver >= 7 {
		f := bch(ver, 0x1f25, 12)
		for i := 0; i < 18; i++ {
			v := f>>i&1 == 1
			set(i/3, n-11+i%3, v)
			set(n-11+i%3, i/3, v)
		}
	}
	i := 0
	up := true
	for c := n - 1; c > 0; c -= 2 {
		if c == 6 {
			c--
		}
		for k := 0; k < n; k++ {
			r := k
			if up {
				r = n - 1 - k
			}
			for d := 0; d < 2; d++ {
				if fixed[r][c-d] {
					continue
				}
				if i < len(out)*8 {
					m[r][c-d] = out[i/8]>>(7-i%8)&1 == 1
				}
				i++
			}
		}
		up = !up
	}

	masks := []func(r, c int) bool{
		func(r, c int) bool { return (r+c)%2 == 0 },
		func(r, c int) bool { return r%2 == 0 },
		func(r, c int) bool { return c%3 == 0 },
		func(r, c int) bool { return (r+c)%3 == 0 },
		func(r, c int) bool { return (r/2+c/3)%2 == 0 },
		func(r, c int) bool { return r*c%2+r*c%3 == 0 },
		func(r, c int) bool { return (r*c%2+r*c%3)%2 == 0 },
		func(r, c int) bool { return ((r+c)%2+r*c%3)%2 == 0 },
	}
	best, bestScore := 0, -1
	flip := func(k int) {
		for r := range m {
			for c := range m {
				if !fixed[r][c] && masks[k](r, c) {
					m[r][c] = !m[r][c]
				}
			}
		}
	}
	for k := range masks {
		flip(k)
		format(k)
		if s := qrPenalty(m); bestScore < 0 || s < bestScore {
			best, bestScore = k, s
		}
		flip(k)
	}
	flip(best)
	format(best)
	return m, nil
}

func qrPenalty(m [][]bool) int {
	n, score, dark := len(m), 0, 0
	at := func(r, c int, t bool) bool {
		if t {
			return m[c][r]
		}
		return m[r][c]
	}
	pat := []bool{true, false, true, true, true, false, true}
	for _, t := range []bool{false, true} {
		for r := 0; r < n; r++ {
			run := 1
			for c := 1; c <= n; c++ {
				if c < n && at(r, c, t) == at(r, c-1, t) {
					run++
					continue
				}
				if run >= 5 {
					score += run - 2
				}
				run = 1
			}
			for c := 0; c+7 <= n; c++ {
				ok := true
				for i, p := range pat {
					if at(r, c+i, t) != p {
						ok = false
						break
					}
				}
				if !ok {
					continue
				}
				light := func(from, to int) bool {
					for x := from; x < to; x++ {
						if x >= 0 && x < n && at(r, x, t) {
							return false
						}
					}
					return true
				}
				if light(c-4, c) || light(c+7, c+11) {
					score += 40
				}
			}
		}
	}
	for r := 0; r < n; r++ {
		for c := 0; c < n; c++ {
			if m[r][c] {
				dark++
			}
			if r+1 < n && c+1 < n && m[r][c] == m[r+1][c] && m[r][c] == m[r][c+1] && m[r][c] == m[r+1][c+1] {
				score += 3
			}
		}
	}
	d := dark*100/(n*n) - 50
	if d < 0 {
		d = -d
	}
	return score + d/5*10
}

// QRSVG renders the matrix with a quiet zone. Colours are fixed because
// scanners need dark modules on a light background, also in dark mode.
func QRSVG(text string) (string, error) {
	m, err := QR(text)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	n := len(m) + 8
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h%dv%dH0z"/><path d="`, n, n, n, n)
	for r := range m {
		for c := 0; c < len(m); c++ {
			if m[r][c] {
				w := 1
				for c+w < len(m) && m[r][c+w] {
					w++
				}
				fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", c+4, r+4, w, w)
				c += w
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}

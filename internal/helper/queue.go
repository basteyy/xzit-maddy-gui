package helper

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"mime"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"xzit.de/maddy-xzitgui/internal/util"
)

var idRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,80}$`)

type queueMeta struct {
	From     string
	To       []string
	RcptErrs map[string]*struct {
		Code         int
		EnhancedCode []int
		Message      string
	}
	TriesCount   map[string]int
	FirstAttempt time.Time
	LastAttempt  time.Time
}

func subjectOf(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	subj, in := "", false
	for sc.Scan() {
		l := sc.Text()
		if in && (strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t")) {
			subj += " " + strings.TrimSpace(l)
			continue
		}
		if in {
			break
		}
		if len(l) > 8 && strings.EqualFold(l[:8], "subject:") {
			subj, in = strings.TrimSpace(l[8:]), true
		}
	}
	if d, err := new(mime.WordDecoder).DecodeHeader(subj); err == nil {
		subj = d
	}
	if r := []rune(subj); len(r) > 200 {
		subj = string(r[:200]) + "…"
	}
	return subj
}

func (h *Helper) queueList(context.Context, none) (any, error) {
	in, err := h.info()
	if err != nil {
		return nil, err
	}
	out := []QueueItem{}
	for _, dir := range in.QueueDirs {
		names, _ := filepath.Glob(filepath.Join(dir, "*.meta"))
		for _, n := range names {
			b, err := os.ReadFile(n)
			if err != nil {
				continue // delivered in the meantime
			}
			var m queueMeta
			if json.Unmarshal(b, &m) != nil {
				continue
			}
			base := strings.TrimSuffix(n, ".meta")
			it := QueueItem{ID: filepath.Base(base), From: m.From, First: m.FirstAttempt, Last: m.LastAttempt,
				Subject: subjectOf(base + ".header"), Rcpts: []QueueRcpt{}}
			if st, err := os.Stat(base + ".body"); err == nil {
				it.Size = st.Size()
			}
			tries := math.MaxInt
			for _, r := range m.To {
				q := QueueRcpt{Address: r, Tries: m.TriesCount[r]}
				if e := m.RcptErrs[r]; e != nil {
					q.Error = strings.TrimSpace(fmt.Sprintf("%d %s", e.Code, e.Message))
				}
				tries = min(tries, q.Tries)
				it.Attempts = max(it.Attempts, q.Tries)
				it.Rcpts = append(it.Rcpts, q)
			}
			// Defaults of target.queue: 5 minutes, factor 1.25.
			it.Next = m.LastAttempt
			if tries > 0 && tries < 1000 {
				it.Next = m.LastAttempt.Add(time.Duration(float64(5*time.Minute) * math.Pow(1.25, float64(tries-1))))
			}
			out = append(out, it)
		}
	}
	slices.SortFunc(out, func(a, b QueueItem) int { return b.First.Compare(a.First) })
	return out, nil
}

func (h *Helper) queueFiles(id string) ([]string, error) {
	if id != "*" && !idRe.MatchString(id) {
		return nil, fail("bad_request", nil)
	}
	in, err := h.info()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, dir := range in.QueueDirs {
		if id == "*" {
			names, _ := filepath.Glob(filepath.Join(dir, "*.meta"))
			out = append(out, names...)
		} else if p := filepath.Join(dir, id+".meta"); fileExists(p) {
			out = append(out, p)
		}
	}
	if len(out) == 0 && id != "*" {
		return nil, fail("not_found", nil)
	}
	return out, nil
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func (h *Helper) queueDelete(_ context.Context, r IDReq) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	files, err := h.queueFiles(r.ID)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		base := strings.TrimSuffix(f, ".meta")
		// The metadata goes first: without it maddy ignores the rest.
		for _, ext := range []string{".meta", ".header", ".body"} {
			if err := os.Remove(base + ext); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, fail("write_failed", err)
			}
		}
	}
	// maddy reads the message from disk before the next attempt, finds
	// nothing and forgets it.
	return none{}, nil
}

func (h *Helper) queueRetry(ctx context.Context, r IDReq) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	files, err := h.queueFiles(r.ID)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		// Keep every field, only move the time of the last attempt back.
		var m map[string]json.RawMessage
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		m["LastAttempt"], _ = json.Marshal(time.Now().Add(-30 * 24 * time.Hour))
		nb, _ := json.Marshal(m)
		if !fileExists(strings.TrimSuffix(f, ".meta") + ".body") {
			continue
		}
		if err := util.WriteFile(f, append(nb, '\n'), 0o660, h.uid, h.gid); err != nil {
			log.Printf("helper: queue: %v", err)
		}
	}
	// The times of the next attempts are only read at startup.
	return none{}, h.applyConf(ctx)
}

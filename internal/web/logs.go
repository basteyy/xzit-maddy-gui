package web

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/basteyy/xzit-maddy-gui/internal/stats"
)

type logLine struct {
	Time   time.Time       `json:"t"`
	Module string          `json:"m"`
	Text   string          `json:"x"`
	Fields json.RawMessage `json:"f,omitempty"`
	Level  string          `json:"l"`
}

func parseLog(b []byte) (logLine, bool) {
	var e struct {
		Stamp   string          `json:"__REALTIME_TIMESTAMP"`
		Message json.RawMessage `json:"MESSAGE"`
	}
	if json.Unmarshal(b, &e) != nil {
		return logLine{}, false
	}
	us, _ := strconv.ParseInt(e.Stamp, 10, 64)
	m, t, f := stats.Split(stats.Message(e.Message))
	l := logLine{Time: time.UnixMicro(us).UTC(), Module: m, Text: t, Level: "info"}
	if json.Valid([]byte(f)) {
		l.Fields = json.RawMessage(f)
	} else if f != "" {
		l.Text += " " + f
	}
	low := strings.ToLower(t)
	switch {
	case strings.Contains(low, "error") || strings.Contains(low, "fail") || strings.Contains(low, "panic") || strings.Contains(low, "not delivered"):
		l.Level = "error"
	case strings.Contains(low, "reject") || strings.Contains(low, "retry") || strings.Contains(low, "quarantin") || strings.Contains(low, "warning") || strings.Contains(low, "too many"):
		l.Level = "warn"
	}
	return l, true
}

// logStream sends the last lines and then everything new as server-sent
// events.
func (s *Server) logStream(c *reqCtx) (any, error) {
	fl, ok := c.w.(http.Flusher)
	if !ok {
		return nil, errCode(500, "internal")
	}
	cfg := s.set.Get()
	cmd := exec.CommandContext(c.ctx(), cfg.Journalctl, "-u", cfg.MaddyUnit, "-o", "json", "--output-fields=MESSAGE", "--no-pager", "-f", "-n", "300")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	h := c.w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	lines := make(chan []byte, 64)
	go func() {
		defer close(lines)
		rd := bufio.NewReaderSize(out, 128<<10)
		for {
			b, err := rd.ReadBytes('\n')
			if len(b) > 1 {
				select {
				case lines <- b:
				case <-c.ctx().Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	fmt.Fprint(c.w, ": ok\n\n")
	fl.Flush()
	for {
		select {
		case <-c.ctx().Done():
			return nil, nil
		case <-ping.C:
			// The session may have ended in the meantime.
			if _, ok := s.sess.get(cookieOf(c.r), time.Duration(cfg.IdleMinutes)*time.Minute, time.Duration(cfg.MaxHours)*time.Hour); !ok {
				return nil, nil
			}
			fmt.Fprint(c.w, ": ping\n\n")
			fl.Flush()
		case b, ok := <-lines:
			if !ok {
				return nil, nil
			}
			if l, ok := parseLog(b); ok {
				j, _ := json.Marshal(l)
				fmt.Fprintf(c.w, "data: %s\n\n", j)
				if len(lines) == 0 {
					fl.Flush()
				}
			}
		}
	}
}

func cookieOf(r *http.Request) string {
	if c, err := r.Cookie(cookieName); err == nil {
		return c.Value
	}
	return ""
}

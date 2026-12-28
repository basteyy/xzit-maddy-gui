package web

import (
	"bufio"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"time"
)

type auditEntry struct {
	Time   time.Time `json:"t"`
	Admin  string    `json:"admin"`
	IP     string    `json:"ip"`
	Action string    `json:"action"`
	Target string    `json:"target,omitempty"`
}

const auditMaxSize = 4 << 20

// audit records who changed what.
func (s *Server) audit(name, ip, action, target string) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	p := filepath.Join(s.set.Get().DataDir, "audit.jsonl")
	if st, err := os.Stat(p); err == nil && st.Size() > auditMaxSize {
		os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("web: audit: %v", err)
		return
	}
	defer f.Close()
	json.NewEncoder(f).Encode(auditEntry{time.Now().UTC(), name, ip, action, target})
}

func (c *reqCtx) log(action, target string) {
	name := c.admin.Name
	if c.sess.Box != "" {
		name = c.sess.Box
	}
	c.s.audit(name, c.ip, action, target)
}

func (s *Server) auditList(*reqCtx) (any, error) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	var all []auditEntry
	p := filepath.Join(s.set.Get().DataDir, "audit.jsonl")
	for _, n := range []string{p + ".1", p} {
		f, err := os.Open(n)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var e auditEntry
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				all = append(all, e)
			}
		}
		f.Close()
	}
	out := []auditEntry{}
	for i := len(all) - 1; i >= 0 && len(out) < 300; i-- {
		out = append(out, all[i])
	}
	return map[string]any{"entries": out}, nil
}

package helper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"xzit.de/maddy-xzitgui/internal/maddyconf"
	"xzit.de/maddy-xzitgui/internal/util"
)

// Helper executes privileged operations.
type Helper struct {
	c        Config
	mu       sync.Mutex // serialises everything that changes the system
	uid, gid int
	job      jobState
	verMu    sync.Mutex
	verStamp time.Time
	ver      string
}

// New prepares a helper. The maddy user must exist.
func New(c Config) (*Helper, error) {
	h := &Helper{c: c}
	u, err := user.Lookup(c.MaddyUser)
	if err != nil {
		return nil, err
	}
	h.uid, _ = strconv.Atoi(u.Uid)
	h.gid, _ = strconv.Atoi(u.Gid)
	return h, nil
}

func fail(code string, err error) error {
	d := ""
	if err != nil {
		d = err.Error()
	}
	return &Error{Code: code, Detail: d}
}

type peerKey struct{}

// Serve listens on the unix socket until ctx ends.
func (h *Helper) Serve(ctx context.Context) error {
	g, err := user.Lookup(h.c.GUIUser)
	if err != nil {
		return err
	}
	guiUID, _ := strconv.Atoi(g.Uid)
	guiGID, _ := strconv.Atoi(g.Gid)
	if err := os.MkdirAll(filepath.Dir(h.c.Socket), 0o755); err != nil {
		return err
	}
	os.Remove(h.c.Socket)
	old := syscall.Umask(0o177)
	l, err := net.Listen("unix", h.c.Socket)
	syscall.Umask(old)
	if err != nil {
		return err
	}
	if err := os.Chown(h.c.Socket, 0, guiGID); err != nil {
		return err
	}
	if err := os.Chmod(h.c.Socket, 0o660); err != nil {
		return err
	}

	srv := &http.Server{
		Handler:           h.handler(guiUID),
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			uid := -1
			if rc, err := c.(*net.UnixConn).SyscallConn(); err == nil {
				rc.Control(func(fd uintptr) {
					if cr, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
						uid = int(cr.Uid)
					}
				})
			}
			return context.WithValue(ctx, peerKey{}, uid)
		},
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	log.Printf("helper: listening on %s", h.c.Socket)
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type opFunc func(ctx context.Context, body []byte) (any, error)

func op[T any](f func(context.Context, T) (any, error)) opFunc {
	return func(ctx context.Context, body []byte) (any, error) {
		var req T
		if len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				return nil, fail("bad_request", err)
			}
		}
		return f(ctx, req)
	}
}

type none struct{}

func (h *Helper) handler(guiUID int) http.Handler {
	ops := map[string]opFunc{
		"status":           op(h.status),
		"service":          op(h.service),
		"accounts.list":    op(h.accountsList),
		"account.create":   op(h.accountCreate),
		"account.password": op(h.accountPassword),
		"account.verify":   op(h.accountVerify),
		"account.print":    op(h.accountPrint),
		"filter.get":       op(h.filterGet),
		"filter.set":       op(h.filterSet),
		"account.delete":   op(h.accountDelete),
		"rules.get":        op(h.rulesGet),
		"rules.set":        op(h.rulesSet),
		"domains.set":      op(h.domainsSet),
		"dkim.list":        op(h.dkimList),
		"dkim.rotate":      op(h.dkimRotate),
		"app.list":         op(h.appList),
		"app.create":       op(h.appCreate),
		"app.delete":       op(h.appDelete),
		"integrate.show":   op(h.integrateShow),
		"integrate.apply":  op(h.integrateApply),
		"queue.list":       op(h.queueList),
		"queue.delete":     op(h.queueDelete),
		"queue.retry":      op(h.queueRetry),
		"fw.show":          op(h.fwShow),
		"fw.enable":        op(h.fwEnable),
		"fw.disable":       op(h.fwDisable),
		"fw.add":           op(h.fwAdd),
		"fw.delete":        op(h.fwDelete),
		"tls.pair":         op(h.tlsPair),
		"backup.list":      op(h.backupList),
		"backup.create":    op(h.backupCreate),
		"backup.delete":    op(h.backupDelete),
		"backup.restore":   op(h.backupRestore),
		"gui.restart":      op(h.guiRestart),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /op/{name}", func(w http.ResponseWriter, r *http.Request) {
		f, ok := ops[r.PathValue("name")]
		if !ok {
			writeErr(w, fail("unknown_op", nil))
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
		if err != nil {
			writeErr(w, fail("bad_request", err))
			return
		}
		res, err := f(r.Context(), body)
		if err != nil {
			writeErr(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("GET /backup/{name}", h.backupDownload)
	mux.HandleFunc("PUT /backup", h.backupUpload)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid, _ := r.Context().Value(peerKey{}).(int)
		if uid != 0 && uid != guiUID {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func writeErr(w http.ResponseWriter, err error) {
	var e *Error
	if !errors.As(err, &e) {
		e = &Error{Code: "internal", Detail: err.Error()}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnprocessableEntity)
	json.NewEncoder(w).Encode(e)
}

// --- running programs ---

var cleanEnv = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "TZ=UTC"}

type runOpts struct {
	asMaddy bool
	stdin   string
	dir     string
	timeout time.Duration
}

func (h *Helper) run(ctx context.Context, o runOpts, name string, args ...string) (stdout string, err error) {
	if o.timeout == 0 {
		o.timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = cleanEnv
	cmd.Dir = "/"
	if o.dir != "" {
		cmd.Dir = o.dir
	}
	if o.asMaddy {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(h.uid), Gid: uint32(h.gid)}}
		cmd.Env = append(slices.Clone(cleanEnv), "HOME="+o.dir)
	}
	cmd.Stdin = strings.NewReader(o.stdin)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	if err = cmd.Run(); err != nil {
		msg := strings.TrimSpace(se.String())
		if msg == "" {
			msg = strings.TrimSpace(so.String())
		}
		if len(msg) > 1500 {
			msg = "…" + msg[len(msg)-1500:]
		}
		if msg == "" {
			msg = err.Error()
		}
		return so.String(), errors.New(msg)
	}
	return so.String(), nil
}

// maddy runs a maddy subcommand as the maddy user, so that files keep the
// right owner. The runtime directory only exists while the service runs.
func (h *Helper) maddy(ctx context.Context, stdin string, args ...string) (string, error) {
	if err := os.MkdirAll(h.c.RuntimeDir, 0o750); err == nil {
		os.Chown(h.c.RuntimeDir, h.uid, h.gid)
	}
	dir := "/"
	if in, err := h.info(); err == nil {
		dir = in.StateDir
	}
	return h.run(ctx, runOpts{asMaddy: true, stdin: stdin, dir: dir}, h.c.MaddyBin,
		append([]string{"--config", h.c.MaddyConf}, args...)...)
}

func (h *Helper) version(ctx context.Context) string {
	st, err := os.Stat(h.c.MaddyBin)
	if err != nil {
		return ""
	}
	h.verMu.Lock()
	defer h.verMu.Unlock()
	if h.ver != "" && st.ModTime().Equal(h.verStamp) {
		return h.ver
	}
	out, err := h.run(ctx, runOpts{asMaddy: true}, h.c.MaddyBin, "version")
	if err != nil {
		return ""
	}
	h.ver, _, _ = strings.Cut(strings.TrimSpace(out), " ")
	h.verStamp = st.ModTime()
	return h.ver
}

func (h *Helper) active(ctx context.Context) bool {
	_, err := h.run(ctx, runOpts{}, h.c.Systemctl, "is-active", "--quiet", h.c.MaddyUnit)
	return err == nil
}

// applyConf makes a running maddy use a changed maddy.conf.
//
// It always restarts. maddy 0.9 can reload its configuration on SIGUSR2, but
// up to 0.9.8 only once per process: handleSignals calls signal.Stop when it
// returns, so every later signal is lost without a message, and "systemctl
// reload" still reports success.
func (h *Helper) applyConf(ctx context.Context) error {
	if !h.active(ctx) {
		return nil
	}
	return h.restart(ctx, "restart")
}

// restart starts or restarts maddy. Several changes in a row must not run into
// the start limit of systemd, which would leave the mail server stopped.
func (h *Helper) restart(ctx context.Context, verb string) error {
	h.run(ctx, runOpts{}, h.c.Systemctl, "reset-failed", h.c.MaddyUnit)
	if _, err := h.run(ctx, runOpts{}, h.c.Systemctl, verb, h.c.MaddyUnit); err != nil {
		return fail("service_failed", err)
	}
	return nil
}

// --- maddy.conf ---

func (h *Helper) conf() (*maddyconf.File, error) {
	b, err := os.ReadFile(h.c.MaddyConf)
	if err != nil {
		return nil, fail("conf_unreadable", err)
	}
	f, err := maddyconf.Parse(string(b))
	if err != nil {
		return nil, fail("conf_unreadable", err)
	}
	return f, nil
}

func (h *Helper) info() (maddyconf.Info, error) {
	f, err := h.conf()
	if err != nil {
		return maddyconf.Info{}, err
	}
	return maddyconf.Describe(f), nil
}

// writeConf checks the new text with maddy itself, keeps a copy of the old
// file and only then replaces it.
func (h *Helper) writeConf(ctx context.Context, text string) error {
	st, err := os.Stat(h.c.MaddyConf)
	if err != nil {
		return fail("conf_unreadable", err)
	}
	sys := st.Sys().(*syscall.Stat_t)
	tmp := h.c.MaddyConf + ".xzitgui-new"
	if err := util.WriteFile(tmp, []byte(text), 0o640, 0, h.gid); err != nil {
		return fail("write_failed", err)
	}
	defer os.Remove(tmp)
	os.MkdirAll(h.c.RuntimeDir, 0o750)
	os.Chown(h.c.RuntimeDir, h.uid, h.gid)
	in, _ := h.info()
	if _, err := h.run(ctx, runOpts{asMaddy: true, dir: in.StateDir}, h.c.MaddyBin, "--config", tmp, "verify-config"); err != nil {
		return fail("conf_rejected", err)
	}
	old, err := os.ReadFile(h.c.MaddyConf)
	if err != nil {
		return fail("conf_unreadable", err)
	}
	dir := filepath.Join(h.c.RulesDir, "conf-history")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fail("write_failed", err)
	}
	if err := util.WriteFile(filepath.Join(dir, "maddy.conf."+time.Now().Format("20060102-150405.000")), old, 0o600, 0, 0); err != nil {
		return fail("write_failed", err)
	}
	if names, err := filepath.Glob(filepath.Join(dir, "maddy.conf.*")); err == nil && len(names) > 30 {
		slices.Sort(names)
		for _, n := range names[:len(names)-30] {
			os.Remove(n)
		}
	}
	if err := util.WriteFile(h.c.MaddyConf, []byte(text), st.Mode().Perm(), int(sys.Uid), int(sys.Gid)); err != nil {
		return fail("write_failed", err)
	}
	return h.applyConf(ctx)
}

// --- service ---

func (h *Helper) status(ctx context.Context, _ none) (any, error) {
	s := Status{Version: h.version(ctx)}
	_, err := os.Stat(h.c.MaddyBin)
	s.Installed = err == nil
	in, err := h.info()
	if err != nil {
		s.ConfError = err.Error()
	}
	s.Conf = in
	out, _ := h.run(ctx, runOpts{}, h.c.Systemctl, "show", h.c.MaddyUnit,
		"--property=ActiveState,SubState,UnitFileState,ActiveEnterTimestamp,MemoryCurrent")
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch k {
		case "ActiveState":
			s.Active, s.State = v == "active" || v == "reloading", v
		case "UnitFileState":
			s.Enabled = v == "enabled"
		case "ActiveEnterTimestamp":
			s.Since = parseStamp(v)
			s.Stale = s.Active && confNewer(h.c.MaddyConf, s.Since)
		case "MemoryCurrent":
			s.Memory, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	if in.StateDir != "" {
		var fs syscall.Statfs_t
		if syscall.Statfs(in.StateDir, &fs) == nil {
			s.DiskFree = int64(fs.Bavail) * int64(fs.Bsize)
			s.DiskTotal = int64(fs.Blocks) * int64(fs.Bsize)
		}
	}
	return s, nil
}

// parseStamp reads "Thu 2026-12-24 09:15:00 CET". systemd 249 in Ubuntu 22.04
// has no option for a machine-readable format.
func parseStamp(v string) string {
	if t, err := time.ParseInLocation("Mon 2006-01-02 15:04:05 MST", v, time.Local); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	return ""
}

// confNewer reports whether maddy.conf was changed after the service started.
func confNewer(conf, since string) bool {
	st, err := os.Stat(conf)
	if err != nil {
		return false
	}
	t, err := time.Parse(time.RFC3339, since)
	return err == nil && st.ModTime().Sub(t) > 2*time.Second
}

type serviceReq struct {
	Action string `json:"action"`
}

func (h *Helper) service(ctx context.Context, r serviceReq) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch r.Action {
	case "start", "restart":
		return none{}, h.restart(ctx, r.Action)
	case "stop":
		if _, err := h.run(ctx, runOpts{}, h.c.Systemctl, "stop", h.c.MaddyUnit); err != nil {
			return nil, fail("service_failed", err)
		}
		return none{}, nil
	}
	return nil, fail("bad_request", nil)
}

// --- mailboxes ---

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func (h *Helper) accounts(ctx context.Context) (map[string]*Account, error) {
	creds, err := h.maddy(ctx, "", "creds", "list")
	if err != nil {
		return nil, fail("maddy_failed", err)
	}
	accts, err := h.maddy(ctx, "", "imap-acct", "list")
	if err != nil {
		return nil, fail("maddy_failed", err)
	}
	m := map[string]*Account{}
	get := func(name string) (a *Account, found bool) {
		addr := util.ASCIIAddr(name)
		if m[addr] == nil {
			m[addr] = &Account{Address: addr}
		}
		return m[addr], name == util.MaddyName(addr)
	}
	for _, n := range lines(creds) {
		if a, ok := get(n); ok {
			a.Login = true
		} else {
			a.lostLogin = n
		}
	}
	for _, n := range lines(accts) {
		if a, ok := get(n); ok {
			a.Storage = true
		} else {
			a.lostStorage = n
		}
	}
	return m, nil
}

const usageSQL = `SELECT u.username AS a, COUNT(m.msgId) AS n, COALESCE(SUM(m.bodyLen),0) AS b
FROM users u LEFT JOIN mboxes x ON x.uid=u.id LEFT JOIN msgs m ON m.mboxId=x.id GROUP BY u.id;`

func (h *Helper) accountsList(ctx context.Context, _ none) (any, error) {
	m, err := h.accounts(ctx)
	if err != nil {
		return nil, err
	}
	res := Accounts{List: []Account{}}
	if in, err := h.info(); err == nil && in.StorageDriver == "sqlite3" && in.StorageDSN != "" {
		// Runs as the maddy user: root would leave root-owned WAL files.
		out, err := h.run(ctx, runOpts{asMaddy: true, dir: in.StateDir}, h.c.SQLite, "-readonly", "-json", "-cmd", ".timeout 3000", in.StorageDSN, usageSQL)
		var rows []struct {
			A string
			N int64
			B int64
		}
		if err == nil && (strings.TrimSpace(out) == "" || json.Unmarshal([]byte(out), &rows) == nil) {
			res.Usage = true
			for _, r := range rows {
				if a := m[util.ASCIIAddr(r.A)]; a != nil {
					a.Messages, a.Bytes = a.Messages+r.N, a.Bytes+r.B
				}
			}
		} else if err != nil {
			log.Printf("helper: mailbox sizes unavailable: %v", err)
		}
	}
	for _, a := range m {
		res.List = append(res.List, *a)
	}
	slices.SortFunc(res.List, func(a, b Account) int {
		la, da, _ := util.SplitAddr(a.Address)
		lb, db, _ := util.SplitAddr(b.Address)
		if c := strings.Compare(da, db); c != 0 {
			return c
		}
		return strings.Compare(la, lb)
	})
	return res, nil
}

func checkPassword(p string) error {
	if len(p) < 8 {
		return fail("password_short", nil)
	}
	if len(p) > 72 { // limit of bcrypt
		return fail("password_long", nil)
	}
	for _, c := range p {
		if c < 0x20 || c == 0x7f {
			return fail("password_chars", nil)
		}
	}
	return nil
}

func (h *Helper) accountCreate(ctx context.Context, r AccountReq) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	r.Address = util.NormAddr(r.Address)
	if !util.ValidAddr(r.Address) {
		return nil, fail("bad_address", nil)
	}
	if err := checkPassword(r.Password); err != nil {
		return nil, err
	}
	in, err := h.info()
	if err != nil {
		return nil, err
	}
	_, dom, _ := util.SplitAddr(r.Address)
	if !slices.Contains(in.Domains, dom) {
		return nil, fail("domain_unknown", errors.New(dom))
	}
	m, err := h.accounts(ctx)
	if err != nil {
		return nil, err
	}
	a := m[r.Address]
	if a != nil && a.Login {
		return nil, fail("exists", nil)
	}
	name := util.MaddyName(r.Address)
	if a == nil || !a.Storage {
		if _, err := h.maddy(ctx, "", "imap-acct", "create", name); err != nil {
			return nil, fail("maddy_failed", err)
		}
	}
	if _, err := h.maddy(ctx, r.Password+"\n", "creds", "create", name); err != nil {
		if a == nil {
			h.maddy(ctx, "", "imap-acct", "remove", "--yes", name)
		}
		return nil, fail("maddy_failed", err)
	}
	return none{}, nil
}

func (h *Helper) accountPassword(ctx context.Context, r AccountReq) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := checkPassword(r.Password); err != nil {
		return nil, err
	}
	m, err := h.accounts(ctx)
	if err != nil {
		return nil, err
	}
	a := m[util.NormAddr(r.Address)]
	if a == nil {
		return nil, fail("not_found", nil)
	}
	name := util.MaddyName(a.Address)
	// A new password also repairs a mailbox maddy did not find until now.
	if !a.Storage && a.lostStorage != "" {
		if _, err := h.maddy(ctx, "", "imap-acct", "create", name); err != nil {
			return nil, fail("maddy_failed", err)
		}
	}
	sub := "create"
	if a.Login {
		sub = "password"
	}
	if _, err := h.maddy(ctx, r.Password+"\n", "creds", sub, name); err != nil {
		return nil, fail("maddy_failed", err)
	}
	return none{}, nil
}

func (h *Helper) accountDelete(ctx context.Context, r AccountReq) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	m, err := h.accounts(ctx)
	if err != nil {
		return nil, err
	}
	a := m[util.NormAddr(r.Address)]
	if a == nil {
		return nil, fail("not_found", nil)
	}
	remove := func(kind string, have bool, lost string) error {
		names := []string{}
		if have {
			names = append(names, util.MaddyName(a.Address))
		}
		if lost != "" {
			names = append(names, lost)
		}
		for _, n := range names {
			if _, err := h.maddy(ctx, "", kind, "remove", "--yes", n); err != nil {
				return fail("maddy_failed", err)
			}
		}
		return nil
	}
	if err := remove("creds", a.Login, a.lostLogin); err != nil {
		return nil, err
	}
	if err := h.dropApps(func(p maddyconf.AppPassword) bool { return p.Address == a.Address }); err != nil {
		return nil, err
	}
	if err := h.filterDrop(a.Address); err != nil {
		return nil, err
	}
	if !r.KeepMail {
		if err := remove("imap-acct", a.Storage, a.lostStorage); err != nil {
			return nil, err
		}
	}
	return none{}, nil
}

// --- rules ---

func (h *Helper) loadRules() (maddyconf.Rules, error) {
	var r maddyconf.Rules
	if err := util.LoadJSON(filepath.Join(h.c.RulesDir, "rules.json"), &r); err != nil {
		return r, fail("rules_unreadable", err)
	}
	if err := r.Validate(); err != nil {
		return r, fail("rules_unreadable", err)
	}
	return r, nil
}

func (h *Helper) manualAliases() (map[string][]string, string) {
	in, err := h.info()
	if err != nil || in.ManualAliases == "" {
		return map[string][]string{}, ""
	}
	b, err := os.ReadFile(in.ManualAliases)
	if err != nil {
		return map[string][]string{}, in.ManualAliases
	}
	return maddyconf.ParseAliases(string(b)), in.ManualAliases
}

func (h *Helper) rulesGet(context.Context, none) (any, error) {
	r, err := h.loadRules()
	if err != nil {
		return nil, err
	}
	m, f := h.manualAliases()
	return RulesInfo{Rules: r, Manual: m, ManualFile: f}, nil
}

// rulesSet writes aliases and switches. maddy reads these files again by
// itself, at the latest after 23 seconds, so it is not restarted.
func (h *Helper) rulesSet(_ context.Context, r maddyconf.Rules) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := r.Validate(); err != nil {
		return nil, fail("rules_invalid", err)
	}
	return none{}, h.saveRules(r)
}

func (h *Helper) rulesDir() error {
	if err := os.MkdirAll(h.c.RulesDir, 0o750); err != nil {
		return fail("write_failed", err)
	}
	os.Chown(h.c.RulesDir, 0, h.gid)
	os.Chmod(h.c.RulesDir, 0o750)
	return nil
}

func (h *Helper) saveRules(r maddyconf.Rules) error {
	if err := h.rulesDir(); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	manual, _ := h.manualAliases()
	in, _ := h.info()
	al, recv, send := r.Files(manual, in.Domains)
	for _, f := range []struct {
		name, data string
	}{{"rules.json", string(b) + "\n"}, {"aliases", al}, {"senders", r.SendersFile()}, {"recv_blocked", recv}, {"send_blocked", send}} {
		if err := util.WriteFile(filepath.Join(h.c.RulesDir, f.name), []byte(f.data), 0o640, 0, h.gid); err != nil {
			return fail("write_failed", err)
		}
	}
	return nil
}

// --- domains and DKIM ---

func (h *Helper) domainsSet(ctx context.Context, r DomainsReq) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var ds []string
	for _, d := range r.Domains {
		if d = util.NormDomain(d); !util.ValidDomain(d) {
			return nil, fail("bad_domain", errors.New(d))
		}
		if !slices.Contains(ds, d) {
			ds = append(ds, d)
		}
	}
	f, err := h.conf()
	if err != nil {
		return nil, err
	}
	text, err := maddyconf.SetDomains(f, ds)
	if err != nil {
		return nil, fail("conf_layout", err)
	}
	// verify-config also creates the DKIM key of a new domain.
	return none{}, h.writeConf(ctx, text)
}

func dkimPaths(in maddyconf.Info, domain string) (key, dns string) {
	key = strings.NewReplacer("{domain}", in.Spelled(domain), "{selector}", in.Selector).Replace(in.DKIMPath)
	return key, strings.TrimSuffix(key, ".key") + ".dns"
}

func (h *Helper) dkimList(context.Context, none) (any, error) {
	in, err := h.info()
	if err != nil {
		return nil, err
	}
	out := []DKIM{}
	for _, d := range in.Domains {
		_, p := dkimPaths(in, d)
		b, _ := os.ReadFile(p)
		if !strings.HasPrefix(string(b), "v=DKIM1") {
			b = nil
		}
		out = append(out, DKIM{Domain: d, Selector: in.Selector, Record: strings.TrimSpace(string(b))})
	}
	return out, nil
}

func (h *Helper) dkimRotate(ctx context.Context, r IDReq) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	in, err := h.info()
	if err != nil {
		return nil, err
	}
	if !slices.Contains(in.Domains, r.ID) {
		return nil, fail("domain_unknown", errors.New(r.ID))
	}
	key, dns := dkimPaths(in, r.ID)
	suffix := ".old-" + time.Now().Format("20060102-150405")
	hadKey := os.Rename(key, key+suffix) == nil
	hadDNS := os.Rename(dns, dns+suffix) == nil
	if _, err := h.maddy(ctx, "", "verify-config"); err != nil {
		if hadKey {
			os.Rename(key+suffix, key)
		}
		if hadDNS {
			os.Rename(dns+suffix, dns)
		}
		return nil, fail("maddy_failed", err)
	}
	return none{}, h.applyConf(ctx)
}

// --- integration ---

func (h *Helper) integrateShow(context.Context, none) (any, error) {
	f, err := h.conf()
	if err != nil {
		return nil, err
	}
	res := Integration{Missing: maddyconf.Missing(f), Snippets: maddyconf.Snippets(h.c.RulesDir)}
	if len(res.Missing) > 0 {
		if text, err := maddyconf.Integrate(f, h.c.RulesDir); err == nil && text != f.Src {
			res.Possible, res.Diff = true, changedLines(f.Src, text)
		}
	}
	return res, nil
}

// changedLines is a small diff without context.
func changedLines(old, new string) string {
	a, b := strings.Split(old, "\n"), strings.Split(new, "\n")
	// same[i][j] is the number of common lines of a[i:] and b[j:].
	same := make([][]int, len(a)+1)
	for i := range same {
		same[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				same[i][j] = same[i+1][j+1] + 1
			} else {
				same[i][j] = max(same[i+1][j], same[i][j+1])
			}
		}
	}
	var out []string
	for i, j := 0, 0; i < len(a) || j < len(b); {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			i, j = i+1, j+1
		case i < len(a) && (j == len(b) || same[i+1][j] >= same[i][j+1]):
			out = append(out, "- "+a[i])
			i++
		default:
			out = append(out, "+ "+b[j])
			j++
		}
	}
	return strings.Join(out, "\n")
}

func (h *Helper) integrateApply(ctx context.Context, _ none) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return none{}, h.integrate(ctx)
}

// adoptRules adds what the first release stored. maddy has read its files
// until now, so everything switched off there stays switched off.
func adoptRules(r *maddyconf.Rules, file string) error {
	var old maddyconf.Rules
	if err := util.LoadJSON(file, &old); err != nil {
		return fail("rules_unreadable", err)
	}
	for _, a := range old.Aliases {
		if !slices.ContainsFunc(r.Aliases, func(x maddyconf.Alias) bool { return x.Address == a.Address }) {
			r.Aliases = append(r.Aliases, a)
		}
	}
	r.RecvBlocked = append(r.RecvBlocked, old.RecvBlocked...)
	r.SendBlocked = append(r.SendBlocked, old.SendBlocked...)
	if err := r.Validate(); err != nil {
		return fail("rules_unreadable", err)
	}
	log.Printf("helper: took over aliases and switches from %s", file)
	return nil
}

func (h *Helper) integrate(ctx context.Context) error {
	f, err := h.conf()
	if err != nil {
		return err
	}
	r, err := h.loadRules()
	if err != nil {
		return err
	}
	if old := maddyconf.FirstDir(f); old != "" {
		if err := adoptRules(&r, filepath.Join(old, "rules.json")); err != nil {
			return err
		}
	}
	if err := h.saveRules(r); err != nil {
		return err
	}
	apps, err := h.loadApps()
	if err != nil {
		return err
	}
	if err := h.saveApps(apps); err != nil {
		return err
	}
	if err := h.filterScript(); err != nil {
		return err
	}
	text, err := maddyconf.Integrate(f, h.c.RulesDir)
	if err != nil {
		return fail("conf_layout", err)
	}
	if text == f.Src {
		return nil
	}
	return h.writeConf(ctx, text)
}

// IntegrateCLI runs the integration from the installer and names the parts
// that have to be added by hand.
func (h *Helper) IntegrateCLI(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.integrate(ctx); err != nil {
		return err
	}
	f, err := h.conf()
	if err != nil {
		return err
	}
	if l := maddyconf.Missing(f); len(l) > 0 {
		fmt.Println("missing:", strings.Join(l, ", "))
	}
	return nil
}

// --- TLS and own service ---

func (h *Helper) tlsPair(context.Context, none) (any, error) {
	in, err := h.info()
	if err != nil {
		return nil, err
	}
	if in.CertFile == "" {
		return nil, fail("no_cert", nil)
	}
	c, err := os.ReadFile(in.CertFile)
	if err != nil {
		return nil, fail("no_cert", err)
	}
	k, err := os.ReadFile(in.KeyFile)
	if err != nil {
		return nil, fail("no_cert", err)
	}
	return TLSPair{string(c), string(k)}, nil
}

func (h *Helper) guiRestart(ctx context.Context, _ none) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if port, public := h.guiListen(); public {
		if fw, err := h.firewall(ctx); err == nil && fw.Active && !covered(fw.Rules, port) {
			if _, err := h.run(ctx, runOpts{}, h.c.UFW, "allow", fmt.Sprintf("%d/tcp", port), "comment", "maddy xzitgui"); err != nil {
				return nil, fail("fw_failed", err)
			}
		}
	}
	// The answer has to reach the browser before the service goes down.
	go func() {
		time.Sleep(800 * time.Millisecond)
		if _, err := h.run(context.Background(), runOpts{}, h.c.Systemctl, "restart", h.c.GUIUnit); err != nil {
			log.Printf("helper: restart of %s failed: %v", h.c.GUIUnit, err)
		}
	}()
	return none{}, nil
}

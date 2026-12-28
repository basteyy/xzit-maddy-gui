package helper

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"xzit.de/maddy-xzitgui/internal/maddyconf"
	"xzit.de/maddy-xzitgui/internal/util"
)

func (h *Helper) appsFile() string { return filepath.Join(h.c.RulesDir, "app_passwords.json") }

func (h *Helper) loadApps() ([]maddyconf.AppPassword, error) {
	l := []maddyconf.AppPassword{}
	if err := util.LoadJSON(h.appsFile(), &l); err != nil {
		return nil, fail("rules_unreadable", err)
	}
	return l, nil
}

// saveApps writes the list and the files maddy reads. maddy notices changes by
// itself, at the latest after 23 seconds.
func (h *Helper) saveApps(l []maddyconf.AppPassword) error {
	if err := h.rulesDir(); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(l, "", "  ")
	if err := util.WriteFile(h.appsFile(), append(b, '\n'), 0o600, 0, 0); err != nil {
		return fail("write_failed", err)
	}
	for i, text := range maddyconf.AppFiles(l) {
		p := filepath.Join(h.c.RulesDir, maddyconf.AppFile(i+1))
		if old, err := os.ReadFile(p); err == nil && string(old) == text {
			continue
		}
		if err := util.WriteFile(p, []byte(text), 0o640, 0, h.gid); err != nil {
			return fail("write_failed", err)
		}
	}
	return nil
}

func (h *Helper) dropApps(del func(maddyconf.AppPassword) bool) error {
	l, err := h.loadApps()
	if err != nil || !slices.ContainsFunc(l, del) {
		return err
	}
	return h.saveApps(slices.DeleteFunc(l, del))
}

func (h *Helper) appList(context.Context, none) (any, error) {
	l, err := h.loadApps()
	for i := range l {
		l[i].Hash, l[i].Slot = "", 0
	}
	return l, err
}

var bcryptRe = regexp.MustCompile(`^bcrypt:\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$`)

// appPassword returns 20 random letters in groups of five, about 90 bits.
// Letters that are easily confused are left out.
func appPassword() string {
	const abc = "abcdefghjkmnpqrstuvwxyz"
	var b strings.Builder
	for n := 0; n < 20; {
		var x [1]byte
		rand.Read(x[:])
		if int(x[0]) >= 256/len(abc)*len(abc) {
			continue
		}
		if n > 0 && n%5 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(abc[int(x[0])%len(abc)])
		n++
	}
	return b.String()
}

func (h *Helper) appCreate(ctx context.Context, r AppReq) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	in, err := h.info()
	if err != nil {
		return nil, err
	}
	if !in.AppPasswords {
		return nil, fail("apps_missing", nil)
	}
	r.Address, r.Name = util.NormAddr(r.Address), strings.TrimSpace(r.Name)
	if r.Name == "" || utf8.RuneCountInString(r.Name) > 60 || strings.ContainsFunc(r.Name, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		return nil, fail("app_name", nil)
	}
	m, err := h.accounts(ctx)
	if err != nil {
		return nil, err
	}
	if a := m[r.Address]; a == nil || !a.Login || !util.ValidAddr(r.Address) {
		return nil, fail("not_found", nil)
	}
	l, err := h.loadApps()
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(l, func(p maddyconf.AppPassword) bool { return p.Address == r.Address && strings.EqualFold(p.Name, r.Name) }) {
		return nil, fail("app_exists", nil)
	}
	slot := maddyconf.FreeSlot(l, r.Address)
	if slot == 0 {
		return nil, fail("app_limit", nil)
	}
	res := AppCreated{Password: appPassword()}
	// The password is random and long, so a low cost is enough. It keeps the
	// sign-in fast, because maddy tries one password after the other.
	out, err := h.maddy(ctx, res.Password+"\n", "hash", "--hash", "bcrypt", "--bcrypt-cost", "5")
	if err != nil {
		return nil, fail("maddy_failed", err)
	}
	hash := strings.TrimSpace(out)
	if !bcryptRe.MatchString(hash) {
		return nil, fail("maddy_failed", errors.New("unexpected answer of maddy hash"))
	}
	res.AppPassword = maddyconf.AppPassword{ID: util.RandomToken(9), Address: r.Address, Name: r.Name, By: r.By, Created: time.Now().UTC(), Slot: slot, Hash: hash}
	if err := h.saveApps(append(l, res.AppPassword)); err != nil {
		return nil, err
	}
	res.Hash, res.Slot = "", 0
	return res, nil
}

func (h *Helper) appDelete(_ context.Context, r AppReq) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	l, err := h.loadApps()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(l, func(p maddyconf.AppPassword) bool {
		// With an address, only passwords of this mailbox can be deleted.
		return p.ID == r.ID && (r.Address == "" || p.Address == util.NormAddr(r.Address))
	})
	if i < 0 {
		return nil, fail("not_found", nil)
	}
	gone := l[i]
	gone.Hash, gone.Slot = "", 0
	return gone, h.saveApps(slices.Delete(l, i, i+1))
}

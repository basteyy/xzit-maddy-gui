package helper

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"xzit.de/maddy-xzitgui/internal/maddyconf"
	"xzit.de/maddy-xzitgui/internal/util"
)

// FilterReq reads or replaces the filters of a mailbox.
type FilterReq struct {
	Address string           `json:"address"`
	Filter  maddyconf.Filter `json:"filter"`
}

// FilterInfo contains the filters and the folders of a mailbox.
type FilterInfo struct {
	maddyconf.Filter
	Folders []string `json:"folders"`
}

func (h *Helper) filterFile(addr string) string {
	return filepath.Join(maddyconf.FilterDir(h.c.RulesDir), util.MaddyName(addr)+".json")
}

// folders lists the IMAP folders of a mailbox and names the one for spam.
func (h *Helper) folders(ctx context.Context, addr string) (list []string, junk string, err error) {
	out, err := h.maddy(ctx, "", "imap-mboxes", "list", util.MaddyName(addr))
	if err != nil {
		return nil, "", fail("maddy_failed", err)
	}
	list = []string{}
	for _, l := range strings.Split(out, "\n") {
		name, attrs, _ := strings.Cut(strings.TrimRight(l, "\r"), "\t")
		if name == "" {
			continue
		}
		list = append(list, name)
		if strings.Contains(attrs, `\Junk`) {
			junk = name
		}
	}
	slices.SortFunc(list, func(a, b string) int {
		if (a == "INBOX") != (b == "INBOX") {
			if a == "INBOX" {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a), strings.ToLower(b))
	})
	return list, junk, nil
}

func (h *Helper) filterGet(ctx context.Context, r FilterReq) (any, error) {
	addr := util.NormAddr(r.Address)
	if !util.ValidAddr(addr) {
		return nil, fail("bad_address", nil)
	}
	res := FilterInfo{}
	if err := util.LoadJSON(h.filterFile(addr), &res.Filter); err != nil {
		return nil, fail("rules_unreadable", err)
	}
	if res.Blocked == nil {
		res.Blocked = []string{}
	}
	if res.Rules == nil {
		res.Rules = []maddyconf.Sort{}
	}
	var err error
	res.Folders, _, err = h.folders(ctx, addr)
	return res, err
}

func (h *Helper) filterSet(ctx context.Context, r FilterReq) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	addr, f := util.NormAddr(r.Address), r.Filter
	if !util.ValidAddr(addr) {
		return nil, fail("bad_address", nil)
	}
	in, err := h.info()
	if err != nil {
		return nil, err
	}
	if !in.Filters {
		return nil, fail("filters_missing", nil)
	}
	if err := f.Validate(); err != nil {
		code, detail, _ := strings.Cut(err.Error(), ": ")
		return nil, fail(code, errors.New(detail))
	}
	have, junk, err := h.folders(ctx, addr)
	if err != nil {
		return nil, err
	}
	// maddy delivers to the inbox if a folder is missing, so create it now.
	if junk == "" && len(f.Blocked) > 0 {
		junk = "Junk"
		if _, err := h.maddy(ctx, "", "imap-mboxes", "create", "--special", "junk", util.MaddyName(addr), junk); err != nil && !slices.Contains(have, junk) {
			return nil, fail("maddy_failed", err)
		}
		have = append(have, junk)
	}
	f.Junk = junk
	for _, s := range f.Rules {
		if slices.Contains(have, s.Folder) {
			continue
		}
		if _, err := h.maddy(ctx, "", "imap-mboxes", "create", util.MaddyName(addr), s.Folder); err != nil {
			return nil, fail("maddy_failed", err)
		}
		have = append(have, s.Folder)
	}
	if f.Empty() {
		return none{}, h.filterDrop(addr)
	}
	if err := h.filterScript(); err != nil {
		return nil, err
	}
	b, _ := json.MarshalIndent(f, "", "  ")
	if err := util.WriteFile(h.filterFile(addr), append(b, '\n'), 0o640, 0, h.gid); err != nil {
		return nil, fail("write_failed", err)
	}
	return none{}, nil
}

func (h *Helper) filterDrop(addr string) error {
	if err := os.Remove(h.filterFile(addr)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail("write_failed", err)
	}
	return nil
}

// filterScript writes the script maddy runs and the folder it reads from.
func (h *Helper) filterScript() error {
	if err := h.rulesDir(); err != nil {
		return err
	}
	dir := maddyconf.FilterDir(h.c.RulesDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fail("write_failed", err)
	}
	os.Chown(dir, 0, h.gid)
	os.Chmod(dir, 0o750)
	prog, err := os.Executable()
	if err != nil {
		return fail("write_failed", err)
	}
	text := maddyconf.FilterScript(h.c.RulesDir, strings.TrimSuffix(prog, " (deleted)"))
	p := filepath.Join(h.c.RulesDir, maddyconf.ScriptFile)
	if old, err := os.ReadFile(p); err == nil && string(old) == text {
		return nil
	}
	if err := util.WriteFile(p, []byte(text), 0o640, 0, h.gid); err != nil {
		return fail("write_failed", err)
	}
	log.Printf("helper: wrote %s", p)
	return nil
}

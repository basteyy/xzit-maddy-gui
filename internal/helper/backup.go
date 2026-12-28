package helper

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"xzit.de/maddy-xzitgui/internal/util"
)

var backupRe = regexp.MustCompile(`^maddy-\d{8}-\d{6}(-auto|-upload)?(-config)?\.tar\.gz$`)

type jobState struct {
	sync.Mutex
	name, err, done string
}

func (j *jobState) start(name string) bool {
	j.Lock()
	defer j.Unlock()
	if j.name != "" {
		return false
	}
	j.name, j.err, j.done = name, "", ""
	return true
}

func (j *jobState) finish(err error) {
	j.Lock()
	defer j.Unlock()
	j.done, j.name, j.err = j.name, "", ""
	if err != nil {
		j.err = err.Error()
		log.Printf("helper: %s failed: %v", j.done, err)
	}
}

type manifest struct {
	Format   int       `json:"format"`
	Created  time.Time `json:"created"`
	Version  string    `json:"gui_version"`
	Maddy    string    `json:"maddy_version"`
	Hostname string    `json:"hostname"`
	WithMail bool      `json:"with_mail"`
	Accounts []string  `json:"accounts"`
}

func (h *Helper) backupList(ctx context.Context, _ none) (any, error) {
	res := Backups{List: []Backup{}}
	h.job.Lock()
	res.Job, res.JobError, res.JobDone = h.job.name, h.job.err, h.job.done
	h.job.Unlock()
	if in, err := h.info(); err == nil {
		res.Supported = in.StorageDriver == "sqlite3" && in.AuthDriver == "sqlite3"
	}
	os.MkdirAll(h.c.BackupDir, 0o700)
	var st syscall.Statfs_t
	if syscall.Statfs(h.c.BackupDir, &st) == nil {
		res.Free = int64(st.Bavail) * int64(st.Bsize)
	}
	es, _ := os.ReadDir(h.c.BackupDir)
	for _, e := range es {
		if !backupRe.MatchString(e.Name()) {
			continue
		}
		i, err := e.Info()
		if err != nil {
			continue
		}
		res.List = append(res.List, Backup{Name: e.Name(), Size: i.Size(), Created: i.ModTime(),
			WithMail: !strings.HasSuffix(e.Name(), "-config.tar.gz"), Auto: strings.Contains(e.Name(), "-auto")})
	}
	slices.SortFunc(res.List, func(a, b Backup) int { return b.Created.Compare(a.Created) })
	return res, nil
}

func (h *Helper) backupCreate(_ context.Context, r BackupReq) (any, error) {
	if !h.job.start("create") {
		return nil, fail("busy", nil)
	}
	go func() { h.job.finish(h.makeBackup(context.Background(), r)) }()
	return none{}, nil
}

// snapshot copies a live SQLite database with its own backup command.
func (h *Helper) snapshot(ctx context.Context, state, db, dst string) error {
	_, err := h.run(ctx, runOpts{asMaddy: true, dir: state, timeout: 30 * time.Minute}, h.c.SQLite,
		"-cmd", ".timeout 10000", db, ".backup '"+dst+"'")
	return err
}

func (h *Helper) makeBackup(ctx context.Context, r BackupReq) error {
	in, err := h.info()
	if err != nil {
		return err
	}
	if in.AuthDriver != "sqlite3" || in.StorageDriver != "sqlite3" {
		return errors.New("only SQLite databases can be backed up")
	}
	if err := os.MkdirAll(h.c.BackupDir, 0o700); err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp(in.StateDir, ".xzitgui-backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	if err := os.Chown(tmpDir, h.uid, h.gid); err != nil {
		return err
	}
	man := manifest{Format: 1, Created: time.Now().UTC(), Version: util.Version, Maddy: h.version(ctx), Hostname: in.Hostname, WithMail: r.WithMail}
	if m, err := h.accounts(ctx); err == nil {
		for a, x := range m {
			if x.Storage {
				man.Accounts = append(man.Accounts, a)
			}
		}
		slices.Sort(man.Accounts)
	}
	if err := h.snapshot(ctx, in.StateDir, in.AuthDSN, filepath.Join(tmpDir, "credentials.db")); err != nil {
		return err
	}
	if r.WithMail {
		if err := h.snapshot(ctx, in.StateDir, in.StorageDSN, filepath.Join(tmpDir, "imapsql.db")); err != nil {
			return err
		}
	}

	name := "maddy-" + time.Now().Format("20060102-150405")
	if r.Auto {
		name += "-auto"
	}
	if !r.WithMail {
		name += "-config"
	}
	name += ".tar.gz"
	part := filepath.Join(h.c.BackupDir, name+".part")
	f, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(part)
	defer f.Close()
	gz, _ := gzip.NewWriterLevel(f, gzip.BestSpeed)
	tw := tar.NewWriter(gz)

	mb, _ := json.MarshalIndent(man, "", "  ")
	if err := tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o600, Size: int64(len(mb)), ModTime: man.Created}); err != nil {
		return err
	}
	if _, err := tw.Write(mb); err != nil {
		return err
	}
	addTree := func(dir, prefix string, skip func(rel string) bool) error {
		return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if errors.Is(err, os.ErrNotExist) {
				return nil // deleted while the backup runs
			}
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(dir, p)
			if rel != "." && skip != nil && skip(rel) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			return addFile(tw, p, path.Join(prefix, filepath.ToSlash(rel)))
		})
	}
	if err := addTree(filepath.Dir(h.c.MaddyConf), "conf", func(rel string) bool {
		return strings.HasSuffix(rel, ".xzitgui-new") || strings.HasSuffix(rel, "conf-history") || strings.HasPrefix(rel, ".before-restore-")
	}); err != nil {
		return err
	}
	if err := addTree(tmpDir, "state", nil); err != nil {
		return err
	}
	if err := addTree(filepath.Join(in.StateDir, "dkim_keys"), "state/dkim_keys", nil); err != nil {
		return err
	}
	if r.WithMail {
		if err := addTree(filepath.Join(in.StateDir, "messages"), "state/messages", nil); err != nil {
			return err
		}
	}
	if err := addTree(h.c.GUIData, "gui", func(rel string) bool { return rel == "dist" || strings.HasSuffix(rel, ".lock") }); err != nil {
		return err
	}
	if fileExists(h.c.GUIConf) {
		if err := addFile(tw, h.c.GUIConf, "gui/config.json"); err != nil {
			return err
		}
	}
	if err := errors.Join(tw.Close(), gz.Close(), f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(part, filepath.Join(h.c.BackupDir, name)); err != nil {
		return err
	}
	if r.Auto && r.Keep > 0 {
		autos, _ := filepath.Glob(filepath.Join(h.c.BackupDir, "maddy-*-auto*.tar.gz"))
		slices.Sort(autos)
		for len(autos) > r.Keep {
			os.Remove(autos[0])
			autos = autos[1:]
		}
	}
	return nil
}

func addFile(tw *tar.Writer, src, name string) error {
	// The state directory belongs to maddy; never follow a link from there.
	f, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	hd := &tar.Header{Name: name, Mode: int64(st.Mode().Perm()), Size: st.Size(), ModTime: st.ModTime()}
	if err := tw.WriteHeader(hd); err != nil {
		return err
	}
	// The file may grow while it is read; the header fixes the length.
	n, err := io.CopyN(tw, f, st.Size())
	if err != nil {
		return fmt.Errorf("%s changed while reading (%d bytes): %w", src, n, err)
	}
	return nil
}

func (h *Helper) backupPath(name string) (string, error) {
	if !backupRe.MatchString(name) {
		return "", fail("bad_request", nil)
	}
	p := filepath.Join(h.c.BackupDir, name)
	if !fileExists(p) {
		return "", fail("not_found", nil)
	}
	return p, nil
}

func (h *Helper) backupDelete(_ context.Context, r IDReq) (any, error) {
	p, err := h.backupPath(r.ID)
	if err != nil {
		return nil, err
	}
	if err := os.Remove(p); err != nil {
		return nil, fail("write_failed", err)
	}
	return none{}, nil
}

func (h *Helper) backupDownload(w http.ResponseWriter, r *http.Request) {
	p, err := h.backupPath(r.PathValue("name"))
	if err != nil {
		writeErr(w, err)
		return
	}
	http.ServeFile(w, r, p)
}

func (h *Helper) backupUpload(w http.ResponseWriter, r *http.Request) {
	os.MkdirAll(h.c.BackupDir, 0o700)
	part := filepath.Join(h.c.BackupDir, "upload.part")
	f, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		writeErr(w, fail("write_failed", err))
		return
	}
	defer os.Remove(part)
	_, err = io.Copy(f, r.Body)
	if err = errors.Join(err, f.Close()); err != nil {
		writeErr(w, fail("write_failed", err))
		return
	}
	man, err := readManifest(part)
	if err != nil {
		writeErr(w, fail("backup_invalid", err))
		return
	}
	name := "maddy-" + time.Now().Format("20060102-150405") + "-upload"
	if !man.WithMail {
		name += "-config"
	}
	name += ".tar.gz"
	if err := os.Rename(part, filepath.Join(h.c.BackupDir, name)); err != nil {
		writeErr(w, fail("write_failed", err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"name": name})
}

func readManifest(p string) (manifest, error) {
	var m manifest
	err := eachEntry(p, func(hd *tar.Header, r io.Reader) error {
		if hd.Name != "manifest.json" {
			return errors.New("not a backup of maddy xzitgui")
		}
		if err := json.NewDecoder(io.LimitReader(r, 4<<20)).Decode(&m); err != nil {
			return err
		}
		return io.EOF
	})
	if err != nil && err != io.EOF {
		return m, err
	}
	if m.Format != 1 {
		return m, errors.New("unknown backup format")
	}
	return m, nil
}

func eachEntry(p string, f func(*tar.Header, io.Reader) error) error {
	fh, err := os.Open(p)
	if err != nil {
		return err
	}
	defer fh.Close()
	gz, err := gzip.NewReader(fh)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		hd, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := f(hd, tr); err != nil {
			return err
		}
	}
}

func (h *Helper) backupRestore(_ context.Context, r RestoreReq) (any, error) {
	p, err := h.backupPath(r.Name)
	if err != nil {
		return nil, err
	}
	if !h.job.start("restore") {
		return nil, fail("busy", nil)
	}
	go func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.job.finish(h.restore(context.Background(), p, r.GUI))
	}()
	return none{}, nil
}

// RestoreCLI restores an archive from the command line.
func (h *Helper) RestoreCLI(ctx context.Context, file string, gui bool) error {
	return h.restore(ctx, file, gui)
}

// BackupCLI creates an archive from the command line.
func (h *Helper) BackupCLI(ctx context.Context, withMail bool) error {
	return h.makeBackup(ctx, BackupReq{WithMail: withMail})
}

// allowed limits what an archive may contain. Everything else is refused.
func allowed(name string) bool {
	if name != path.Clean(name) || path.IsAbs(name) || strings.Contains(name, "..") {
		return false
	}
	for _, p := range []string{"conf/", "state/dkim_keys/", "state/messages/", "gui/"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return name == "manifest.json" || name == "state/credentials.db" || name == "state/imapsql.db"
}

func (h *Helper) restore(ctx context.Context, file string, gui bool) (err error) {
	man, err := readManifest(file)
	if err != nil {
		return err
	}
	in, err := h.info()
	if err != nil {
		return err
	}
	stage, err := os.MkdirTemp(in.StateDir, ".xzitgui-restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	err = eachEntry(file, func(hd *tar.Header, r io.Reader) error {
		if hd.Typeflag == tar.TypeDir {
			return nil
		}
		if hd.Typeflag != tar.TypeReg || !allowed(hd.Name) {
			return fmt.Errorf("unexpected entry %q", hd.Name)
		}
		dst := filepath.Join(stage, filepath.FromSlash(hd.Name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, r)
		return errors.Join(err, f.Close())
	})
	if err != nil {
		return err
	}
	if !fileExists(filepath.Join(stage, "state/credentials.db")) || !fileExists(filepath.Join(stage, "conf", filepath.Base(h.c.MaddyConf))) {
		return errors.New("backup is incomplete")
	}

	wasActive := h.active(ctx)
	if wasActive {
		if _, err := h.run(ctx, runOpts{}, h.c.Systemctl, "stop", h.c.MaddyUnit); err != nil {
			return err
		}
	}
	// Everything that gets replaced is moved aside first, so a failed
	// restore can be undone completely.
	stamp := time.Now().Format("20060102-150405")
	safe := filepath.Join(in.StateDir, "before-restore-"+stamp)
	confDir := filepath.Dir(h.c.MaddyConf)
	confSafe := filepath.Join(confDir, ".before-restore-"+stamp) // same file system as confDir
	type move struct{ from, to string }
	var done []move
	mv := func(from, to string) error {
		if !fileExists(from) {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
			return err
		}
		if err := os.Rename(from, to); err != nil {
			return err
		}
		done = append(done, move{from, to})
		return nil
	}
	defer func() {
		if err != nil {
			for i := len(done) - 1; i >= 0; i-- {
				os.RemoveAll(done[i].from)
				if e := os.Rename(done[i].to, done[i].from); e != nil {
					log.Printf("helper: undo restore: %v", e)
				}
			}
		}
		if wasActive {
			if _, e := h.run(ctx, runOpts{}, h.c.Systemctl, "start", h.c.MaddyUnit); e != nil && err == nil {
				err = e
			}
		}
	}()

	replace := []move{{filepath.Join(stage, "state/credentials.db"), in.AuthDSN},
		{filepath.Join(stage, "state/dkim_keys"), filepath.Join(in.StateDir, "dkim_keys")}}
	if man.WithMail {
		replace = append(replace, move{filepath.Join(stage, "state/imapsql.db"), in.StorageDSN},
			move{filepath.Join(stage, "state/messages"), filepath.Join(in.StateDir, "messages")})
	}
	for _, r := range replace {
		if !fileExists(r.from) {
			continue
		}
		for _, suffix := range []string{"", "-wal", "-shm"} {
			if err = mv(r.to+suffix, filepath.Join(safe, filepath.Base(r.to)+suffix)); err != nil {
				return err
			}
		}
		if err = chownTree(r.from, h.uid, h.gid); err != nil {
			return err
		}
		if err = os.Rename(r.from, r.to); err != nil {
			return err
		}
	}
	err = filepath.WalkDir(filepath.Join(stage, "conf"), func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return werr
		}
		rel, _ := filepath.Rel(filepath.Join(stage, "conf"), p)
		// Certificates of the running server are newer than the ones in
		// the archive; only missing files are restored.
		dst := filepath.Join(confDir, rel)
		if strings.HasPrefix(rel, "certs"+string(filepath.Separator)) && fileExists(dst) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := mv(dst, filepath.Join(confSafe, rel)); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return util.WriteFile(dst, b, 0o640, 0, h.gid)
	})
	if err != nil {
		return err
	}
	os.Chown(safe, 0, 0)
	if _, err = h.maddy(ctx, "", "verify-config"); err != nil {
		return fmt.Errorf("restored configuration rejected: %w", err)
	}
	if !man.WithMail {
		have, aerr := h.accounts(ctx)
		if aerr != nil {
			return aerr
		}
		for _, a := range man.Accounts {
			if util.ValidAddr(a) && (have[a] == nil || !have[a].Storage) {
				if _, err = h.maddy(ctx, "", "imap-acct", "create", util.MaddyName(a)); err != nil {
					return err
				}
			}
		}
	}
	if gui {
		st, serr := os.Stat(h.c.GUIData)
		if serr != nil {
			return serr
		}
		s := st.Sys().(*syscall.Stat_t)
		for _, n := range []string{"admins.json", "mailboxes.json", "mta-sts.json", "config.json"} {
			b, rerr := os.ReadFile(filepath.Join(stage, "gui", n))
			if rerr != nil {
				continue
			}
			dst := filepath.Join(h.c.GUIData, n)
			if n == "config.json" {
				dst = h.c.GUIConf
			}
			if err = util.WriteFile(dst, b, 0o600, int(s.Uid), int(s.Gid)); err != nil {
				return err
			}
		}
	}
	return nil
}

func chownTree(root string, uid, gid int) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if err := os.Chmod(p, 0o770); err != nil {
				return err
			}
		}
		return os.Lchown(p, uid, gid)
	})
}

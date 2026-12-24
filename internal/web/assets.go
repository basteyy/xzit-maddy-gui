package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/basteyy/xzit-maddy-gui/internal/minify"
	"github.com/basteyy/xzit-maddy-gui/internal/util"
)

// assetList is web/assets.json: the source files in loading order.
type assetList struct {
	Head []string `json:"head"`
	CSS  []string `json:"css"`
	JS   []string `json:"js"`
}

// BuildInfo describes the minified files.
type BuildInfo struct {
	Built time.Time            `json:"built"`
	Hash  string               `json:"hash"`
	Files map[string]BuildSize `json:"files"`
}

// BuildSize compares a bundle with its sources.
type BuildSize struct {
	Source int `json:"source"`
	Min    int `json:"min"`
	Gzip   int `json:"gzip"`
}

func readAssets(webDir string) (assetList, error) {
	var a assetList
	b, err := os.ReadFile(filepath.Join(webDir, "assets.json"))
	if err == nil {
		err = json.Unmarshal(b, &a)
	}
	return a, err
}

const userCSS = "user.css"

// Build creates the minified bundles in <data>/dist.
func Build(webDir, dataDir string) (BuildInfo, error) {
	info := BuildInfo{Built: time.Now().UTC(), Files: map[string]BuildSize{}}
	a, err := readAssets(webDir)
	if err != nil {
		return info, err
	}
	dist := filepath.Join(dataDir, "dist")
	if err := os.MkdirAll(dist, 0o755); err != nil {
		return info, err
	}
	all := sha256.New()
	bundle := func(name string, files []string, f func(string) string, extra string) error {
		var out strings.Builder
		size := BuildSize{}
		for _, n := range files {
			b, err := os.ReadFile(filepath.Join(webDir, filepath.FromSlash(n)))
			if err != nil {
				return err
			}
			size.Source += len(b)
			out.WriteString(f(string(b)))
			out.WriteByte('\n')
		}
		if extra != "" {
			size.Source += len(extra)
			out.WriteString(f(extra))
		}
		data := []byte(out.String())
		var gz bytes.Buffer
		w, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
		w.Write(data)
		w.Close()
		size.Min, size.Gzip = len(data), gz.Len()
		info.Files[name] = size
		all.Write(data)
		if err := util.WriteFile(filepath.Join(dist, name), data, 0o644, -1, -1); err != nil {
			return err
		}
		return util.WriteFile(filepath.Join(dist, name+".gz"), gz.Bytes(), 0o644, -1, -1)
	}
	own, _ := os.ReadFile(filepath.Join(dataDir, userCSS))
	if err := errors.Join(
		bundle("head.min.js", a.Head, minify.JS, ""),
		bundle("app.min.css", a.CSS, minify.CSS, string(own)),
		bundle("app.min.js", a.JS, minify.JS, "")); err != nil {
		return info, err
	}
	info.Hash = hex.EncodeToString(all.Sum(nil))[:16]
	return info, util.SaveJSON(filepath.Join(dist, "build.json"), info, 0o644)
}

func buildInfo(dataDir string) (BuildInfo, bool) {
	var i BuildInfo
	err := util.LoadJSON(filepath.Join(dataDir, "dist", "build.json"), &i)
	return i, err == nil && i.Hash != ""
}

// stale reports whether a source file is newer than the bundles.
func stale(webDir, dataDir string, i BuildInfo) bool {
	a, err := readAssets(webDir)
	if err != nil {
		return true
	}
	files := []string{filepath.Join(dataDir, userCSS)}
	for _, l := range [][]string{a.Head, a.CSS, a.JS} {
		for _, n := range l {
			files = append(files, filepath.Join(webDir, filepath.FromSlash(n)))
		}
	}
	for _, f := range files {
		if st, err := os.Stat(f); err == nil && st.ModTime().After(i.Built) {
			return true
		}
	}
	return false
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	cfg := s.set.Get()
	b, err := os.ReadFile(filepath.Join(cfg.WebDir, "index.html"))
	if err != nil {
		http.Error(w, "index.html is missing", http.StatusInternalServerError)
		return
	}
	var head, body strings.Builder
	info, ok := buildInfo(cfg.DataDir)
	if cfg.Minified && ok {
		fmt.Fprintf(&head, `<script src="/dist/%s/head.min.js"></script><link rel="stylesheet" href="/dist/%s/app.min.css">`, info.Hash, info.Hash)
		fmt.Fprintf(&body, `<script src="/dist/%s/app.min.js"></script>`, info.Hash)
	} else {
		a, err := readAssets(cfg.WebDir)
		if err != nil {
			http.Error(w, "assets.json is missing", http.StatusInternalServerError)
			return
		}
		for _, f := range a.Head {
			fmt.Fprintf(&head, `<script src="/src/%s"></script>`, f)
		}
		for _, f := range a.CSS {
			fmt.Fprintf(&head, `<link rel="stylesheet" href="/src/%s">`, f)
		}
		head.WriteString(`<link rel="stylesheet" href="/src/user.css">`)
		for _, f := range a.JS {
			fmt.Fprintf(&body, `<script src="/src/%s"></script>`, f)
		}
	}
	page := strings.NewReplacer("<!--HEAD-->", head.String(), "<!--BODY-->", body.String()).Replace(string(b))
	if cfg.Minified {
		page = minify.HTML(page)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write([]byte(page))
}

func contentType(name string) string {
	switch path.Ext(name) {
	case ".css":
		return "text/css; charset=utf-8"
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".woff2":
		return "font/woff2"
	}
	return "application/octet-stream"
}

func (s *Server) dist(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	switch name {
	case "head.min.js", "app.min.css", "app.min.js":
	default:
		http.NotFound(w, r)
		return
	}
	f := filepath.Join(s.set.Get().DataDir, "dist", name)
	h := w.Header()
	h.Set("Content-Type", contentType(name))
	h.Set("Cache-Control", "public, max-age=31536000, immutable")
	h.Set("Vary", "Accept-Encoding")
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		if b, err := os.ReadFile(f + ".gz"); err == nil {
			h.Set("Content-Encoding", "gzip")
			w.Write(b)
			return
		}
	}
	http.ServeFile(w, r, f)
}

func (s *Server) src(w http.ResponseWriter, r *http.Request) {
	cfg := s.set.Get()
	name := path.Clean("/" + r.PathValue("path"))[1:]
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Type", contentType(name))
	if name == userCSS {
		b, _ := os.ReadFile(filepath.Join(cfg.DataDir, userCSS))
		w.Write(b)
		return
	}
	switch path.Ext(name) {
	case ".css", ".js", ".svg", ".woff2":
		http.ServeFile(w, r, filepath.Join(cfg.WebDir, filepath.FromSlash(name)))
	default:
		http.NotFound(w, r)
	}
}

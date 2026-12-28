// Package web is the unprivileged web service with its JSON API.
package web

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"xzit.de/maddy-xzitgui/internal/util"
)

// DefaultConfigPath belongs to the service user, because the interface can
// change the settings.
const DefaultConfigPath = "/etc/maddy-xzitgui/web/config.json"

// SMTP is the account used to send login codes.
type SMTP struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"` // tls, starttls, none
	Username string `json:"username"`
	Password string `json:"password"`
	From     string `json:"from"`
	// ServerName is checked against the certificate if Host is an address.
	ServerName string `json:"server_name,omitempty"`
}

// Config of the web service.
type Config struct {
	Listen         string   `json:"listen"`
	Port           int      `json:"port"`
	TLS            string   `json:"tls"` // auto, selfsigned, files, off
	CertFile       string   `json:"cert_file"`
	KeyFile        string   `json:"key_file"`
	TrustedProxies []string `json:"trusted_proxies"`
	IdleMinutes    int      `json:"idle_minutes"`
	MaxHours       int      `json:"max_hours"`
	Require2FA     bool     `json:"require_2fa"`
	MailboxLogin   bool     `json:"mailbox_login"`
	ForwardOut     bool     `json:"forward_external"` // mailboxes may forward to foreign addresses
	HistoryDays    int      `json:"history_days"`
	STSProxy       bool     `json:"sts_proxy"`   // another web server delivers mta-sts.txt
	ACMEAgreed     bool     `json:"acme_agreed"` // terms of service of Let's Encrypt
	Resolvers      []string `json:"resolvers"`
	PublicIPs      []string `json:"public_ips"`
	SMTP           SMTP     `json:"smtp"`
	Minified       bool     `json:"minified"`
	BackupAuto     string   `json:"backup_auto"` // off, daily, weekly
	BackupKeep     int      `json:"backup_keep"`
	BackupMail     bool     `json:"backup_mail"`

	// Paths, only changed by hand
	Socket     string `json:"socket"`
	DataDir    string `json:"data_dir"`
	WebDir     string `json:"web_dir"`
	Journalctl string `json:"journalctl"`
	MaddyUnit  string `json:"maddy_unit"`

	ACMEDirectory string `json:"acme_directory"`
}

// defaultDataDir is a variable for the tests.
var defaultDataDir = "/var/lib/maddy-xzitgui"

// DefaultConfig returns the values of a fresh installation.
func DefaultConfig() Config {
	return Config{
		Port: 8088, TLS: "auto", TrustedProxies: []string{"127.0.0.1", "::1"},
		IdleMinutes: 30, MaxHours: 12, MailboxLogin: true, ForwardOut: true, HistoryDays: 30,
		Resolvers: []string{"1.1.1.1", "9.9.9.9"}, PublicIPs: []string{},
		SMTP: SMTP{Port: 587, Security: "starttls"}, Minified: true,
		BackupAuto: "off", BackupKeep: 7, BackupMail: true,
		Socket: "/run/maddy-xzitgui/helper.sock", DataDir: defaultDataDir,
		WebDir: "/opt/maddy-xzitgui/web", Journalctl: "/usr/bin/journalctl", MaddyUnit: "maddy.service",
		ACMEDirectory: "https://acme-v02.api.letsencrypt.org/directory",
	}
}

// Validate checks everything the interface may change.
func (c *Config) Validate() error {
	bad := func(f string) error { return errors.New("bad_setting:" + f) }
	if c.Listen != "" {
		if _, err := netip.ParseAddr(c.Listen); err != nil {
			return bad("listen")
		}
	}
	if c.Port < 1 || c.Port > 65535 {
		return bad("port")
	}
	if !slices.Contains([]string{"auto", "selfsigned", "files", "off"}, c.TLS) {
		return bad("tls")
	}
	if c.TLS == "files" && (!filepath.IsAbs(c.CertFile) || !filepath.IsAbs(c.KeyFile)) {
		return bad("cert_file")
	}
	for _, p := range c.TrustedProxies {
		if _, err := netip.ParseAddr(p); err != nil {
			if _, err := netip.ParsePrefix(p); err != nil {
				return bad("trusted_proxies")
			}
		}
	}
	for _, p := range c.Resolvers {
		if _, err := netip.ParseAddr(p); err != nil {
			if _, err := netip.ParseAddrPort(p); err != nil {
				return bad("resolvers")
			}
		}
	}
	if len(c.Resolvers) == 0 {
		return bad("resolvers")
	}
	for _, p := range c.PublicIPs {
		if _, err := netip.ParseAddr(p); err != nil {
			return bad("public_ips")
		}
	}
	if c.IdleMinutes < 5 || c.IdleMinutes > 1440 {
		return bad("idle_minutes")
	}
	if c.MaxHours < 1 || c.MaxHours > 168 {
		return bad("max_hours")
	}
	if c.HistoryDays < 0 || c.HistoryDays > 3650 {
		return bad("history_days")
	}
	if c.BackupKeep < 1 || c.BackupKeep > 365 {
		return bad("backup_keep")
	}
	if !slices.Contains([]string{"off", "daily", "weekly"}, c.BackupAuto) {
		return bad("backup_auto")
	}
	s := &c.SMTP
	s.Host = strings.TrimSpace(s.Host)
	if s.Host != "" {
		if s.Port < 1 || s.Port > 65535 {
			return bad("smtp_port")
		}
		if !slices.Contains([]string{"tls", "starttls", "none"}, s.Security) {
			return bad("smtp_security")
		}
		if !util.ValidTarget(util.NormAddr(s.From)) {
			return bad("smtp_from")
		}
		if strings.ContainsAny(s.Host+s.Username, " \r\n") {
			return bad("smtp_host")
		}
	}
	return nil
}

// Settings gives concurrent access to the configuration.
type Settings struct {
	path string
	mu   sync.RWMutex
	c    Config
}

// OpenSettings loads path on top of the defaults.
func OpenSettings(path string) (*Settings, error) {
	c := DefaultConfig()
	if err := util.LoadJSON(path, &c); err != nil {
		return nil, err
	}
	return &Settings{path: path, c: c}, c.Validate()
}

// Get returns a copy.
func (s *Settings) Get() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := s.c
	c.TrustedProxies = slices.Clone(c.TrustedProxies)
	c.Resolvers = slices.Clone(c.Resolvers)
	c.PublicIPs = slices.Clone(c.PublicIPs)
	return c
}

// Update changes, checks and saves the configuration.
func (s *Settings) Update(f func(*Config)) error {
	c := s.Get()
	f(&c)
	if err := c.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return err
	}
	if err := util.SaveJSON(s.path, c, 0o600); err != nil {
		return err
	}
	s.c = c
	return nil
}

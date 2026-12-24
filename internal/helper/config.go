// Package helper contains the only part of the software that runs as root. It
// offers a fixed list of operations on a unix socket, so the web service can
// stay unprivileged.
package helper

import (
	"encoding/json"
	"fmt"
	"os"
)

// Config is read from a file only root can write.
type Config struct {
	Socket     string `json:"socket"`
	MaddyBin   string `json:"maddy_bin"`
	MaddyConf  string `json:"maddy_conf"`
	MaddyUser  string `json:"maddy_user"`
	MaddyUnit  string `json:"maddy_unit"`
	RuntimeDir string `json:"maddy_runtime_dir"`
	RulesDir   string `json:"rules_dir"`
	BackupDir  string `json:"backup_dir"`
	GUIUser    string `json:"gui_user"`
	GUIUnit    string `json:"gui_unit"`
	GUIConf    string `json:"gui_conf"`
	GUIData    string `json:"gui_data"`
	Systemctl  string `json:"systemctl"`
	UFW        string `json:"ufw"`
	SSHD       string `json:"sshd"`
	SQLite     string `json:"sqlite3"`
}

// DefaultConfigPath is where the installer puts the helper configuration.
const DefaultConfigPath = "/etc/xzit-maddy-gui/helper.json"

// DefaultConfig returns the paths used on Ubuntu.
func DefaultConfig() Config {
	return Config{
		Socket:     "/run/xzit-maddy-gui/helper.sock",
		MaddyBin:   "/usr/local/bin/maddy",
		MaddyConf:  "/etc/maddy/maddy.conf",
		MaddyUser:  "maddy",
		MaddyUnit:  "maddy.service",
		RuntimeDir: "/run/maddy",
		RulesDir:   "/etc/maddy/xzit-maddy-gui",
		BackupDir:  "/var/backups/xzit-maddy-gui",
		GUIUser:    "maddygui",
		GUIUnit:    "xzit-maddy-gui.service",
		GUIConf:    "/etc/xzit-maddy-gui/web/config.json",
		GUIData:    "/var/lib/xzit-maddy-gui",
		Systemctl:  "/usr/bin/systemctl",
		UFW:        "/usr/sbin/ufw",
		SSHD:       "/usr/sbin/sshd",
		SQLite:     "/usr/bin/sqlite3",
	}
}

// LoadConfig reads path on top of the defaults.
func LoadConfig(path string) (Config, error) {
	c := DefaultConfig()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

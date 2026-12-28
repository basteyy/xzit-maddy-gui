package helper

import (
	"time"

	"xzit.de/maddy-xzitgui/internal/maddyconf"
)

// The types below are the wire format between web service and helper.

// Error carries a stable code the interface can translate.
type Error struct {
	Code   string `json:"error"`
	Detail string `json:"detail,omitempty"`
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return e.Code
	}
	return e.Code + ": " + e.Detail
}

// Status describes the maddy service.
type Status struct {
	Installed bool           `json:"installed"`
	Version   string         `json:"version"`
	Active    bool           `json:"active"`
	State     string         `json:"state"`
	Enabled   bool           `json:"enabled"`
	Since     string         `json:"since"`
	Stale     bool           `json:"stale"` // maddy.conf is newer than the running process
	Memory    int64          `json:"memory"`
	Conf      maddyconf.Info `json:"conf"`
	ConfError string         `json:"conf_error,omitempty"`
	StateSize int64          `json:"state_size"`
	DiskFree  int64          `json:"disk_free"`
	DiskTotal int64          `json:"disk_total"`
}

// Account is one mailbox.
type Account struct {
	Address  string `json:"address"`
	Login    bool   `json:"login"`
	Storage  bool   `json:"storage"`
	Messages int64  `json:"messages"`
	Bytes    int64  `json:"bytes"`

	// Names in maddy's databases that maddy itself never finds: the domain is
	// stored as xn--….
	lostLogin, lostStorage string
}

// AccountPrint tells whether a password is right and names the state of the
// stored one, so that sessions end when it changes.
type AccountPrint struct {
	OK    bool   `json:"ok"`
	Print string `json:"print"`
}

// Accounts is the answer of accounts.list.
type Accounts struct {
	List  []Account `json:"accounts"`
	Usage bool      `json:"usage"`
}

// AccountReq creates, changes or deletes a mailbox.
type AccountReq struct {
	Address  string `json:"address"`
	Password string `json:"password,omitempty"`
	KeepMail bool   `json:"keep_mail,omitempty"`
}

// RulesInfo contains the rules and the read-only entries of the
// administrator's own alias file.
type RulesInfo struct {
	maddyconf.Rules
	Manual     map[string][]string `json:"manual"`
	ManualFile string              `json:"manual_file"`
}

// AppReq creates or deletes an app password.
type AppReq struct {
	ID      string `json:"id,omitempty"`
	Address string `json:"address,omitempty"`
	Name    string `json:"name,omitempty"`
	By      string `json:"by,omitempty"`
}

// AppCreated contains the new password. It is not stored anywhere in clear.
type AppCreated struct {
	maddyconf.AppPassword
	Password string `json:"password"`
}

// DomainsReq replaces the list of domains.
type DomainsReq struct {
	Domains []string `json:"domains"`
}

// DKIM is the public part of a signing key.
type DKIM struct {
	Domain   string `json:"domain"`
	Selector string `json:"selector"`
	Record   string `json:"record"`
}

// Integration shows what would change in maddy.conf.
type Integration struct {
	Missing  []string          `json:"missing"` // see maddyconf.Missing
	Possible bool              `json:"possible"`
	Diff     string            `json:"diff"`
	Snippets map[string]string `json:"snippets"`
}

// QueueItem is a message that waits for delivery.
type QueueItem struct {
	ID       string      `json:"id"`
	From     string      `json:"from"`
	Subject  string      `json:"subject"`
	Size     int64       `json:"size"`
	Rcpts    []QueueRcpt `json:"rcpts"`
	First    time.Time   `json:"first"`
	Last     time.Time   `json:"last"`
	Next     time.Time   `json:"next"`
	Attempts int         `json:"attempts"`
}

// QueueRcpt is one pending recipient.
type QueueRcpt struct {
	Address string `json:"address"`
	Tries   int    `json:"tries"`
	Error   string `json:"error"`
}

// IDReq names a queue entry or backup. "*" means all queue entries.
type IDReq struct {
	ID string `json:"id"`
}

// FWRule is one ufw rule.
type FWRule struct {
	Raw     string `json:"raw"`
	Action  string `json:"action"`
	Port    string `json:"port"`
	Proto   string `json:"proto"`
	From    string `json:"from"`
	App     string `json:"app"`
	Other   string `json:"other"`
	Comment string `json:"comment"`
	Protect string `json:"protect"`
}

// Firewall is the state of ufw.
type Firewall struct {
	Installed bool     `json:"installed"`
	Active    bool     `json:"active"`
	Incoming  string   `json:"incoming"`
	Outgoing  string   `json:"outgoing"`
	Rules     []FWRule `json:"rules"`
	SSHPorts  []int    `json:"ssh_ports"`
	GUIPort   int      `json:"gui_port"`
	HTTPS     bool     `json:"https_open"` // port 443 is not blocked
}

// FWReq adds or deletes a rule. ClientIP is the address of the logged-in
// administrator; it is used to prevent lock-outs.
type FWReq struct {
	Action   string `json:"action"`
	Port     string `json:"port"`
	Proto    string `json:"proto"`
	From     string `json:"from"`
	Comment  string `json:"comment"`
	Raw      string `json:"raw"`
	ClientIP string `json:"client_ip"`
}

// Backup is one archive.
type Backup struct {
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	Created  time.Time `json:"created"`
	WithMail bool      `json:"with_mail"`
	Auto     bool      `json:"auto"`
}

// Backups is the answer of backup.list.
type Backups struct {
	List      []Backup `json:"backups"`
	Job       string   `json:"job"`
	JobError  string   `json:"job_error"`
	JobDone   string   `json:"job_done"`
	Supported bool     `json:"supported"`
	Free      int64    `json:"free"`
}

// BackupReq starts a backup.
type BackupReq struct {
	WithMail bool `json:"with_mail"`
	Auto     bool `json:"auto"`
	Keep     int  `json:"keep"`
}

// RestoreReq restores an archive.
type RestoreReq struct {
	Name string `json:"name"`
	GUI  bool   `json:"gui"`
}

// TLSPair is the certificate maddy uses.
type TLSPair struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

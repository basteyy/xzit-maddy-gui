package web

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/basteyy/xzit-maddy-gui/internal/auth"
	"github.com/basteyy/xzit-maddy-gui/internal/util"
)

func (s *Server) sendCode(ctx context.Context, a auth.Admin, to, code string) error {
	subj := "Your login code: " + code
	body := "Hello " + a.Name + ",\n\nyour code for the xzit maddy gui web interface is\n\n    " + code +
		"\n\nIt is valid for 10 minutes. If you did not request it, somebody knows your password. Please change it.\n"
	if a.Lang == "de" {
		subj = "Dein Anmeldecode: " + code
		body = "Hallo " + a.Name + ",\n\ndein Code für die Weboberfläche xzit maddy gui lautet\n\n    " + code +
			"\n\nEr gilt 10 Minuten. Falls du ihn nicht angefordert hast, kennt jemand dein Passwort. Ändere es dann bitte.\n"
	}
	return sendMail(ctx, s.set.Get().SMTP, to, subj, body)
}

func sendMail(ctx context.Context, c SMTP, to, subject, body string) error {
	if c.Host == "" {
		return errors.New("no SMTP server configured")
	}
	name := c.Host
	if c.ServerName != "" {
		name = c.ServerName
	}
	tc := &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if c.Security == "tls" {
		conn = tls.Client(conn, tc)
	}
	cl, err := smtp.NewClient(conn, name)
	if err != nil {
		return err
	}
	defer cl.Close()
	_, dom, _ := util.SplitAddr(c.From)
	if err := cl.Hello(dom); err != nil {
		return err
	}
	if c.Security == "starttls" {
		if err := cl.StartTLS(tc); err != nil {
			return err
		}
	}
	if c.Username != "" {
		if c.Security == "none" && !isLoopback(c.Host) {
			return errors.New("refusing to send a password without encryption")
		}
		if err := cl.Auth(plainAuth{c.Username, c.Password}); err != nil {
			return err
		}
	}
	if err := cl.Mail(c.From); err != nil {
		return err
	}
	if err := cl.Rcpt(to); err != nil {
		return err
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	msg := fmt.Sprintf("From: xzit maddy gui <%s>\r\nTo: <%s>\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nAuto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n%s",
		c.From, to, mime.QEncoding.Encode("utf-8", subject), time.Now().Format(time.RFC1123Z), util.RandomToken(12), dom,
		strings.ReplaceAll(body, "\n", "\r\n"))
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}

func isLoopback(h string) bool {
	ip := net.ParseIP(h)
	return h == "localhost" || ip != nil && ip.IsLoopback()
}

// plainAuth replaces smtp.PlainAuth, which insists on its own rules for host
// names. Encryption is checked by the caller.
type plainAuth struct{ user, pass string }

func (a plainAuth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
}

func (a plainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected server challenge")
	}
	return nil, nil
}

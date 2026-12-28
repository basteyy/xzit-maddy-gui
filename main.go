// maddy xzitgui - web interface for the maddy mail server
// Copyright (C) 2026 xzit.de
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU General Public License as published by the Free
// Software Foundation, either version 3 of the License, or (at your option)
// any later version. See the file LICENSE.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"xzit.de/maddy-xzitgui/internal/auth"
	"xzit.de/maddy-xzitgui/internal/helper"
	"xzit.de/maddy-xzitgui/internal/maddyconf"
	"xzit.de/maddy-xzitgui/internal/util"
	"xzit.de/maddy-xzitgui/internal/web"
)

const usage = `maddy xzitgui - web interface for the maddy mail server

Services (started by systemd):
  maddy-xzitgui serve                     web interface
  maddy-xzitgui helper                    privileged helper, runs as root

Administration (run as root):
  maddy-xzitgui admin list
  maddy-xzitgui admin create NAME [--role superadmin|admin] [--email ADDRESS]
  maddy-xzitgui admin passwd NAME         set a new password
  maddy-xzitgui admin reset-2fa NAME      switch off all second factors
  maddy-xzitgui admin enable NAME         unlock a disabled account
  maddy-xzitgui admin delete NAME
  maddy-xzitgui minify                    rebuild the minified CSS/JS files
  maddy-xzitgui integrate                 add the GUI blocks to maddy.conf
  maddy-xzitgui backup [--no-mail]
  maddy-xzitgui restore FILE [--with-gui]
  maddy-xzitgui version

"admin create" and "admin passwd" read the password from standard input. An
empty line creates a random password and prints it.
`

func main() {
	log.SetFlags(0) // journald adds the time
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	// Started by maddy for every mail, so this comes first and stays simple.
	if os.Args[1] == "filter" {
		if err := maddyconf.RunFilter(maddyconf.Dir, os.Args[2:], os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "maddy-xzitgui:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func run(cmd string, args []string) error {
	fl := flag.NewFlagSet(cmd, flag.ExitOnError)
	webConf := fl.String("config", envOr("XZITGUI_CONFIG", web.DefaultConfigPath), "configuration of the web interface")
	helperConf := fl.String("helper-config", envOr("XZITGUI_HELPER_CONFIG", helper.DefaultConfigPath), "configuration of the helper")
	role := fl.String("role", auth.RoleSuper, "role of the new account")
	email := fl.String("email", "", "e-mail address of the new account")
	noMail := fl.Bool("no-mail", false, "backup without mail")
	withGUI := fl.Bool("with-gui", false, "also restore the accounts and settings of the web interface")

	// Flags may stand before or after the names.
	var pos []string
	for rest := args; ; {
		fl.Parse(rest)
		if rest = fl.Args(); len(rest) == 0 {
			break
		}
		pos, rest = append(pos, rest[0]), rest[1:]
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	newHelper := func() (*helper.Helper, error) {
		c, err := helper.LoadConfig(*helperConf)
		if err != nil {
			return nil, err
		}
		return helper.New(c)
	}

	switch cmd {
	case "serve":
		s, err := web.OpenSettings(*webConf)
		if err != nil {
			return err
		}
		return web.NewServer(s).Run(ctx)
	case "helper":
		h, err := newHelper()
		if err != nil {
			return err
		}
		return h.Serve(ctx)
	case "integrate":
		h, err := newHelper()
		if err != nil {
			return err
		}
		return h.IntegrateCLI(ctx)
	case "backup":
		h, err := newHelper()
		if err != nil {
			return err
		}
		return h.BackupCLI(ctx, !*noMail)
	case "restore":
		if len(pos) != 1 {
			return fmt.Errorf("restore needs exactly one file")
		}
		h, err := newHelper()
		if err != nil {
			return err
		}
		return h.RestoreCLI(ctx, pos[0], *withGUI)
	case "adopt": // used by install.sh
		names, err := web.Adopt(*webConf)
		if err != nil {
			return err
		}
		s, err := web.OpenSettings(*webConf)
		if err != nil {
			return err
		}
		giveTo(filepath.Dir(*webConf), *webConf)
		giveTo(s.Get().DataDir, s.Get().DataDir)
		for _, n := range names {
			fmt.Println(map[bool]string{true: "old", false: "kept"}[n.Old], n.Name)
		}
		return nil
	case "minify":
		s, err := web.OpenSettings(*webConf)
		if err != nil {
			return err
		}
		c := s.Get()
		i, err := web.Build(c.WebDir, c.DataDir)
		if err != nil {
			return err
		}
		if os.Geteuid() == 0 { // the service must be able to replace the files
			giveTo(c.DataDir, filepath.Join(c.DataDir, "dist"))
		}
		for _, n := range []string{"head.min.js", "app.min.css", "app.min.js"} {
			f := i.Files[n]
			fmt.Printf("%-12s %7d -> %6d bytes (gzip %d)\n", n, f.Source, f.Min, f.Gzip)
		}
		return nil
	case "admin":
		s, err := web.OpenSettings(*webConf)
		if err != nil {
			return err
		}
		return adminCmd(auth.Open(s.Get().DataDir), pos, *role, *email)
	case "version", "--version", "-v":
		fmt.Println(strings.TrimSpace(util.Version + " " + util.Build))
		return nil
	case "help", "--help", "-h":
		fmt.Print(usage)
		return nil
	}
	return fmt.Errorf("unknown command %q, see maddy-xzitgui help", cmd)
}

// giveTo hands a directory with its files to the owner of ref.
func giveTo(ref, dir string) {
	st, err := os.Stat(ref)
	if err != nil {
		return
	}
	o, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err == nil {
			os.Lchown(p, int(o.Uid), int(o.Gid))
		}
		return nil
	})
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func readPassword() (string, bool) {
	fmt.Fprint(os.Stderr, "Password (empty = random): ")
	l, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if l = strings.TrimRight(l, "\r\n"); l == "" {
		return util.RandomPassword(20), true
	}
	return l, false
}

func adminCmd(s *auth.Store, pos []string, role, email string) error {
	if len(pos) == 0 {
		return fmt.Errorf("admin needs a command, see maddy-xzitgui help")
	}
	if pos[0] == "list" {
		l, err := s.List()
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tROLE\t2FA\tSTATE\tLAST LOGIN")
		for _, a := range l {
			two, state, last := "-", "active", "-"
			switch {
			case a.TOTP != "" && a.EmailCode:
				two = "app+email"
			case a.TOTP != "":
				two = "app"
			case a.EmailCode:
				two = "email"
			}
			if a.Disabled {
				state = "disabled"
			}
			if !a.LastLogin.IsZero() {
				last = a.LastLogin.Local().Format(time.DateTime)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", a.Name, a.Role, two, state, last)
		}
		return w.Flush()
	}
	if len(pos) != 2 {
		return fmt.Errorf("admin %s needs exactly one name", pos[0])
	}
	name := pos[1]
	if pos[0] == "create" {
		pw, random := readPassword()
		a, err := s.Create(auth.Admin{Name: name, Role: role, Email: email, MustChange: random}, pw)
		if err != nil {
			return friendly(err)
		}
		fmt.Printf("Account %q (%s) created.\n", a.Name, a.Role)
		if random {
			fmt.Printf("Password: %s\n", pw)
		}
		return nil
	}
	a, err := s.Get(name)
	if err != nil {
		return friendly(err)
	}
	switch pos[0] {
	case "passwd":
		pw, random := readPassword()
		if err := auth.CheckNewPassword(pw); err != nil {
			return friendly(err)
		}
		h := auth.HashPassword(pw)
		_, err = s.Update(a.ID, func(a *auth.Admin) error { a.Password, a.MustChange = h, random; return nil })
		if err == nil && random {
			fmt.Printf("Password: %s\n", pw)
		}
	case "reset-2fa":
		_, err = s.Update(a.ID, func(a *auth.Admin) error { a.Clear2FA(); return nil })
	case "enable":
		_, err = s.Update(a.ID, func(a *auth.Admin) error { a.Disabled = false; return nil })
	case "delete":
		err = s.Delete(a.ID)
	default:
		return fmt.Errorf("unknown command: admin %s", pos[0])
	}
	if err != nil {
		return friendly(err)
	}
	fmt.Println("Done.")
	return nil
}

func friendly(err error) error {
	if t, ok := map[error]string{
		auth.ErrNotFound: "no such account", auth.ErrExists: "the name is already taken",
		auth.ErrLastSuper: "at least one active superadmin is required",
		auth.ErrName:      "invalid name (2-64 characters: a-z 0-9 . _ - @)",
		auth.ErrEmail:     "invalid e-mail address", auth.ErrRole: "role must be superadmin or admin",
		auth.ErrShort: "the password needs at least 12 characters",
	}[err]; ok {
		return fmt.Errorf("%s", t)
	}
	return err
}

# xzit maddy gui

Web interface for the [maddy](https://maddy.email) mail server on Ubuntu, in English and German, light and dark.
Project page: <https://maddy-gui.xzit.de/en/> · License: GPLv3 · [Deutsche Anleitung](README.de.md)

It manages mailboxes, aliases, domains, DKIM, DNS, statistics, queue, firewall and backups in the browser. The interface runs on port 8088 with HTTPS.

## Contents

1. [Requirements](#requirements)
2. [Installation](#installation)
3. [First steps](#first-steps)
4. [Features in detail](#features-in-detail)
5. [Behind nginx or Caddy](#behind-nginx-or-caddy)
6. [Changing the look and minifying](#changing-the-look-and-minifying)
7. [Command line](#command-line)
8. [Update and removal](#update-and-removal)
9. [Troubleshooting](#troubleshooting)
10. [Architecture and security](#architecture-and-security)
11. [Known limits](#known-limits)

## Requirements

- Ubuntu 22.04 or 24.04 with systemd, amd64 or arm64
- Root access through `sudo`
- maddy 0.9 or newer as a systemd service. If it is missing, the script can install it. maddy in Docker is not supported.
- A host name such as `mail.example.org` whose DNS record points to the server

## Installation

```bash
curl -fLO https://maddy-gui.xzit.de/download/xzit-maddy-gui-1.0.0.zip
sudo apt install -y unzip && unzip xzit-maddy-gui-1.0.0.zip
cd xzit-maddy-gui-1.0.0
sudo ./install.sh
```

The script asks for everything it cannot find out itself. At the end, it shows the address, name and initial password of the first superadmin.

**maddy is already installed:** mailboxes, mail and settings stay as they are. The script adds the lines for switches and aliases to `maddy.conf`. maddy checks the new version first, and the old one is kept in `/etc/maddy/xzit-maddy-gui/conf-history/`. With `--no-integrate`, the script leaves the file alone.

**New server without questions:**

```bash
sudo ./install.sh --yes --with-maddy \
  --hostname mail.example.org --domain example.org \
  --cert-email you@example.org
```

| Option | Meaning |
|---|---|
| `--port 8088` | port of the interface |
| `--admin NAME`, `--admin-email ADDRESS` | first superadmin |
| `--with-maddy`, `--no-maddy` | install maddy without asking, or never |
| `--hostname`, `--domain` | host name and first mail domain for a new maddy |
| `--cert-email ADDRESS` | get a Let's Encrypt certificate. This accepts the terms of service of Let's Encrypt. Port 80 must be free. |
| `--maddy-version 0.9.8` | a certain maddy version instead of the latest |
| `--maddy-archive FILE` | use a `maddy-*-linux-musl.tar.zst` you downloaded yourself |
| `--no-integrate` | do not change `maddy.conf` |
| `--yes` | ask nothing |

You can also get the certificate later:

```bash
sudo /opt/xzit-maddy-gui/bin/get-certificate mail.example.org you@example.org
```

## First steps

1. Open `https://mail.example.org:8088` and sign in. The browser shows a warning if the certificate is self-signed.
2. Change the initial password. The interface asks for it right away.
3. Set up the second factor under **My account** and keep the recovery codes somewhere other than the server.
4. Under **Mailboxes**, create `postmaster` first. Error messages go there.
5. Start the **DNS check** and add missing records at your DNS provider. The PTR record is set at the hosting provider.
6. Switch on the **Firewall**. SSH and the interface stay open, and you open the mail ports on the same page.
7. Switch on nightly backups under **Backups**.

## Features in detail

### Switching receiving and sending

There are switches for the whole server, per domain and per mailbox.

| Level | Receiving off | Sending off |
|---|---|---|
| Whole server | temporary refusal (451), other servers try again | temporary refusal (451) |
| Domain or mailbox | final refusal (550), the sender gets an error message | final refusal (550) |

- Changes take effect immediately. maddy reloads its configuration, and connections stay open. maddy versions before 0.9 are restarted.
- "Sending off" keeps mailboxes from submitting mail. Mail that is already in the queue and forwarded mail still go out. Delete it under **Queue** if necessary.
- If sending is off for a mailbox, all aliases that point to it are blocked as sender too. With a shared alias, nobody can use that sender address then.
- If receiving is off for a mailbox, the other targets of a shared alias still get their mail.

### Aliases and forwarding

An alias can have many targets, also on other servers. If a mailbox should keep a copy, add its own address as a target. Entries in `/etc/maddy/aliases` stay valid and are only shown.

Mail forwarded to other servers keeps its original sender. Some providers treat it as spam for that reason.

### Domains and DKIM

A new domain gets a DKIM key automatically. The finished TXT record is behind **DKIM key**, also in BIND notation. A domain can be removed once it has no mailboxes left. The primary domain (`$(primary_domain)`) always stays.

### Statistics and mail history

The numbers come from the system journal (journald). At the first start, the interface evaluates the last 30 days as far as they are still there. The counters per day, domain and mailbox are kept permanently.

The mail history contains sender, recipients, IP address and delivery state, but neither subject nor content. Entries are deleted after 30 days. You change this under **Settings, Mail server**, and 0 switches the history off. This is personal data, so include it in your privacy documentation.

### DNS check

The check covers A, AAAA, PTR and TLSA of the mail server, its certificate and whether outgoing connections to port 25 work. For every domain it checks MX, SPF, DKIM, DMARC, MTA-STS and TLS-RPT.

- Queries go to 1.1.1.1 and 9.9.9.9. You can change this under **Settings, Mail server**.
- For the port 25 test, the server briefly connects to the mail server of gmail.com. No mail is sent.
- If the server is behind NAT, enter its public IP address under **Settings, Mail server**.

### Firewall

The page manages `ufw`. When you switch it on, the ports of SSH and the interface stay open. The last rule that keeps one of these ports open cannot be deleted.

### Backups

A backup contains configuration, access data, aliases, DKIM keys, the data of the interface and, if you like, all mail. It is stored in `/var/backups/xzit-maddy-gui/`. Download it as well, because a disk failure would destroy it too.

- Automatic backups start after 02:30.
- When you restore, the previous state is kept in `/var/lib/maddy/before-restore-…` and `/etc/maddy/.before-restore-…`. Delete these folders once everything works.
- A failed restore is undone.

Backups contain password hashes and private keys.

### Admins, roles and second factor

| | Admin | Superadmin |
|---|---|---|
| Mailboxes, aliases, domains, switches, statistics, DNS, queue, log, restarting maddy | yes | yes |
| Admin accounts, firewall, backups, settings, change log | no | yes |

Every admin can set up an authenticator app, codes by email or both. For codes by email, a superadmin first has to set up mail delivery under **Settings, Login codes**. **Set up automatically** is the easiest way. Use an address for the codes that is not hosted on this server.

## Behind nginx or Caddy

Templates: `deploy/nginx.conf.example` and `deploy/Caddyfile.example`. Under **Settings, Access**, enter:

- Only reachable at this address: `127.0.0.1`
- Encryption: Off, a proxy encrypts
- Trusted proxies: `127.0.0.1, ::1`

The proxy has to pass on the `Host` header, otherwise the interface refuses changes.

## Changing the look and minifying

Bootstrap is in `web/vendor/bootstrap/`, unmodified. All changes are in `web/css/custom.css`, with the colours as CSS variables at the top. Icons and fonts are local as well.

- **Small changes:** under **Settings, Interface, Custom CSS**. They survive updates and are minified automatically. Example for a different main colour: `:root { --x-key: #7a1f5c; --x-key-hover: #5e1747; }`
- **Editing files:** in `/opt/xzit-maddy-gui/web/`. Switch off **Deliver minified files** first to see changes directly, and click **Minify again** at the end. An update overwrites these files.
- **More files:** add them to `web/assets.json`. The order there is the loading order.
- **Texts and languages:** all texts are in `web/js/i18n.js`.

## Command line

```text
sudo xzit-maddy-gui admin list
sudo xzit-maddy-gui admin create NAME --role admin --email ADDRESS
sudo xzit-maddy-gui admin passwd NAME        set a new password
sudo xzit-maddy-gui admin reset-2fa NAME     switch off the second factor
sudo xzit-maddy-gui admin enable NAME        unlock a disabled account
sudo xzit-maddy-gui admin delete NAME
sudo xzit-maddy-gui integrate                insert the lines into maddy.conf
sudo xzit-maddy-gui minify                   minify CSS and JavaScript again
sudo xzit-maddy-gui backup [--no-mail]
sudo xzit-maddy-gui restore FILE [--with-gui]
```

**Locked out?** `admin passwd` sets a new password, `admin reset-2fa` removes the second factor.

## Update and removal

**Update:** unpack the new ZIP file and run `sudo ./install.sh`. Accounts, settings and statistics are kept.

**Removal:** `sudo /opt/xzit-maddy-gui/bin/uninstall.sh`, with `--purge` also accounts and settings. maddy, mailboxes, aliases and backups stay. The lines in `maddy.conf` do no harm. To remove them, copy the matching version from `/etc/maddy/xzit-maddy-gui/conf-history/` back and restart maddy.

## Troubleshooting

| Problem | Solution |
|---|---|
| Page cannot be reached | `systemctl status xzit-maddy-gui`, then open the port in the firewall of your hosting provider |
| "The helper service is not running" | `systemctl restart xzit-maddy-gui-helper`, reason in `journalctl -u xzit-maddy-gui-helper` |
| "maddy refused the new configuration" | The message names the reason, often a missing certificate. Check with `sudo -u maddy maddy verify-config` |
| "maddy.conf differs from the usual layout" | **Settings, Mail server** shows the sections to insert by hand |
| Statistics stay empty | maddy has to log to stderr or syslog, which is the default. Look for a `log` line in `maddy.conf` |
| Mail does not go out | **Queue** shows the reason. With timeouts, the provider usually blocks port 25 |
| "Too many failed attempts" | Wait 15 minutes or run `sudo systemctl restart xzit-maddy-gui` |

## Architecture and security

```text
Browser ── HTTPS 8088 ──> xzit-maddy-gui (user maddygui, no root rights)
                              │ unix socket, only for maddygui
                              v
                          xzit-maddy-gui-helper (root, fixed list of actions)
                              │
                              v
                          maddy, systemctl, ufw, sqlite3
```

- Admin passwords: PBKDF2-SHA-256 with 600,000 rounds. maddy itself stores mailbox passwords with bcrypt.
- Sessions: cookie with `HttpOnly`, `Secure` and `SameSite=Strict`, plus CSRF protection and a strict Content Security Policy
- Sign-in: blocked for 15 minutes after 5 failures per account and IP address, or 20 per IP address
- Somebody who takes over the web interface completely can manage mail and read backups, but cannot run arbitrary commands as root. Open the port only for the addresses that need it, for example with a firewall rule "only from this IP".

| Path | Content |
|---|---|
| `/opt/xzit-maddy-gui/` | program and web files |
| `/etc/xzit-maddy-gui/web/config.json` | settings of the interface |
| `/etc/xzit-maddy-gui/helper.json` | paths for the helper, root only |
| `/var/lib/xzit-maddy-gui/` | admin accounts, statistics, change log |
| `/etc/maddy/xzit-maddy-gui/` | aliases, switches, earlier versions of `maddy.conf` |
| `/var/backups/xzit-maddy-gui/` | backups |

**Building it yourself:** with Go 1.24 or newer, `./build.sh` creates both program files. No other packages are needed.

## Known limits

- Version 1.0.0 was tested on a test bench with the configuration parser, database schema and log format of maddy 0.9.8, but not yet on a live mail server. Try it on a test server first and make a backup.
- Backups and mailbox sizes only work with SQLite, not with PostgreSQL.
- Enter international domain names in the form `xn--…`.
- If a blocked mailbox is part of an alias list maintained by hand, only its copy is dropped.

# maddy xzitgui

Web interface for the [maddy](https://maddy.email) mail server on Ubuntu, in English and German, light and dark.
Project page: <https://maddy.xzit.de/en/> · License: GPLv3 · [Deutsche Anleitung](README.de.md)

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
curl -fLO https://maddy.xzit.de/download/maddy-xzitgui-1.0.0.zip
sudo apt install -y unzip && unzip maddy-xzitgui-1.0.0.zip
cd maddy-xzitgui-1.0.0
sudo ./install.sh
```

The script asks for everything it cannot find out itself. At the end, it shows the address, name and initial password of the first superadmin.

**maddy is already installed:** mailboxes, mail and settings stay as they are. The script adds the lines for switches, aliases and app passwords to `maddy.conf`. maddy checks the new version first, and the old one is kept in `/etc/maddy/xzitgui/conf-history/`. With `--no-integrate`, the script leaves the file alone.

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
sudo /opt/maddy-xzitgui/bin/get-certificate mail.example.org you@example.org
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

### Passwords and app passwords

- A changed mailbox password takes effect immediately. maddy reads it at every sign-in, so no restart is needed.
- In addition, every mailbox can have up to 10 app passwords, for example one per device. Create them under **Mailboxes**: click **App passwords** below the address or the phone icon. If a device is lost, you only delete the password of that device.
- An app password is valid for receiving and sending (IMAP and SMTP) with exactly one mailbox. Enter it with the hyphens.
- New and deleted app passwords take effect within 30 seconds. A connection that is already open only ends when the device closes it or maddy restarts.
- If you change the mailbox password, the app passwords stay valid. If you delete the mailbox, they are deleted as well.

### Own area for mailbox owners

Everyone who has a mailbox signs in on the same page with the email address and the mailbox password. They only see their own mailbox. An app password does not open this area, so a lost device cannot take over the whole mailbox.

| Tab | What it is for |
|---|---|
| Mailbox | storage used, details for the mail program, disposable addresses, permitted sender addresses |
| Security | app passwords, mailbox password, second factor, end other sessions |
| Forwarding | send mail to up to five addresses, with or without a copy in the mailbox |
| Filters | block senders, sort mail into folders |
| History | see whether a mail was delivered, refused or recognised as spam |

A changed password or a deleted mailbox ends all other sessions immediately. A superadmin can switch the own area off under **Settings, Access** with **Mailboxes may sign in here**. Forwarding and filters that are already set up keep working.

**Disposable addresses.** `anna+shop@example.org` arrives in the mailbox `anna@example.org` without any setup, and the word after the plus is up to you. If a shop passes the address on, the recipient tells you who did it. A sorting rule "Recipient contains anna+shop" then sends only this address to the spam folder. Some websites refuse the plus, and the real address stays readable. To hide it completely, you need an alias that an admin creates and deletes later. This depends on the line `optional_step regexp "(.+)\+(.+)@(.+)" "$1@$3"`, which is part of the default `maddy.conf`. Without it, the interface does not show the section.

**Forwarding.** Saving requires the mailbox password. Admins see all forwarding under **Mailboxes** and **Aliases**. Under **Settings, Access** you can forbid forwarding to other servers. Existing forwarding to other servers then ends immediately.

- Leave the copy in the mailbox switched on. Otherwise a mail is lost if the target refuses it, because maddy does not send error messages to senders on other servers. With a copy, the failed forwarding appears in the history.
- Mail that maddy recognises as spam never goes to other servers.
- If an admin has already created an alias for the same address, the owner can only look at it.

**Filters.** They apply from the next mail on. Blocked senders go to the spam folder. After that, the first matching sorting rule decides. It looks at the sender, subject or recipient, and for the recipient the To and Cc fields count. The interface creates missing folders. If a mail program does not show a new folder, subscribe to it there. If somebody deletes the folder later, the mail stays in the inbox. What maddy itself recognises as spam always goes to the spam folder. Filters only affect the mailbox, forwarding happens before.

**Second factor.** It only protects this web interface. Mail programs cannot ask for a code, so the mailbox password or an app password is still enough there. If the phone and the recovery codes are lost, an admin switches the second factor off under **Mailboxes**.

**History.** It only shows mail from and to the own addresses, without IP addresses and without other recipients. Somebody who gets an address that belonged to someone else before does not see the old entries.

### Switching receiving and sending

There are switches for the whole server, per domain and per mailbox.

| Level | Receiving off | Sending off |
|---|---|---|
| Whole server | temporary refusal (451), other servers try again | temporary refusal (451) |
| Domain or mailbox | final refusal (550), the sender gets an error message | final refusal (550) |

- maddy picks up the change within 30 seconds. It is not restarted, and connections stay open.
- "Sending off" keeps mailboxes from submitting mail. Mail that is already in the queue and forwarded mail still go out. Delete it under **Queue** if necessary.
- If sending is off for a mailbox, all aliases that point to it are blocked as sender too. With a shared alias, nobody can use that sender address then.
- If receiving is off for a mailbox, the other targets of a shared alias still get their mail.

### Aliases and forwarding

An alias can have many targets, also on other servers. If a mailbox should keep a copy, add its own address as a target. Mailboxes that receive mail through an alias may also send with this address, for example as `info@example.org`. To do so, add it as another identity in the mail program. If you do not want this, switch off **Targets may send with this address** in the alias. Entries in `/etc/maddy/aliases` stay valid and are only shown.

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

### MTA-STS

With MTA-STS you tell other mail servers to deliver only encrypted and only to your server. For this, they must be able to fetch a small text file from `https://mta-sts.example.org/.well-known/mta-sts.txt`. The interface serves this file itself on port 443 and gets the certificate for it from Let's Encrypt.

1. Open **MTA-STS**, choose the domain and click **Publish**. The suggestion is fine to start with.
2. A superadmin accepts the terms of Let's Encrypt once and opens port 443 with the buttons on the page. If your hosting provider has its own firewall, open port 443 there too.
3. Create the CNAME. It points to your mail server and never has to change again:

   ```text
   mta-sts.example.org.   CNAME   mail.example.org.
   ```

4. Click **Check now**. The interface asks the name servers of your domain directly, so a new record shows immediately. The certificate then arrives by itself and is renewed in time.
5. Finally, create the TXT record that the page shows. Your `id` will be a different one:

   ```text
   _mta-sts.example.org.   TXT   "v=STSv1; id=20261228195909"
   ```

6. Stay in the mode `testing` for one or two weeks. Then switch to `enforce` and to a validity of at least one week.

- **After every change to the file**, the TXT record gets a new `id`. Update it in the DNS, otherwise other servers do not notice the change. The page and the DNS check report an outdated `id`.
- **Before `enforce`**, the interface checks that your mail server and all MX records of the domain are in the file and that the certificate of maddy is publicly trusted. Otherwise, mail from servers that follow MTA-STS would stop arriving.
- **Reports:** in the mode `testing`, you only hear about problems if the TLS-RPT record is set as well. The page shows it as the last item.
- **Switching it off:** save the mode `none`, change the `id` in the DNS, and remove everything only after the old validity has passed.
- **Port 443 is already in use:** see [Behind nginx or Caddy](#behind-nginx-or-caddy).

Port 443 only serves this one file, not the interface. Without a published policy, the port stays closed.

### Firewall

The page manages `ufw`. When you switch it on, the ports of SSH and the interface stay open. The last rule that keeps one of these ports open cannot be deleted.

### Backups

A backup contains configuration, access data, aliases, DKIM keys, the data of the interface and, if you like, all mail. It is stored in `/var/backups/maddy-xzitgui/`. Download it as well, because a disk failure would destroy it too.

- Automatic backups start after 02:30.
- When you restore, the previous state is kept in `/var/lib/maddy/before-restore-…` and `/etc/maddy/.before-restore-…`. Delete these folders once everything works.
- A failed restore is undone.

Backups contain password hashes and private keys.

### Admins, roles and second factor

| | Admin | Superadmin |
|---|---|---|
| Mailboxes, aliases, domains, switches, statistics, DNS, MTA-STS, queue, log, restarting maddy | yes | yes |
| Admin accounts, firewall, backups, settings, change log | no | yes |

Every admin can set up an authenticator app, codes by email or both. For codes by email, a superadmin first has to set up mail delivery under **Settings, Login codes**. **Set up automatically** is the easiest way. Use an address for the codes that is not hosted on this server. Mailbox owners set up their second factor in their own area, with an authenticator app only.

## Behind nginx or Caddy

Templates: `deploy/nginx.conf.example` and `deploy/Caddyfile.example`. Under **Settings, Access**, enter:

- Only reachable at this address: `127.0.0.1`
- Encryption: Off, a proxy encrypts
- Trusted proxies: `127.0.0.1, ::1`

The proxy has to pass on the `Host` header, otherwise the interface refuses changes.

**MTA-STS with nginx or Caddy:** if the other web server uses port 443, choose "Another web server on this server" under **MTA-STS, Delivery**. The page shows the matching section for both programs with your domain. In this case, the other web server gets the certificate for `mta-sts.example.org`. Caddy does that by itself. For nginx with certbot: `sudo certbot certonly --nginx -d mta-sts.example.org`. You still edit the file in the interface.

## Changing the look and minifying

Bootstrap is in `web/vendor/bootstrap/`, unmodified. All changes are in `web/css/custom.css`, with the colours as CSS variables at the top. Icons and fonts are local as well.

- **Small changes:** under **Settings, Interface, Custom CSS**. They survive updates and are minified automatically. Example for a different main colour: `:root { --x-key: #7a1f5c; --x-key-hover: #5e1747; }`
- **Editing files:** in `/opt/maddy-xzitgui/web/`. Switch off **Deliver minified files** first to see changes directly, and click **Minify again** at the end. An update overwrites these files.
- **More files:** add them to `web/assets.json`. The order there is the loading order.
- **Texts and languages:** all texts are in `web/js/i18n.js`.

## Command line

```text
sudo maddy-xzitgui admin list
sudo maddy-xzitgui admin create NAME --role admin --email ADDRESS
sudo maddy-xzitgui admin passwd NAME        set a new password
sudo maddy-xzitgui admin reset-2fa NAME     switch off the second factor
sudo maddy-xzitgui admin enable NAME        unlock a disabled account
sudo maddy-xzitgui admin delete NAME
sudo maddy-xzitgui integrate                insert the lines into maddy.conf
sudo maddy-xzitgui minify                   minify CSS and JavaScript again
sudo maddy-xzitgui backup [--no-mail]
sudo maddy-xzitgui restore FILE [--with-gui]
```

**Locked out?** `admin passwd` sets a new password, `admin reset-2fa` removes the second factor.

## Update and removal

**Update with a ZIP file:** unpack the new ZIP file and run `sudo bash install.sh`.

**Update with git:** if the project is in a git repository that you cloned on the server, `sudo bash update.sh` is enough. The script fetches the new state with `git pull` and starts `install.sh`. You can also run both yourself. You do not need `build.sh` for this, the finished programs are in `bin/`.

In both cases, accounts, settings and statistics are kept, and the script asks nothing about the interface. At the end it names the existing admin accounts. If new functions need lines in `maddy.conf`, the script inserts them and maddy restarts briefly. Do not uninstall anything first.

**Moving from `xzit-maddy-gui`:** this was the name of the first version. `install.sh` recognises it, saves its data to `/var/backups/xzit-maddy-gui-DATE.tar.gz` and stops it. It then takes over admin accounts with password and second factor, settings, statistics, backups, aliases and switches, and converts `maddy.conf`. The old version is only removed once the new one is running. Mailbox passwords are stored by maddy itself and are not touched. If both versions have an admin account with the same name, the one used last counts.

**Removal:** `sudo /opt/maddy-xzitgui/bin/uninstall.sh`, with `--purge` also accounts and settings. maddy, mailboxes, aliases and backups stay. The lines in `maddy.conf` do no harm: aliases and forwarding keep working, filters do not, so all mail goes to the inbox. To remove them, copy the matching version from `/etc/maddy/xzitgui/conf-history/` back and restart maddy.

## Troubleshooting

| Problem | Solution |
|---|---|
| Page cannot be reached | `systemctl status maddy-xzitgui`, then open the port in the firewall of your hosting provider |
| "The helper service is not running" | `systemctl restart maddy-xzitgui-helper`, reason in `journalctl -u maddy-xzitgui-helper` |
| "maddy refused the new configuration" | The message names the reason, often a missing certificate. Check with `sudo -u maddy maddy verify-config` |
| "maddy.conf differs from the usual layout" | **Settings, Mail server** shows the sections to insert by hand |
| "maddy is still running with the old version" | `maddy.conf` was changed after the start. Press **Restart** in the overview. `systemctl reload maddy` is not enough: maddy up to 0.9.8 only reacts to the first reload after a start |
| The old interface still appears after an update | Another program uses the port, for example a second, renamed installation. `sudo ss -ltnp 'sport = :8088'` names it, `sudo systemctl disable --now NAME` switches its service off. Then run `sudo systemctl restart maddy-xzitgui`. `install.sh` checks this itself at the end |
| A feature from this manual is missing | Below the version number at the bottom left you find when the interface was **built**, on the command line `maddy-xzitgui version` shows it. If this is older than your ZIP, the update was not installed |
| Statistics stay empty | maddy has to log to stderr or syslog, which is the default. Look for a `log` line in `maddy.conf` |
| Mail does not go out | **Queue** shows the reason. With timeouts, the provider usually blocks port 25 |
| Mail programs get no answer on port 465, or the log says `DATA error … i/o timeout` | See [Large packets do not arrive](#large-packets-do-not-arrive) |
| MTA-STS: the certificate does not arrive | Test from another computer: `curl -vk --max-time 10 https://mta-sts.example.org`. A timeout means that port 443 is blocked, usually in the firewall of the hosting provider. If only the encryption hangs, see [Large packets do not arrive](#large-packets-do-not-arrive) |
| "Too many failed attempts" | Wait 15 minutes or run `sudo systemctl restart maddy-xzitgui` |

### Large packets do not arrive

Some providers route traffic through a DDoS protection that silently drops packets of full size. Signing in and short commands work, but incoming mail gets stuck, and newer programs get no answer on ports 465 and 993.

Test from another computer:

```bash
curl -v --max-time 10 smtps://mail.example.org:465
curl -v --max-time 10 --curves X25519 smtps://mail.example.org:465
```

Check receiving on port 25 separately, preferably from the server whose mail gets stuck. The command sends a small and a large packet, but no mail:

```bash
for n in 10 3000; do timeout 25 bash -c '
exec 3<>/dev/tcp/mail.example.org/25 && read -t 10 -u 3 x && printf "NOOP %0'$n'd\r\n" 0 >&3 && read -t 10 -u 3 x &&
echo "'$n' characters: answer ${x:0:3}"' || echo "$n characters: NO answer"; done
```

- **Only the second curl command shows a line with `220`, or only 10 characters get an answer:** large packets are lost. The following block makes them smaller for good. Run it on the mail server and report the problem to your provider.
- **Both curl commands hang after "Client hello":** the firewall of the provider filters the port. It must not be entered there as "SSH" or another service.

```bash
DEV=$(ip -o route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p')
printf '[Unit]\nDescription=MTU 1400\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/sbin/ip link set dev %s mtu 1400\n\n[Install]\nWantedBy=multi-user.target\n' "$DEV" | sudo tee /etc/systemd/system/mtu-1400.service
sudo systemctl enable --now mtu-1400.service
```

To undo it, run `sudo systemctl disable mtu-1400.service` and reboot the server.

## Architecture and security

```text
Browser ── HTTPS 8088 ──> maddy-xzitgui (user maddygui, no root rights)
                              │ unix socket, only for maddygui
                              v
                          maddy-xzitgui-helper (root, fixed list of actions)
                              │
                              v
                          maddy, systemctl, ufw, sqlite3
```

- Admin passwords: PBKDF2-SHA-256 with 600,000 rounds. maddy itself stores mailbox passwords with bcrypt. App passwords are random (90 bits) and also only stored as bcrypt hashes.
- Sessions: cookie with `HttpOnly`, `Secure` and `SameSite=Strict`, plus CSRF protection and a strict Content Security Policy
- Sign-in: blocked for 15 minutes after 5 failures per account and IP address, or 20 per IP address
- Somebody who takes over the web interface completely can manage mail and read backups, but cannot run arbitrary commands as root. Open the port only for the addresses that need it, for example with a firewall rule "only from this IP".

| Path | Content |
|---|---|
| `/opt/maddy-xzitgui/` | program and web files |
| `/etc/maddy-xzitgui/web/config.json` | settings of the interface |
| `/etc/maddy-xzitgui/helper.json` | paths for the helper, root only |
| `/var/lib/maddy-xzitgui/` | admin accounts, second factors of mailboxes, statistics, change log, MTA-STS policies and their certificates |
| `/etc/maddy/xzitgui/` | aliases, switches, app passwords, filters, earlier versions of `maddy.conf` |
| `/var/backups/maddy-xzitgui/` | backups |

**Building it yourself:** with Go 1.25 or newer, `./build.sh` creates both program files. No other packages are needed.

## Known limits

- Installation, integration into `maddy.conf` and startup have worked on a real Ubuntu server with maddy 0.9.8. Signing in with app passwords, the filters and the check of the sender address were tested with the original code of maddy 0.9.8. So far, the other functions have only been tested on a test bench with the configuration parser, database schema and log format of maddy 0.9.8. Make a backup before larger changes.
- App passwords require that the mailbox passwords are stored in `auth.pass_table`, which is the default of maddy. They are not available with PAM or LDAP.
- Mailbox owners can only sign in if maddy stores the passwords in SQLite and with bcrypt. Both are the default of maddy. **Require a second factor for all admins** does not apply to them.
- There is no out-of-office reply, because maddy cannot send automatic answers.
- Short entries without a domain in `/etc/maddy/aliases` (`sales: anna`) only count for incoming mail. Forwarding that Anna sets up herself does not affect them. Create the alias in the interface for that.
- New and deleted domains, new DKIM keys, the integration into `maddy.conf` and "Try again" in the queue restart maddy. Open connections are dropped, and mail programs reconnect by themselves.
- Backups and mailbox sizes only work with SQLite, not with PostgreSQL.
- The interface converts international domain names to the form `xn--…` after you enter them. Both spellings work for signing in, in the interface and in mail programs. maddy does not find mailboxes that an older version created in such a domain. Set a new password for them and they work. During the installation (`--domain`), enter them in that form yourself.
- If a blocked mailbox is part of an alias list maintained by hand, only its copy is dropped.

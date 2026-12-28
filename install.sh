#!/bin/bash
# Installs or updates maddy xzitgui on Ubuntu. See --help.
set -euo pipefail

src=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
app=/opt/maddy-xzitgui
etc=/etc/maddy-xzitgui
data=/var/lib/maddy-xzitgui
port='' admin='' admin_email='' with_maddy=ask host='' domain='' cert_email='' version=latest archive='' yes=0 integrate=1

case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in de*) de=1 ;; *) de=0 ;; esac
t() { if [ "$de" = 1 ]; then printf '%s' "$1"; else printf '%s' "$2"; fi; }
say() { printf '\n\033[1m%s\033[0m\n' "$(t "$1" "$2")"; }
info() { printf '  %s\n' "$(t "$1" "$2")"; }
die() { printf '\n%s\n' "$(t "$1" "$2")" >&2; exit 1; }

usage() {
  cat <<U
maddy xzitgui - web interface for the maddy mail server

  sudo ./install.sh [options]

Running the script again updates an existing installation and keeps all data.

Options:
  --port PORT              port of the web interface (default 8088)
  --admin NAME             name of the first superadmin (default admin)
  --admin-email ADDRESS    e-mail address of the first superadmin
  --with-maddy             install maddy if it is missing, without asking
  --no-maddy               never install maddy
  --hostname NAME          host name of the mail server, e.g. mail.example.org
  --domain NAME            first mail domain, e.g. example.org
  --cert-email ADDRESS     request a Let's Encrypt certificate with this contact
  --maddy-version X.Y.Z    maddy release to install (default: latest)
  --maddy-archive FILE     use a downloaded maddy-*-linux-musl.tar.zst
  --no-integrate           do not touch an existing maddy.conf
  --yes                    ask nothing, use defaults
U
}

while [ $# -gt 0 ]; do
  case "$1" in
    --port) port=$2; shift ;;
    --admin) admin=$2; shift ;;
    --admin-email) admin_email=$2; shift ;;
    --with-maddy) with_maddy=yes ;;
    --no-maddy) with_maddy=no ;;
    --hostname) host=$2; shift ;;
    --domain) domain=$2; shift ;;
    --cert-email) cert_email=$2; shift ;;
    --maddy-version) version=${2#v}; shift ;;
    --maddy-archive) archive=$(realpath "$2"); shift ;;
    --no-integrate) integrate=0 ;;
    --yes|-y) yes=1 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done

# ask VARIABLE "Frage" "question" default
ask() {
  local answer=''
  if [ "$yes" = 0 ] && [ -t 0 ]; then
    read -r -p "  $(t "$2" "$3")${4:+ [$4]}: " answer
  fi
  printf -v "$1" '%s' "${answer:-$4}"
}
is_name() { [[ $1 =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]*[a-z][a-z0-9-]*$ ]]; }

[ "$(id -u)" = 0 ] || die "Bitte mit sudo starten: sudo ./install.sh" "Please run with sudo: sudo ./install.sh"
# shellcheck disable=SC1091
. /etc/os-release
[ "${ID:-}" = ubuntu ] || info "Achtung: Getestet ist nur Ubuntu, hier läuft ${PRETTY_NAME:-etwas anderes}." "Note: only Ubuntu is tested, this is ${PRETTY_NAME:-something else}."
case "$(uname -m)" in
  x86_64) arch=amd64 march=x86_64 ;;
  aarch64) arch=arm64 march=aarch64 ;;
  *) die "Diese Prozessorarchitektur wird nicht unterstützt: $(uname -m)" "Unsupported architecture: $(uname -m)" ;;
esac
bin=$src/bin/maddy-xzitgui-linux-$arch
[ -f "$bin" ] || die "Programmdatei fehlt: $bin. Mit ./build.sh lässt sie sich selbst bauen." "Missing program file: $bin. You can build it with ./build.sh."

# Settings or accounts of an earlier installation make this an update, also
# after an uninstall that kept them. An update asks nothing about the interface.
update=0
if [ -s "$etc/web/config.json" ] || [ -s "$data/admins.json" ]; then update=1; fi

# The first release was called xzit-maddy-gui. Both use the same port, so it is
# replaced: accounts, settings, aliases and switches move over, then it goes.
first=xzit-maddy-gui
old_install=0
for p in /etc/systemd/system/$first.service /opt/$first /etc/$first /var/lib/$first /etc/maddy/$first; do
  [ ! -e "$p" ] || old_install=1
done
if [ "$old_install" = 1 ] && { [ -s /etc/$first/web/config.json ] || [ -s /var/lib/$first/admins.json ]; }; then update=1; fi

say "1. Pakete installieren" "1. Installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq sqlite3 ufw ca-certificates curl jq zstd openssl >/dev/null
info "sqlite3, ufw, curl, jq, zstd, openssl" "sqlite3, ufw, curl, jq, zstd, openssl"

# --- maddy ---

install_maddy() {
  local tmp url sum name got
  tmp=$(mktemp -d)
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" RETURN
  if [ -z "$archive" ]; then
    local api=https://api.github.com/repos/foxcpp/maddy/releases
    [ "$version" = latest ] && api+=/latest || api+=/tags/v$version
    curl -fsSL "$api" -o "$tmp/release.json" || die "Die maddy-Version $version ist auf GitHub nicht abrufbar." "Cannot fetch maddy version $version from GitHub."
    name=$(jq -r --arg a "$march" '[.assets[].name | select(test($a) and endswith(".tar.zst"))][0] // empty' "$tmp/release.json")
    [ -n "$name" ] || die "Für $march gibt es in dieser Version kein fertiges maddy. Lade es selbst herunter und nutze --maddy-archive." "This release has no maddy build for $march. Download one yourself and use --maddy-archive."
    url=$(jq -r --arg n "$name" '.assets[] | select(.name==$n) | .browser_download_url' "$tmp/release.json")
    sum=$(jq -r --arg n "$name" '.assets[] | select(.name==$n) | .digest // empty' "$tmp/release.json")
    info "Lade $name" "Downloading $name"
    curl -fsSL "$url" -o "$tmp/maddy.tar.zst"
    if [[ $sum == sha256:* ]]; then
      got=$(sha256sum "$tmp/maddy.tar.zst" | cut -d' ' -f1)
      [ "$got" = "${sum#sha256:}" ] || die "Prüfsumme von $name stimmt nicht." "Checksum of $name does not match."
      info "Prüfsumme stimmt" "Checksum is correct"
    fi
    archive=$tmp/maddy.tar.zst
  fi
  mkdir "$tmp/x"
  tar --zstd -xf "$archive" -C "$tmp/x" --no-same-owner
  local exe conf
  exe=$(find "$tmp/x" -type f -name maddy -perm -u+x | head -n1)
  conf=$(find "$tmp/x" -type f -name maddy.conf | head -n1)
  { [ -n "$exe" ] && [ -n "$conf" ]; } || die "Das Archiv enthält kein maddy." "The archive does not contain maddy."
  install -m 0755 "$exe" /usr/local/bin/maddy
  find "$tmp/x" -type f -name 'maddy*.service' -exec install -m 0644 -t /etc/systemd/system {} +
  id maddy >/dev/null 2>&1 || useradd -mrU -s /usr/sbin/nologin -d /var/lib/maddy -c "maddy mail server" maddy
  install -d -o maddy -g maddy -m 0750 /var/lib/maddy
  install -d -o root -g maddy -m 0750 /etc/maddy /etc/maddy/certs "/etc/maddy/certs/$host"
  if [ ! -f /etc/maddy/maddy.conf ]; then
    sed -e "s/^\\\$(hostname) = .*/\$(hostname) = $host/" -e "s/^\\\$(primary_domain) = .*/\$(primary_domain) = $domain/" "$conf" > /etc/maddy/maddy.conf
    chown root:maddy /etc/maddy/maddy.conf
    chmod 0640 /etc/maddy/maddy.conf
  fi
  if [ ! -f "/etc/maddy/certs/$host/fullchain.pem" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=$host" -addext "subjectAltName=DNS:$host" \
      -keyout "/etc/maddy/certs/$host/privkey.pem" -out "/etc/maddy/certs/$host/fullchain.pem" 2>/dev/null
    chown root:maddy "/etc/maddy/certs/$host/"*.pem
    chmod 0640 "/etc/maddy/certs/$host/"*.pem
  fi
  systemctl daemon-reload
}

say "2. maddy prüfen" "2. Checking maddy"
unit_get() { systemctl cat maddy.service 2>/dev/null | sed -n "s/^$1=//p" | tail -n1; }
exec_line=$(unit_get ExecStart || true)
maddy_bin=${exec_line%% *}
[ -x "${maddy_bin:-}" ] || maddy_bin=$(command -v maddy || true)
new_maddy=0
if [ -n "$maddy_bin" ]; then
  info "maddy gefunden: $maddy_bin ($("$maddy_bin" version 2>/dev/null | head -n1 | cut -d' ' -f1))" "Found maddy: $maddy_bin ($("$maddy_bin" version 2>/dev/null | head -n1 | cut -d' ' -f1))"
else
  if [ "$with_maddy" = ask ]; then
    [ "$yes" = 0 ] && [ -t 0 ] || die "maddy ist nicht installiert. Starte mit --with-maddy, um es mitzuinstallieren." "maddy is not installed. Use --with-maddy to install it as well."
    ask with_maddy "maddy ist nicht installiert. Jetzt mitinstallieren? (j/n)" "maddy is not installed. Install it now? (y/n)" "$(t j y)"
  fi
  case "$with_maddy" in yes|y|Y|j|J|ja) ;; *) die "Ohne maddy hat die Oberfläche nichts zu verwalten. Abgebrochen." "Without maddy there is nothing to manage. Aborted." ;; esac
  [ -n "$host" ] || ask host "Name des Mailservers" "Host name of the mail server" "$(hostname -f 2>/dev/null || hostname)"
  host=${host,,}
  is_name "$host" || die "Ungültiger Servername: $host. Erwartet wird etwas wie mail.example.org (Option --hostname)." "Invalid host name: $host. Expected something like mail.example.org (option --hostname)."
  [ -n "$domain" ] || ask domain "Maildomain" "Mail domain" "$([[ $host == *.*.* ]] && echo "${host#*.}" || echo "$host")"
  domain=${domain,,}
  is_name "$domain" || die "Ungültige Maildomain: $domain (Option --domain)" "Invalid mail domain: $domain (option --domain)"
  if [ -z "$cert_email" ]; then
    ask cert_email "E-Mail-Adresse für Let's Encrypt, damit stimmst du dessen Nutzungsbedingungen zu (leer = selbst signiertes Zertifikat)" "E-mail address for Let's Encrypt, which accepts its terms of service (empty = self-signed certificate)" ""
  fi
  install_maddy
  maddy_bin=/usr/local/bin/maddy
  new_maddy=1
  info "maddy installiert" "maddy installed"
fi
maddy_user=$(unit_get User || true)
maddy_user=${maddy_user:-maddy}
id "$maddy_user" >/dev/null 2>&1 || die "Der Benutzer $maddy_user existiert nicht. Läuft maddy in Docker? Das wird nicht unterstützt." "User $maddy_user does not exist. Does maddy run in Docker? That is not supported."
maddy_conf=/etc/maddy/maddy.conf
[[ $exec_line =~ --?config[=\ ]([^ ]+) ]] && maddy_conf=${BASH_REMATCH[1]}
[ -f "$maddy_conf" ] || die "Nicht gefunden: $maddy_conf" "Not found: $maddy_conf"

# --- web interface ---

say "3. Weboberfläche installieren" "3. Installing the web interface"
systemctl stop maddy-xzitgui.service maddy-xzitgui-helper.service 2>/dev/null || true
if [ "$old_install" = 1 ]; then
  info "Frühere Installation gefunden: $first. Sie wird übernommen und danach entfernt." "Found an earlier installation: $first. It is taken over and then removed."
  saved=/var/backups/$first-$(date +%Y%m%d-%H%M%S).tar.gz
  keep=()
  for p in "etc/$first" "var/lib/$first" "etc/maddy/$first" "${maddy_conf#/}" "$etc" "$data" "$(dirname "${maddy_conf#/}")/xzitgui" "etc/systemd/system/$first.service" "etc/systemd/system/$first-helper.service"; do
    [ ! -e "/${p#/}" ] || keep+=("${p#/}")
  done
  mkdir -p /var/backups
  (umask 077 && tar -C / --exclude=dist -czf "$saved" "${keep[@]}")
  info "Vorher gesichert: $saved" "Saved before: $saved"
  systemctl disable --now $first.service $first-helper.service >/dev/null 2>&1 || true
fi
id maddygui >/dev/null 2>&1 || useradd -rU -s /usr/sbin/nologin -d "$data" -c "maddy xzitgui" maddygui
# The user may come from the first release, with its folder as home.
[ "$(getent passwd maddygui | cut -d: -f6)" = "$data" ] || usermod -d "$data" maddygui || true
install -d -m 0755 "$app" "$app/bin" "$etc"
install -d -o maddygui -g maddygui -m 0700 "$etc/web" "$data"
old=$("$app/bin/maddy-xzitgui" version 2>/dev/null || true)
install -m 0755 "$bin" "$app/bin/maddy-xzitgui"
new=$("$app/bin/maddy-xzitgui" version)
if [ -n "$old" ]; then info "Neu: $new, vorher: $old" "New: $new, before: $old"; else info "Version $new" "Version $new"; fi
install -m 0755 "$src/deploy/get-certificate" "$src/uninstall.sh" "$app/bin/"
ln -sfn "$app/bin/maddy-xzitgui" /usr/local/bin/maddy-xzitgui
rm -rf "$app/web.new"
cp -r "$src/web" "$app/web.new"
chown -R root:root "$app/web.new"
chmod -R u=rwX,go=rX "$app/web.new"
rm -rf "$app/web.old"
[ -d "$app/web" ] && mv "$app/web" "$app/web.old"
mv "$app/web.new" "$app/web"
rm -rf "$app/web.old"
[ -f "$src/LICENSE" ] && install -m 0644 "$src/LICENSE" "$app/LICENSE"

if [ "$old_install" = 1 ]; then
  adopted=$("$app/bin/maddy-xzitgui" adopt 2>&1) || die "Die Konten der früheren Installation ließen sich nicht übernehmen: $adopted. Es wurde nichts gelöscht. Sie läuft wieder mit: sudo systemctl enable --now $first-helper $first" "The accounts of the earlier installation could not be taken over: $adopted. Nothing has been deleted. Start it again with: sudo systemctl enable --now $first-helper $first"
  while read -r how who; do
    case "$how" in
      old) info "Adminkonto $who: bisheriges Passwort übernommen" "Admin account $who: existing password taken over" ;;
      kept) info "Adminkonto $who: das zuletzt in maddy-xzitgui benutzte Passwort gilt weiter" "Admin account $who: the password last used in maddy-xzitgui stays valid" ;;
    esac
  done <<<"$adopted"
  # Its automatic and manual backups appear in the list of backups.
  if [ -d /var/backups/$first ]; then
    install -d -m 0700 /var/backups/maddy-xzitgui
    find /var/backups/$first -maxdepth 1 -type f -name 'maddy-*.tar.gz' -exec mv -n -t /var/backups/maddy-xzitgui {} +
  fi
fi

if [ ! -f "$etc/helper.json" ]; then
  jq -n --arg b "$maddy_bin" --arg c "$maddy_conf" --arg u "$maddy_user" --arg r "$(dirname "$maddy_conf")/xzitgui" \
    '{maddy_bin: $b, maddy_conf: $c, maddy_user: $u, rules_dir: $r}' > "$etc/helper.json"
  chmod 0600 "$etc/helper.json"
fi
if [ ! -s "$etc/web/config.json" ]; then
  if [ -z "$port" ] && [ "$update" = 0 ]; then ask port "Port der Weboberfläche" "Port of the web interface" 8088; fi
  port=${port:-8088}
  [[ $port =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die "Ungültiger Port: $port" "Invalid port: $port"
  jq -n --argjson p "$port" '{port: $p}' > "$etc/web/config.json"
elif [ -n "$port" ]; then
  jq --argjson p "$port" '.port = $p' "$etc/web/config.json" > "$etc/web/config.new"
  mv "$etc/web/config.new" "$etc/web/config.json"
fi
chown maddygui:maddygui "$etc/web/config.json"
chmod 0600 "$etc/web/config.json"
port=$(jq -r '.port // 8088' "$etc/web/config.json")

"$app/bin/maddy-xzitgui" minify
install -m 0644 "$src/deploy/maddy-xzitgui.service" "$src/deploy/maddy-xzitgui-helper.service" /etc/systemd/system/
# maddy logs a message about a missing alias file at every start.
if [ ! -e /etc/maddy/aliases ] && grep -q '/etc/maddy/aliases' "$maddy_conf"; then
  install -m 0640 -o root -g "$(id -gn "$maddy_user")" /dev/null /etc/maddy/aliases || true
fi
# maddy.service expects mode 755 for /etc/maddy and logs a warning at every
# start. The stricter mode is intended, so the unit is told about it.
if [ "$(stat -c %a /etc/maddy 2>/dev/null)" = 750 ] && [ "$(unit_get ConfigurationDirectory || true)" = maddy ] && [ -z "$(unit_get ConfigurationDirectoryMode || true)" ]; then
  mkdir -p /etc/systemd/system/maddy.service.d
  printf '[Service]\nConfigurationDirectoryMode=0750\n' > /etc/systemd/system/maddy.service.d/xzitgui.conf
fi
systemctl daemon-reload

say "4. Mit maddy verbinden" "4. Connecting to maddy"
if [ "$integrate" = 1 ]; then
  if [ "$new_maddy" = 1 ]; then
    systemctl enable --now maddy.service >/dev/null 2>&1 || true
  fi
  if out=$("$app/bin/maddy-xzitgui" integrate 2>&1); then
    case "$out" in
      *missing:*) info "maddy.conf erweitert, es fehlt noch: ${out##*missing: }" "maddy.conf extended, still missing: ${out##*missing: }"
        info "Diese Zeilen stehen unter Einstellungen, Mailserver." "You find these lines under Settings, Mail server." ;;
      *) info "maddy.conf enthält alles für Schalter, Aliase, App-Passwörter, Filter und Weiterleitungen" "maddy.conf contains everything for switches, aliases, app passwords, filters and forwarding" ;;
    esac
  else
    info "maddy.conf wurde nicht geändert: $out" "maddy.conf was not changed: $out"
    info "Das lässt sich später unter Einstellungen, Mailserver nachholen." "You can do this later under Settings, Mail server."
  fi
else
  info "Übersprungen (--no-integrate)" "Skipped (--no-integrate)"
fi
if [ "$new_maddy" = 1 ]; then
  systemctl restart maddy.service || info "maddy startet noch nicht. Grund: journalctl -u maddy" "maddy does not start yet. Reason: journalctl -u maddy"
  if [ -n "$cert_email" ]; then
    apt-get install -y -qq certbot >/dev/null
    if "$app/bin/get-certificate" "$host" "$cert_email"; then
      info "Let's-Encrypt-Zertifikat eingerichtet" "Let's Encrypt certificate installed"
    else
      info "Kein Zertifikat erhalten. Meist zeigt $host im DNS noch nicht auf diesen Server. Später nachholen mit:" "No certificate. Usually $host does not point to this server in DNS yet. Try again later with:"
      info "sudo $app/bin/get-certificate $host $cert_email" "sudo $app/bin/get-certificate $host $cert_email"
    fi
  fi
fi

# maddy ignores every reload after the first one, so changes may still be pending.
started=$(date -d "$(LC_ALL=C TZ=UTC systemctl show maddy.service --property=ActiveEnterTimestamp --value 2>/dev/null)" +%s 2>/dev/null || echo 0)
if systemctl is-active --quiet maddy.service && [ "$started" -gt 0 ] && [ "$(stat -c %Y "$maddy_conf")" -gt $((started + 2)) ]; then
  if systemctl restart maddy.service; then
    info "maddy neu gestartet, weil maddy.conf neuer war als der laufende Dienst" "Restarted maddy, because maddy.conf was newer than the running service"
  else
    info "maddy startet nicht. Grund: journalctl -u maddy" "maddy does not start. Reason: journalctl -u maddy"
  fi
fi

if [ "$update" = 1 ]; then say "5. Oberfläche starten" "5. Starting the interface"; else say "5. Adminkonto und Start" "5. Admin account and start"; fi
password=''
# The program knows where the accounts are. The first line is the heading.
if ! list=$("$app/bin/maddy-xzitgui" admin list 2>&1); then
  info "Die Adminkonten lassen sich nicht lesen: $list" "The admin accounts cannot be read: $list"
elif accounts=$(sed 1d <<<"$list" | awk 'NF { printf "%s%s", sep, $1; sep = ", " }') && [ -n "$accounts" ]; then
  info "Vorhandene Adminkonten: $accounts" "Existing admin accounts: $accounts"
else
  if [ "$update" = 1 ]; then
    info "Es gibt kein Adminkonto mehr. Ein neues wird angelegt." "There is no admin account left. Creating a new one."
  elif [ -z "$admin" ]; then
    ask admin "Name des ersten Superadmins" "Name of the first superadmin" admin
  fi
  admin=${admin:-admin}
  out=$(printf '\n' | "$app/bin/maddy-xzitgui" admin create "$admin" --email "$admin_email" 2>/dev/null) || die "Adminkonto konnte nicht angelegt werden." "Could not create the admin account."
  password=$(sed -n 's/^Password: //p' <<<"$out")
fi
if ufw status | grep -q '^Status: active' && [ "$(jq -r '.listen // ""' "$etc/web/config.json")" != 127.0.0.1 ]; then
  ufw allow "$port/tcp" comment 'maddy xzitgui' >/dev/null
  info "ufw: Port $port geöffnet" "ufw: opened port $port"
fi
systemctl enable maddy-xzitgui-helper.service maddy-xzitgui.service >/dev/null 2>&1
systemctl restart maddy-xzitgui-helper.service maddy-xzitgui.service

# systemd reports a start as successful even if the program ends right away,
# for example because another one uses the port. The browser would then keep
# showing that one, so look who really answers.
exe=$(realpath "$app/bin/maddy-xzitgui") ours=0 other=''
if command -v ss >/dev/null; then
  for _ in $(seq 20); do
    other=''
    for pid in $(ss -Hltnp "sport = :$port" 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
      if [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$exe" ]; then ours=1; else other=$pid; fi
    done
    [ "$ours" = 0 ] || break
    sleep 0.5
  done
else
  ours=1
fi

# Only now, with the new interface running, the first release goes away.
if [ "$old_install" = 1 ] && [ "$ours" = 1 ]; then
  rm -f /etc/systemd/system/$first.service /etc/systemd/system/$first-helper.service /usr/local/bin/$first
  rm -rf "/opt/${first:?}" "/etc/${first:?}" "/var/lib/${first:?}"
  rmdir /var/backups/$first 2>/dev/null || true
  systemctl daemon-reload
  systemctl reset-failed $first.service $first-helper.service >/dev/null 2>&1 || true
  if grep -q "/$first/" "$maddy_conf"; then
    info "/etc/maddy/$first bleibt, weil maddy.conf noch darauf verweist. Schalter und Aliase wirken erst nach dem Einfügen unter Einstellungen, Mailserver." "/etc/maddy/$first stays, because maddy.conf still refers to it. Switches and aliases take effect after you insert the lines under Settings, Mail server."
  else
    rm -rf "/etc/maddy/$first"
    info "Frühere Installation entfernt. Die Sicherung $saved kannst du löschen, wenn alles funktioniert." "Removed the earlier installation. You can delete the saved copy $saved once everything works."
  fi
fi

name=$("$maddy_bin" version >/dev/null 2>&1 && sed -n 's/^\$(hostname) = *//p' "$maddy_conf" | head -n1)
if [ "$ours" = 1 ]; then say "Fertig." "Done."; else say "Installiert, aber die Oberfläche läuft nicht." "Installed, but the interface is not running."; fi
info "Adresse:   https://${name:-$(hostname -f)}:$port" "Address:   https://${name:-$(hostname -f)}:$port"
if [ -n "$password" ]; then
  info "Name:      $admin" "Name:      $admin"
  info "Passwort:  $password  (wird bei der ersten Anmeldung geändert)" "Password:  $password  (has to be changed at the first sign-in)"
elif [ -n "${accounts:-}" ]; then
  info "Alle Konten und Einstellungen sind erhalten geblieben." "All accounts and settings have been kept."
fi
info "Bei einem selbst signierten Zertifikat warnt der Browser beim ersten Aufruf." "With a self-signed certificate, the browser shows a warning at first."

if [ "$ours" = 0 ] && [ -n "$other" ]; then
  prog=$(readlink "/proc/$other/exe" 2>/dev/null || echo "?")
  unit=$(sed -n 's#.*/\([^/]*\.service\).*#\1#p' "/proc/$other/cgroup" 2>/dev/null | head -n1)
  say "Port $port gehört einem anderen Programm" "Another program uses port $port"
  info "Im Browser erscheint deshalb weiter dessen Seite: $prog (Prozess $other${unit:+, Dienst $unit})" "The browser therefore keeps showing its page: $prog (process $other${unit:+, service $unit})"
  if [ -n "$unit" ]; then
    info "Wird es nicht mehr gebraucht, schalte es ab und starte die neue Oberfläche:" "If you do not need it any more, switch it off and start the new interface:"
    info "sudo systemctl disable --now $unit" "sudo systemctl disable --now $unit"
    info "sudo systemctl restart maddy-xzitgui" "sudo systemctl restart maddy-xzitgui"
  fi
  info "Oder nimm einen anderen Port: sudo ./install.sh --port 8089" "Or choose another port: sudo ./install.sh --port 8089"
  exit 1
elif [ "$ours" = 0 ]; then
  [ "$old_install" = 0 ] || info "Die frühere Installation ist angehalten, aber noch vorhanden." "The earlier installation is stopped, but still there."
  info "Den Grund zeigt: journalctl -u maddy-xzitgui -n 20 --no-pager" "The reason is shown by: journalctl -u maddy-xzitgui -n 20 --no-pager"
  exit 1
fi

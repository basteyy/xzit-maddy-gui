#!/bin/bash
# Removes maddy xzitgui. maddy itself, mailboxes and aliases stay.
#   sudo ./uninstall.sh            keeps accounts, settings and backups
#   sudo ./uninstall.sh --purge    also deletes accounts, settings and statistics
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Please run with sudo." >&2; exit 1; }
purge=0
case "${1:-}" in --purge) purge=1 ;; '') ;; *) sed -n '2,4p' "$0"; exit 2 ;; esac

systemctl disable --now maddy-xzitgui.service maddy-xzitgui-helper.service 2>/dev/null || true
rm -f /etc/systemd/system/maddy-xzitgui.service /etc/systemd/system/maddy-xzitgui-helper.service /usr/local/bin/maddy-xzitgui /etc/systemd/system/maddy.service.d/xzitgui.conf
rmdir /etc/systemd/system/maddy.service.d 2>/dev/null || true
systemctl daemon-reload
rm -rf /opt/maddy-xzitgui
if [ "$purge" = 1 ]; then
  rm -rf /etc/maddy-xzitgui /var/lib/maddy-xzitgui
  userdel maddygui 2>/dev/null || true
fi

cat <<'T'
maddy xzitgui has been removed.

Still there on purpose:
  /etc/maddy/xzitgui               aliases, switches and app passwords, still used by maddy.conf
  /etc/maddy/xzitgui/conf-history  older versions of maddy.conf
  /var/backups/maddy-xzitgui       backups
T

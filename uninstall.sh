#!/bin/bash
# Removes xzit maddy gui. maddy itself, mailboxes and aliases stay.
#   sudo ./uninstall.sh            keeps accounts, settings and backups
#   sudo ./uninstall.sh --purge    also deletes accounts, settings and statistics
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Please run with sudo." >&2; exit 1; }
purge=0
case "${1:-}" in --purge) purge=1 ;; '') ;; *) sed -n '2,4p' "$0"; exit 2 ;; esac

systemctl disable --now xzit-maddy-gui.service xzit-maddy-gui-helper.service 2>/dev/null || true
rm -f /etc/systemd/system/xzit-maddy-gui.service /etc/systemd/system/xzit-maddy-gui-helper.service /usr/local/bin/xzit-maddy-gui
systemctl daemon-reload
rm -rf /opt/xzit-maddy-gui
if [ "$purge" = 1 ]; then
  rm -rf /etc/xzit-maddy-gui /var/lib/xzit-maddy-gui
  userdel maddygui 2>/dev/null || true
fi

cat <<'T'
xzit maddy gui has been removed.

Still there on purpose:
  /etc/maddy/xzit-maddy-gui               aliases and switches, still used by maddy.conf
  /etc/maddy/xzit-maddy-gui/conf-history  older versions of maddy.conf
  /var/backups/xzit-maddy-gui             backups
T

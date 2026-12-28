#!/bin/bash
# Fetches the newest version with git and installs it.
#   sudo bash update.sh [options of install.sh]
set -euo pipefail

# In a function, because git replaces this file while it runs.
main() {
  cd "$(dirname "${BASH_SOURCE[0]}")"
  [ "$(id -u)" = 0 ] || { echo "Please run with sudo: sudo bash update.sh" >&2; exit 1; }
  if ! command -v git >/dev/null || [ ! -e .git ]; then
    echo "This folder is not a git clone. Unpack the new ZIP file and run: sudo bash install.sh" >&2
    exit 1
  fi
  # git refuses to work in a folder of another user, so act as its owner.
  local owner before after
  owner=$(stat -c %U .git)
  g() { if [ "$owner" = root ]; then git "$@"; else runuser -u "$owner" -- git "$@"; fi; }
  before=$(g rev-parse --short HEAD)
  if ! g pull --ff-only; then
    echo "git pull failed, nothing has been installed. Files changed here are listed by: git status" >&2
    exit 1
  fi
  after=$(g rev-parse --short HEAD)
  if [ "$before" = "$after" ]; then echo "Already up to date ($after), installing again."; else echo "Updated $before -> $after"; fi
  exec bash ./install.sh "$@"
}
main "$@"
exit

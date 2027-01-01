#!/usr/bin/env bash
# Provisions a throwaway cockpit-ws for the e2e test suite.
#
# Used by .github/workflows/ci.yml; run it inside an Ubuntu VM or
# container to reproduce the CI environment locally (then run pytest with
# COCKPIT_URL / COCKPIT_USER / COCKPIT_PASSWORD / COCKPIT_TLS_INSECURE=1).
#
# The login user is the runner's own `runner` account, not a fresh one:
# cockpit-session derives HOME from /etc/passwd and the systemd user manager
# it starts inherits HOME from the machine's manager environment, which on
# hosted runners is /home/runner. A brand-new user's session therefore tries
# to read /home/runner/.config/cockpit/static.override.json, gets EACCES,
# the bridge crashes at startup and every login answers HTTP 500. Reusing
# `runner` keeps the two views of HOME identical.
set -euxo pipefail

sudo apt-get update -q
sudo apt-get install -qy cockpit-ws cockpit-bridge

# Password for the runner account (throwaway: the VM is destroyed after the
# job). No sudo needed — every tool works as an ordinary user and superuser
# escalation is not exercised here.
echo 'runner:ci-password' | sudo chpasswd

sudo systemctl enable --now cockpit.socket

# What actually got installed, for the job log.
dpkg-query -W cockpit-ws cockpit-bridge

# cockpit-ws generates a self-signed cert on first start; wait for the
# listener to answer. An unauthenticated /cockpit/login is a 401, which is
# still a live HTTP response — so no curl -f here.
for _ in $(seq 1 30); do
  if curl -ks -o /dev/null https://127.0.0.1:9090/cockpit/login; then
    echo "cockpit-ws is up"
    break
  fi
  sleep 1
done

# A valid login must answer 200 before pytest gets involved; anything else
# (typically 500, "Internal error in login process") means the bridge crashed
# during the handshake and the journal tail says why.
code=$(curl -ks -o /dev/null -w '%{http_code}' \
  -u runner:ci-password https://127.0.0.1:9090/cockpit/login || true)
echo "login check: HTTP ${code}"
if [ "${code}" != "200" ]; then
  echo "valid credentials did not log in; dumping journal" >&2
  sudo journalctl -n 300 --no-pager >&2 || true
  exit 1
fi

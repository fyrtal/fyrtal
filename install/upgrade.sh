#!/usr/bin/env bash
# Upgrades whatever Fyrtal programs this machine runs to the ones in this release.
#
# Upgrade the control plane first, then the hosts one at a time.
#
# On a host, pods keep running: the agent is restarted without its supervisors,
# and a supervisor is replaced only when its pod is, at the next deploy. The edge
# is restarted, which closes the public connections open at that moment.
source "$(dirname "$0")/common.sh"
need_root

has() { [ -f "$unit_dir/$1.service" ]; }
has fyrtal-control || has fyrtal-agent || die "no Fyrtal unit found on this machine; install with control.sh or host.sh"

if has fyrtal-control; then
  control_bin="fyrtal-control"
  grep -q 'fyrtal-cloud' "$unit_dir/fyrtal-control.service" 2>/dev/null && control_bin="fyrtal-cloud"
  say "upgrading the control plane ($control_bin)"
  install_binary "$control_bin"
  [ -d "$here/bin/cli" ] && cp -f "$here"/bin/cli/* /usr/local/share/fyrtal/cli/
  systemctl restart fyrtal-control
  listen="$(grep '^FYRTAL_LISTEN=' "$etc_dir/control.env" 2>/dev/null | cut -d= -f2- || true)"
  listen="${listen:-127.0.0.1:7000}"
  listen="${listen/#0.0.0.0:/127.0.0.1:}"
  listen="${listen/#\[::\]:/[::1]:}"
  wait_for "the control plane did not come back" 60 curl -sf -m 3 "http://$listen/healthz"
fi

if has fyrtal-agent; then
  say "upgrading the agent; pods keep running"
  install_binary fyrtal-agent
  install_binary fyrtal-supervisor
  install_binary fyrtal-dbtool
  systemctl restart fyrtal-agent
  # Up, and still up a few seconds later: an agent that cannot start exits at once.
  sleep 5
  systemctl is-active fyrtal-agent >/dev/null || die "the agent did not stay up; see: journalctl -u fyrtal-agent -t fyrtal-agent -n 50"
fi

if has fyrtal-edge; then
  say "upgrading the edge"
  install_binary fyrtal-edge
  systemctl restart fyrtal-edge
  wait_for "the edge did not come back" 20 systemctl is-active fyrtal-edge
fi

say "done"

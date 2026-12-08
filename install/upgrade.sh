#!/usr/bin/env bash
# Upgrades whatever Fyrtal programs this machine runs to the ones in this release.
#
# Upgrade the control plane first, then the hosts one at a time.
#
# On a host, pods keep running: the agent is restarted without its supervisors,
# and a supervisor is replaced only when its pod is, at the next deploy. The edge
# performs a zero-downtime reload (SIGUSR2): the new binary binds SO_REUSEPORT
# sockets, takes over MAINPID, and the old process drains open connections cleanly.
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
  # Check BEFORE replacing the binary whether the currently running binary
  # supports SIGUSR2 zero-downtime reload (an older binary would exit on SIGUSR2).
  old_pid="$(systemctl show -p MainPID --value fyrtal-edge 2>/dev/null || echo 0)"
  can_reload=0
  if systemctl is-active --quiet fyrtal-edge \
    && [ "${old_pid:-0}" -gt 0 ] \
    && grep -q '^ExecReload=' "$unit_dir/fyrtal-edge.service" 2>/dev/null \
    && "/proc/$old_pid/exe" --help 2>&1 | grep -q -- '--stop-drain-timeout'; then
    can_reload=1
  fi
  install_binary fyrtal-edge
  if [ "$can_reload" = 1 ]; then
    say "reloading the edge without dropping connections (pid $old_pid)"
    systemctl reload fyrtal-edge
    edge_switched() {
      local new_pid exe
      systemctl is-active --quiet fyrtal-edge || return 1
      new_pid="$(systemctl show -p MainPID --value fyrtal-edge 2>/dev/null || echo 0)"
      [ "${new_pid:-0}" -gt 0 ] && [ "$new_pid" != "$old_pid" ] || return 1
      exe="$(readlink "/proc/$new_pid/exe" 2>/dev/null || true)"
      case "$exe" in
        *" (deleted)") return 1 ;;
      esac
      return 0
    }
    wait_for "the edge did not hand off to the new binary (still pid $old_pid); see: journalctl -u fyrtal-edge -n 50" 20 edge_switched
  else
    systemctl restart fyrtal-edge
    wait_for "the edge did not come back" 20 systemctl is-active fyrtal-edge
  fi
fi

if has fyrtal-wasm; then
  say "upgrading the Wasm function runtime"
  install_binary fyrtal-wasm
  systemctl restart fyrtal-wasm
  wait_for "the Wasm function runtime did not come back" 20 systemctl is-active fyrtal-wasm
fi

say "done"

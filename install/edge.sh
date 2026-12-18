#!/usr/bin/env bash
# Makes this machine a dedicated lightweight Fyrtal edge node:
# runs only `fyrtal-agent --role edge` (to sync routes.json & edge.key) and
# `fyrtal-edge` (zero-key SNI + QUIC-LB router). Takes no pods and requires
# no container runtime or btrfs volume pool.
#
# Safe to run again: settings that exist are kept.
source "$(dirname "$0")/common.sh"

usage() {
  cat <<'END'
Usage: edge.sh --control-url URL --ca-file FILE --enroll-token TOKEN
               --zone ZONE [options]

  --control-url URL     The control plane's listener for agents, such as
                        https://control.example.com:7001
  --ca-file FILE        The platform CA, copied from the control plane
                        (/etc/fyrtal/platform-ca.pem there).
  --enroll-token TOKEN  The enrollment token control.sh printed.
  --zone ZONE           The zone this edge node is in, such as fsn1.
  --name NAME           The node's name. Default: the system's hostname.
  --firewall            Configure an opt-in nftables host firewall baseline
                        (ports 80/443 TCP+UDP, SSH).
  --ssh-port PORT       SSH port to allow with --firewall. Default: 22.
  --ssh-from CIDRS      Comma-separated CIDRs allowed to reach SSH (--firewall).
  --vrrp                Allow VRRP (IP protocol 112) in --firewall for edge-ha.sh.
END
}

control="" ca="" token="" zone="" name=""
with_firewall=0 ssh_port="22" ssh_from="" with_vrrp=0

while [ $# -gt 0 ]; do
  case "$1" in
    --control-url) [ $# -ge 2 ] || die "$1 needs a value"; control="$2"; shift 2 ;;
    --ca-file) [ $# -ge 2 ] || die "$1 needs a value"; ca="$2"; shift 2 ;;
    --enroll-token) [ $# -ge 2 ] || die "$1 needs a value"; token="$2"; shift 2 ;;
    --zone) [ $# -ge 2 ] || die "$1 needs a value"; zone="$2"; shift 2 ;;
    --name) [ $# -ge 2 ] || die "$1 needs a value"; name="$2"; shift 2 ;;
    --firewall) with_firewall=1; shift ;;
    --ssh-port) [ $# -ge 2 ] || die "$1 needs a value"; ssh_port="$2"; shift 2 ;;
    --ssh-from) [ $# -ge 2 ] || die "$1 needs a value"; ssh_from="$2"; shift 2 ;;
    --vrrp) with_vrrp=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

need_root
need_value --control-url "$control"
need_value --ca-file "$ca"
need_value --enroll-token "$token"
need_value --zone "$zone"
case "$control" in https://*) ;; *) die "--control-url must start with https://" ;; esac
[ -f "$ca" ] || die "$ca does not exist"
grep -q "BEGIN CERTIFICATE" "$ca" || die "$ca is not a certificate"

say "installing packages"
install_packages curl

say "installing the programs (dedicated edge)"
install_binary fyrtal-agent
install_binary fyrtal-edge

mkdir -p "$etc_dir" /var/lib/fyrtal /var/lib/fyrtal/edge
chmod 0711 /var/lib/fyrtal
id fyrtal-edge >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin fyrtal-edge
chown root:fyrtal-edge /var/lib/fyrtal/edge
chmod 2750 /var/lib/fyrtal/edge

install -m 0644 "$ca" "$etc_dir/platform-ca.pem.new"
mv -f "$etc_dir/platform-ca.pem.new" "$etc_dir/platform-ca.pem"

settings="$etc_dir/agent.env"
write_once "$settings" <<END || true
# Settings of the Fyrtal edge-sync agent on this dedicated edge node.
FYRTAL_CONTROL_URL=$control
FYRTAL_CONTROL_CA=$etc_dir/platform-ca.pem
FYRTAL_ENROLL_TOKEN=$token
FYRTAL_ZONE=$zone
FYRTAL_ROLE=edge
${name:+FYRTAL_HOST_NAME=$name
}
END

say "writing the systemd units"
cat >"$unit_dir/fyrtal-agent.service" <<END
[Unit]
Description=Fyrtal agent (dedicated edge route sync)
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=$settings
ExecStart=$bin_dir/fyrtal-agent --role edge
Restart=always
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
END

cat >"$unit_dir/fyrtal-edge.service" <<END
[Unit]
Description=Fyrtal edge
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=all
User=fyrtal-edge
Group=fyrtal-edge
ExecStart=$bin_dir/fyrtal-edge --routes /var/lib/fyrtal/edge/routes.json
ExecReload=/bin/kill -USR2 \$MAINPID
KillMode=process
TimeoutStopSec=75
Restart=always
RestartSec=1
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
END

systemctl daemon-reload
systemctl enable fyrtal-agent fyrtal-edge >/dev/null 2>&1
systemctl restart fyrtal-agent fyrtal-edge

if [ "$with_firewall" = 1 ]; then
  fw_args=(--role edge --edge --ssh-port "$ssh_port")
  [ -n "$ssh_from" ] && fw_args+=(--ssh-from "$ssh_from")
  [ "$with_vrrp" = 1 ] && fw_args+=(--vrrp)
  bash "$here/firewall.sh" "${fw_args[@]}"
fi

registered() { [ -s /var/lib/fyrtal/host-identity.pem ] || journalctl -u fyrtal-agent -t fyrtal-agent -n 200 --no-pager 2>/dev/null | grep -q "registered as host"; }
wait_for "the edge agent did not register with the control plane" 60 registered

cat <<END

This machine is a dedicated Fyrtal edge node (no pods scheduled here).

Next:
  - Point your public DNS (edge.example.com and *.apps.example.com) here, or
  - Run edge-ha.sh across 2+ edge nodes for floating-IP VRRP failover.
END

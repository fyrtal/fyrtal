#!/usr/bin/env bash
# Configures Keepalived (VRRP) floating-IP failover for Fyrtal edge nodes.
#
# Runs on 2+ machines running `fyrtal-edge` (either compute+edge hosts from
# host.sh or dedicated edge nodes from edge.sh). Checks `fyrtal-edge` health
# every second and fails over the floating IP(s) in ~3 seconds if an edge dies.
source "$(dirname "$0")/common.sh"

usage() {
  cat <<'END'
Usage: edge-ha.sh --interface IFACE --vip CIDR [--vip CIDR ...]
                  --role master|backup [options]

  --interface IFACE     Network interface that holds the floating VIP(s).
  --vip CIDR            Floating IPv4 or IPv6 address with prefix length
                        (e.g. 203.0.113.10/32 or 2001:db8:1::10/128). Repeat
                        to carry both IPv4 and IPv6 VIPs.
  --role master|backup  Initial VRRP role on this machine.
  --priority N          VRRP priority (1..254). Default: 150 (master), 100 (backup).
  --router-id N         Virtual router ID (1..255), same across all peers. Default: 51.
  --unicast-src IP      Local IP for unicast VRRP (required on clouds that block
                        multicast, such as Hetzner/OVH/AWS).
  --unicast-peer IP     Peer IP for unicast VRRP. Repeat for multiple peers.
  --auth-pass PASS      Optional VRRP PASS authentication (up to 8 characters).
  --dry-run             Print the generated keepalived.conf and exit.
END
}

iface="" role="" priority="" router_id="51" unicast_src="" auth_pass="" dry_run=0
vips=() unicast_peers=()

while [ $# -gt 0 ]; do
  case "$1" in
    --interface) [ $# -ge 2 ] || die "$1 needs a value"; iface="$2"; shift 2 ;;
    --vip) [ $# -ge 2 ] || die "$1 needs a value"; vips+=("$2"); shift 2 ;;
    --role) [ $# -ge 2 ] || die "$1 needs a value"; role="$2"; shift 2 ;;
    --priority) [ $# -ge 2 ] || die "$1 needs a value"; priority="$2"; shift 2 ;;
    --router-id) [ $# -ge 2 ] || die "$1 needs a value"; router_id="$2"; shift 2 ;;
    --unicast-src) [ $# -ge 2 ] || die "$1 needs a value"; unicast_src="$2"; shift 2 ;;
    --unicast-peer) [ $# -ge 2 ] || die "$1 needs a value"; unicast_peers+=("$2"); shift 2 ;;
    --auth-pass) [ $# -ge 2 ] || die "$1 needs a value"; auth_pass="$2"; shift 2 ;;
    --dry-run) dry_run=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

need_value --interface "$iface"
[ ${#vips[@]} -gt 0 ] || die "at least one --vip CIDR is required (see --help)"
case "$role" in
  master) state="MASTER"; priority="${priority:-150}" ;;
  backup) state="BACKUP"; priority="${priority:-100}" ;;
  *) die "--role must be master or backup" ;;
esac
case "$router_id" in ''|*[!0-9]*) die "--router-id must be 1..255" ;; esac
[ "$router_id" -ge 1 ] && [ "$router_id" -le 255 ] || die "--router-id must be 1..255"
case "$priority" in ''|*[!0-9]*) die "--priority must be 1..254" ;; esac
[ "$priority" -ge 1 ] && [ "$priority" -le 254 ] || die "--priority must be 1..254"

v4_vips=() v6_vips=()
for v in "${vips[@]}"; do
  case "$v" in
    *:*) v6_vips+=("$v") ;;
    *)   v4_vips+=("$v") ;;
  esac
done

check_script="/usr/local/lib/fyrtal/check-edge.sh"

generate_keepalived_conf() {
  cat <<END
# Managed by Fyrtal install/edge-ha.sh.
global_defs {
    enable_script_security
    script_user root
}

vrrp_script chk_fyrtal_edge {
    script "$check_script"
    interval 1
    timeout 2
    fall 3
    rise 2
}

vrrp_instance FYRTAL_EDGE {
    state $state
    interface $iface
    virtual_router_id $router_id
    priority $priority
    advert_int 1
END

  if [ -n "$unicast_src" ] && [ ${#unicast_peers[@]} -gt 0 ]; then
    printf '    unicast_src_ip %s\n' "$unicast_src"
    printf '    unicast_peer {\n'
    for p in "${unicast_peers[@]}"; do
      printf '        %s\n' "$p"
    done
    printf '    }\n'
  fi

  if [ -n "$auth_pass" ]; then
    cat <<END
    authentication {
        auth_type PASS
        auth_pass ${auth_pass:0:8}
    }
END
  fi

  if [ ${#v4_vips[@]} -gt 0 ]; then
    printf '    virtual_ipaddress {\n'
    for v in "${v4_vips[@]}"; do
      printf '        %s\n' "$v"
    done
    printf '    }\n'
  fi

  if [ ${#v6_vips[@]} -gt 0 ]; then
    printf '    virtual_ipaddress_excluded {\n'
    for v in "${v6_vips[@]}"; do
      printf '        %s\n' "$v"
    done
    printf '    }\n'
  fi

  cat <<'END'
    track_script {
        chk_fyrtal_edge
    }
}
END
}

if [ "$dry_run" = 1 ]; then
  generate_keepalived_conf
  exit 0
fi

need_root
say "installing keepalived"
install_packages keepalived

# Allow fyrtal-edge to bind even before the VIP is present on a backup node.
mkdir -p /etc/sysctl.d
cat >/etc/sysctl.d/61-fyrtal-edge-ha.conf <<'END'
net.ipv4.ip_nonlocal_bind = 1
net.ipv6.ip_nonlocal_bind = 1
END
sysctl -q --system >/dev/null 2>&1 || true

mkdir -p /usr/local/lib/fyrtal
cat >"$check_script" <<'END'
#!/usr/bin/env bash
set -euo pipefail
systemctl is-active --quiet fyrtal-edge
# Verify routes.json exists (edge has synced at least once).
[ -s /var/lib/fyrtal/edge/routes.json ]
END
chmod 0755 "$check_script"

mkdir -p /etc/keepalived
tmp_conf="/etc/keepalived/.keepalived.conf.new"
generate_keepalived_conf >"$tmp_conf"
chmod 0600 "$tmp_conf"
keepalived -t -f "$tmp_conf" || { rm -f "$tmp_conf"; die "generated keepalived.conf failed validation"; }
mv -f "$tmp_conf" /etc/keepalived/keepalived.conf

systemctl enable keepalived >/dev/null 2>&1
systemctl restart keepalived
say "keepalived active ($state, router_id=$router_id, priority=$priority)"

#!/usr/bin/env bash
# Opt-in host-level nftables firewall baseline for Fyrtal machines.
#
# Uses its own table (`table inet fyrtal_host`, priority 10) so it never
# collides with `table inet fyrtal` (priority 0) managed by fyrtal-agent for
# pod isolation. Installed as a systemd oneshot unit (`fyrtal-firewall.service`)
# so rules survive reboots without modifying the distribution's nftables.conf.
source "$(dirname "$0")/common.sh"

usage() {
  cat <<'END'
Usage: firewall.sh --role host|control|edge [options]

  --role ROLE           Machine role: host, control, or edge. Required.
  --ssh-port PORT       SSH port to keep open. Default: 22.
  --ssh-from CIDRS      Comma-separated IPv4/IPv6 CIDRs allowed to reach SSH.
                        Default: any address.
  --edge                Allow public HTTP/HTTPS/HTTP3 (TCP 80, 443; UDP 443).
  --console             Allow public console HTTP/HTTPS (TCP 80, 443).
  --pod-prefix CIDR     Host's routed IPv6 /64 pod prefix (for --role host).
  --peer-prefix CIDRS   Comma-separated IPv6 CIDRs of peer hosts/edges allowed
                        to reach pod ports 7443/8443. Default: any IPv6 to
                        --pod-prefix (tighten in production).
  --agent-from CIDRS    Comma-separated IPv4/IPv6 CIDRs allowed to reach control
                        plane agent port 7001. Default: any address.
  --acme-dns-port PORT  Allow TCP+UDP on PORT for built-in ACME DNS-01 responder
                        (for --role control).
  --vrrp                Allow VRRP (IP protocol 112) for keepalived edge HA.
  --dry-run             Print the generated nftables ruleset and exit.
END
}

role="" ssh_port="22" ssh_from="" with_edge=0 with_console=0
pod_prefix="" peer_prefixes="" agent_from="" acme_dns_port="" with_vrrp=0 dry_run=0

while [ $# -gt 0 ]; do
  case "$1" in
    --role) [ $# -ge 2 ] || die "$1 needs a value"; role="$2"; shift 2 ;;
    --ssh-port) [ $# -ge 2 ] || die "$1 needs a value"; ssh_port="$2"; shift 2 ;;
    --ssh-from) [ $# -ge 2 ] || die "$1 needs a value"; ssh_from="$2"; shift 2 ;;
    --edge) with_edge=1; shift ;;
    --console) with_console=1; shift ;;
    --pod-prefix) [ $# -ge 2 ] || die "$1 needs a value"; pod_prefix="$2"; shift 2 ;;
    --peer-prefix) [ $# -ge 2 ] || die "$1 needs a value"; peer_prefixes="$2"; shift 2 ;;
    --agent-from) [ $# -ge 2 ] || die "$1 needs a value"; agent_from="$2"; shift 2 ;;
    --acme-dns-port) [ $# -ge 2 ] || die "$1 needs a value"; acme_dns_port="$2"; shift 2 ;;
    --vrrp) with_vrrp=1; shift ;;
    --dry-run) dry_run=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

case "$role" in
  host|control|edge) ;;
  *) die "--role must be host, control, or edge (see --help)" ;;
esac
case "$ssh_port" in
  ''|*[!0-9]*) die "--ssh-port must be a numeric port" ;;
esac
[ "$ssh_port" -ge 1 ] && [ "$ssh_port" -le 65535 ] || die "--ssh-port must be 1..65535"

emit_cidr_rules() {
  local cidrs="$1" proto="$2" port="$3" comment="$4"
  if [ -z "$cidrs" ]; then
    printf '        %s dport %s accept comment "%s"\n' "$proto" "$port" "$comment"
    return
  fi
  local IFS=',' cidr
  for cidr in $cidrs; do
    cidr="$(printf '%s' "$cidr" | tr -d '[:space:]')"
    [ -n "$cidr" ] || continue
    case "$cidr" in
      *:*) printf '        ip6 saddr %s %s dport %s accept comment "%s"\n' "$cidr" "$proto" "$port" "$comment" ;;
      *)   printf '        ip saddr %s %s dport %s accept comment "%s"\n' "$cidr" "$proto" "$port" "$comment" ;;
    esac
  done
}

generate_ruleset() {
  cat <<'END'
#!/usr/sbin/nft -f
# Managed by Fyrtal install/firewall.sh.
# Separate from `table inet fyrtal` (pod isolation owned by fyrtal-agent).

table inet fyrtal_host
delete table inet fyrtal_host

table inet fyrtal_host {
    chain input {
        type filter hook input priority 10; policy drop;

        # Loopback and pod interfaces (pod-to-host isolation is enforced by `table inet fyrtal`).
        iifname "lo" accept
        iifname "fy*" accept

        # Established connections and invalid packets.
        ct state established,related accept
        ct state invalid drop

        # Essential ICMP / ICMPv6 (path MTU discovery, NDP, rate-limited ping).
        ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
        ip protocol icmp icmp type echo-request limit rate 20/second accept
        ip6 nexthdr icmpv6 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
        ip6 nexthdr icmpv6 icmpv6 type echo-request limit rate 20/second accept

        # Administrative SSH.
END
  emit_cidr_rules "$ssh_from" "tcp" "$ssh_port" "ssh"

  if [ "$role" = "host" ] || [ "$role" = "edge" ]; then
    if [ "$with_edge" = 1 ] || [ "$role" = "edge" ]; then
      cat <<'END'

        # Public edge traffic (HTTP redirect / ACME HTTP-01, HTTPS, HTTP/3 QUIC).
        tcp dport { 80, 443 } accept comment "fyrtal-edge-tcp"
        udp dport 443 accept comment "fyrtal-edge-quic"
END
    fi
  fi

  if [ "$role" = "host" ] && [ -n "$pod_prefix" ]; then
    cat <<END

        # Inter-host pod mesh (7443/tcp) and edge-to-pod public TLS/QUIC (8443/tcp,udp).
        # Also allow traffic from this host's own pod prefix.
        ip6 saddr $pod_prefix ip6 daddr $pod_prefix tcp dport { 7443, 8443 } accept comment "local-pods"
        ip6 saddr $pod_prefix ip6 daddr $pod_prefix udp dport 8443 accept comment "local-pods-quic"
END
    if [ -n "$peer_prefixes" ]; then
      local IFS=',' p
      for p in $peer_prefixes; do
        p="$(printf '%s' "$p" | tr -d '[:space:]')"
        [ -n "$p" ] || continue
        printf '        ip6 saddr %s ip6 daddr %s tcp dport { 7443, 8443 } accept comment "peer-pods"\n' "$p" "$pod_prefix"
        printf '        ip6 saddr %s ip6 daddr %s udp dport 8443 accept comment "peer-pods-quic"\n' "$p" "$pod_prefix"
      done
    else
      printf '        ip6 daddr %s tcp dport { 7443, 8443 } accept comment "inter-host-pods"\n' "$pod_prefix"
      printf '        ip6 daddr %s udp dport 8443 accept comment "inter-host-pods-quic"\n' "$pod_prefix"
    fi
  fi

  if [ "$role" = "control" ]; then
    if [ "$with_console" = 1 ]; then
      cat <<'END'

        # Public console HTTP/HTTPS.
        tcp dport { 80, 443 } accept comment "fyrtal-console"
END
    fi
    cat <<'END'

        # Host agents -> control plane mTLS.
END
    emit_cidr_rules "$agent_from" "tcp" "7001" "fyrtal-agent"
    if [ -n "$acme_dns_port" ]; then
      cat <<END

        # Built-in ACME DNS-01 authoritative responder.
        tcp dport $acme_dns_port accept comment "fyrtal-acme-dns-tcp"
        udp dport $acme_dns_port accept comment "fyrtal-acme-dns-udp"
END
    fi
  fi

  if [ "$with_vrrp" = 1 ]; then
    cat <<'END'

        # Keepalived VRRP (IP protocol 112) for floating-IP edge HA.
        ip protocol 112 accept comment "vrrp-v4"
        ip6 nexthdr 112 accept comment "vrrp-v6"
END
  fi

  cat <<'END'
    }

    chain forward {
        type filter hook forward priority 10; policy accept;
    }

    chain output {
        type filter hook output priority 10; policy accept;
    }
}
END
}

if [ "$dry_run" = 1 ]; then
  generate_ruleset
  exit 0
fi

need_root
command -v nft >/dev/null 2>&1 || install_packages nftables
mkdir -p "$etc_dir"

rules_file="$etc_dir/host-firewall.nft"
tmp_file="$etc_dir/.host-firewall.nft.new"
generate_ruleset >"$tmp_file"
chmod 0600 "$tmp_file"

say "validating host firewall ruleset ($rules_file)"
nft -c -f "$tmp_file" || { rm -f "$tmp_file"; die "generated nftables ruleset failed validation"; }
mv -f "$tmp_file" "$rules_file"

say "applying host firewall and installing fyrtal-firewall.service"
nft -f "$rules_file"

cat >"$unit_dir/fyrtal-firewall.service" <<END
[Unit]
Description=Fyrtal host nftables firewall baseline
DefaultDependencies=no
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f $rules_file
ExecReload=/usr/sbin/nft -f $rules_file
ExecStop=/usr/sbin/nft delete table inet fyrtal_host

[Install]
WantedBy=multi-user.target
END

systemctl daemon-reload
systemctl enable fyrtal-firewall >/dev/null 2>&1
systemctl restart fyrtal-firewall
say "host firewall active (table inet fyrtal_host)"

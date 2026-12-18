#!/usr/bin/env bash
# Installs the Fyrtal control plane on this machine: the program, its settings,
# a PostgreSQL database unless one is given, and a systemd unit.
#
# Safe to run again: settings that exist are kept, so keys are never replaced.
source "$(dirname "$0")/common.sh"

usage() {
  cat <<'END'
Usage: control.sh --agent-name NAME [options]

  --agent-name NAME        DNS name or address under which hosts reach this
                           machine. Repeat for several. Required.
  --console-hostname NAME  Serve the console over HTTPS under this name, on
                           ports 443 and 80. Without it the console is on
                           127.0.0.1:7000 only.
  --letsencrypt            Certificates for the console and for services come
                           from Let's Encrypt.
  --letsencrypt-staging    The same from Let's Encrypt's test authority, which
                           browsers do not trust. Use it for the first try.
  --acme-directory URL     Another ACME authority.
  --acme-contact ADDRESS   Contact address given to the authority.
  --acme-dns-zone ZONE     Delegated DNS zone for ACME DNS-01 challenges
                           (enables zero-downtime domain migration & wildcards).
  --acme-dns-listen ADDR   Listen address for built-in DNS-01 responder.
                           Default: 0.0.0.0:5353.
  --apps-domain DOMAIN     Services get <service>-<project>-<org>.DOMAIN.
  --edge-hostname NAME     The DNS name customers point their hostnames at.
  --edition TYPE           standalone (default: orchestrator + UI only) or cloud
                           (adds multi-tenant signup, billing, Mollie, SMTP, SSO, support).
  --signup open|invite     Who may create an account (implies --edition cloud). Default: invite.
  --database-url URL       Use this PostgreSQL instead of installing one here.
  --firewall               Configure an opt-in nftables host firewall baseline
                           (SSH, agent port 7001, and console 80/443 if set).
  --ssh-port PORT          SSH port to allow with --firewall. Default: 22.
  --ssh-from CIDRS         Comma-separated CIDRs allowed to reach SSH (--firewall).
  --agent-from CIDRS       Comma-separated CIDRs allowed to reach port 7001 (--firewall).
END
}

agent_names=() console="" acme="" contact="" acme_dns_zone="" acme_dns_listen="0.0.0.0:5353" apps="" edge="" edition="standalone" signup="" database=""
with_firewall=0 ssh_port="22" ssh_from="" agent_from=""
while [ $# -gt 0 ]; do
  case "$1" in
    --agent-name) [ $# -ge 2 ] || die "$1 needs a value"; agent_names+=("$2"); shift 2 ;;
    --console-hostname) [ $# -ge 2 ] || die "$1 needs a value"; console="$2"; shift 2 ;;
    --letsencrypt) acme=https://acme-v02.api.letsencrypt.org/directory; shift ;;
    --letsencrypt-staging) acme=https://acme-staging-v02.api.letsencrypt.org/directory; shift ;;
    --acme-directory) [ $# -ge 2 ] || die "$1 needs a value"; acme="$2"; shift 2 ;;
    --acme-contact) [ $# -ge 2 ] || die "$1 needs a value"; contact="$2"; shift 2 ;;
    --acme-dns-zone) [ $# -ge 2 ] || die "$1 needs a value"; acme_dns_zone="$2"; shift 2 ;;
    --acme-dns-listen) [ $# -ge 2 ] || die "$1 needs a value"; acme_dns_listen="$2"; shift 2 ;;
    --apps-domain) [ $# -ge 2 ] || die "$1 needs a value"; apps="$2"; shift 2 ;;
    --edge-hostname) [ $# -ge 2 ] || die "$1 needs a value"; edge="$2"; shift 2 ;;
    --edition) [ $# -ge 2 ] || die "$1 needs a value"; edition="$2"; shift 2 ;;
    --signup) [ $# -ge 2 ] || die "$1 needs a value"; signup="$2"; edition="cloud"; shift 2 ;;
    --database-url) [ $# -ge 2 ] || die "$1 needs a value"; database="$2"; shift 2 ;;
    --firewall) with_firewall=1; shift ;;
    --ssh-port) [ $# -ge 2 ] || die "$1 needs a value"; ssh_port="$2"; shift 2 ;;
    --ssh-from) [ $# -ge 2 ] || die "$1 needs a value"; ssh_from="$2"; shift 2 ;;
    --agent-from) [ $# -ge 2 ] || die "$1 needs a value"; agent_from="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done
need_root
[ ${#agent_names[@]} -gt 0 ] || die "--agent-name is required (see --help)"
case "$edition" in standalone|cloud) ;; *) die "--edition takes standalone or cloud" ;; esac
if [ "$edition" = "cloud" ]; then
  signup="${signup:-invite}"
  case "$signup" in open|invite) ;; *) die "--signup takes open or invite" ;; esac
  control_bin="fyrtal-cloud"
else
  control_bin="fyrtal-control"
fi

say "installing the program ($control_bin)"
install_packages curl
install_binary "$control_bin"
mkdir -p /usr/local/share/fyrtal/cli
if [ -d "$here/bin/cli" ]; then
  cp -f "$here"/bin/cli/* /usr/local/share/fyrtal/cli/
fi
id fyrtal >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin fyrtal
mkdir -p "$etc_dir"

settings="$etc_dir/control.env"
if [ ! -e "$settings" ]; then
  if [ -z "$database" ]; then
    say "installing PostgreSQL"
    if command -v apt-get >/dev/null; then
      install_packages postgresql
    else
      install_packages postgresql-server
      [ -s /var/lib/pgsql/data/PG_VERSION ] || postgresql-setup --initdb >/dev/null
    fi
    systemctl enable --now postgresql >/dev/null 2>&1
    wait_for "PostgreSQL did not start" 30 runuser -u postgres -- psql -Atc 'select 1'
    password="$(random_hex 24)"
    runuser -u postgres -- psql -q -v ON_ERROR_STOP=1 <<END
do \$\$ begin
  if not exists (select from pg_roles where rolname = 'fyrtal') then
    create role fyrtal login;
  end if;
end \$\$;
alter role fyrtal password '$password';
END
    runuser -u postgres -- psql -Atc "select 1 from pg_database where datname = 'fyrtal'" | grep -q 1 \
      || runuser -u postgres -- createdb -O fyrtal fyrtal
    # Over TCP on this machine, where every packaged PostgreSQL asks for the password.
    database="postgres://fyrtal:$password@127.0.0.1/fyrtal"
  fi

  say "writing $settings"
  names="$(IFS=,; echo "${agent_names[*]}")"
  write_once "$settings" <<END
# Settings of the Fyrtal control plane. Read by systemd: one NAME=value per line.
# Every setting is described by: fyrtal-control --help

DATABASE_URL=$database

# Seals every private key in the database. Without it the database is
# unreadable, so keep a copy somewhere that is not this machine and not the
# database's backup. Never change it.
FYRTAL_MASTER_KEY=$(random_hex 32)

# What a host presents to register itself.
FYRTAL_ENROLL_TOKEN=$(random_hex 24)

# The first owner's token. It is installed once, while there are no tokens.
FYRTAL_BOOTSTRAP_TOKEN=$(random_hex 24)

FYRTAL_LISTEN=127.0.0.1:7000
FYRTAL_AGENT_LISTEN=[::]:7001
FYRTAL_AGENT_NAMES=$names
${signup:+FYRTAL_SIGNUP=$signup
}FYRTAL_CLI_DIR=/usr/local/share/fyrtal/cli
${console:+FYRTAL_CONSOLE_HOSTNAME=$console
FYRTAL_CONSOLE_LISTEN=[::]:443
FYRTAL_CONSOLE_HTTP_LISTEN=[::]:80
}${acme:+FYRTAL_ACME_DIRECTORY=$acme
}${contact:+FYRTAL_ACME_CONTACT=$contact
}${acme_dns_zone:+FYRTAL_ACME_DNS_ZONE=$acme_dns_zone
FYRTAL_ACME_DNS_LISTEN=$acme_dns_listen
}${apps:+FYRTAL_APPS_DOMAIN=$apps
}${edge:+FYRTAL_EDGE_HOSTNAME=$edge
}
# Billing is off. To switch it on, see "Billing" in INSTALL.md.
END
else
  say "$settings exists and is left as it is; the options given now were not applied"
fi
chmod 0600 "$settings"

say "writing the systemd unit"
cat >"$unit_dir/fyrtal-control.service" <<END
[Unit]
Description=Fyrtal control plane
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
EnvironmentFile=$settings
ExecStart=$bin_dir/$control_bin
User=fyrtal
Restart=always
RestartSec=2
# Ports 80 and 443 for the console, and nothing else of root's.
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
END
systemctl daemon-reload
systemctl enable fyrtal-control >/dev/null 2>&1
systemctl restart fyrtal-control
wait_for "the control plane did not start" 60 curl -sf -m 3 http://127.0.0.1:7000/healthz

if [ "$with_firewall" = 1 ]; then
  fw_args=(--role control --ssh-port "$ssh_port")
  [ -n "$console" ] && fw_args+=(--console)
  [ -n "$ssh_from" ] && fw_args+=(--ssh-from "$ssh_from")
  [ -n "$agent_from" ] && fw_args+=(--agent-from "$agent_from")
  if [ -n "$acme_dns_zone" ]; then
    dns_port="${acme_dns_listen##*:}"
    fw_args+=(--acme-dns-port "$dns_port")
  fi
  bash "$here/firewall.sh" "${fw_args[@]}"
fi

ca=/etc/fyrtal/platform-ca.pem
curl -sf -m 10 http://127.0.0.1:7000/v1/platform-ca -o "$ca"
value() { grep "^$1=" "$settings" | cut -d= -f2-; }

cat <<END

The control plane is running.

  Console            ${console:+https://$console/}${console:-http://127.0.0.1:7000/ (this machine only; reach it through an SSH tunnel)}
  First owner token  $(value FYRTAL_BOOTSTRAP_TOKEN)
  Enrollment token   $(value FYRTAL_ENROLL_TOKEN)
  Platform CA        $ca

Do these now:
  1. Copy FYRTAL_MASTER_KEY from $settings to a safe place off this machine.
  2. Copy $ca to every host; host.sh asks for it.
  3. Open port 7001 to the hosts only${console:+, and ports 80 and 443 to everyone}.
END

#!/usr/bin/env bash
# Makes this machine a Fyrtal host: the agent, the supervisor and the edge,
# a pool for volumes, and systemd units.
#
# Safe to run again: settings that exist are kept.
source "$(dirname "$0")/common.sh"

usage() {
  cat <<'END'
Usage: host.sh --control-url URL --ca-file FILE --enroll-token TOKEN
               --zone ZONE --pod-prefix PREFIX/64
               (--pool-device DEVICE | --pool-dir DIR | --no-volumes) [options]

  --control-url URL     The control plane's listener for agents, such as
                        https://control.example.com:7001
  --ca-file FILE        The platform CA, copied from the control plane
                        (/etc/fyrtal/platform-ca.pem there).
  --enroll-token TOKEN  The enrollment token control.sh printed.
  --zone ZONE           The zone this host is in, such as fsn1.
  --pod-prefix PREFIX   A /64 the provider routes to this host. Pods get their
                        addresses from it.
  --pool-device DEVICE  An empty disk or partition for volumes. It is formatted
                        as btrfs and mounted at /var/lib/fyrtal/volumes. A device
                        that holds anything but btrfs is refused.
  --pool-dir DIR        A directory on an existing btrfs filesystem instead.
  --no-volumes          This host runs no databases.
  --name NAME           The host's name. Default: the system's hostname.
  --pod-deny RANGES     Address ranges pods may not connect to, besides private
                        ones, separated by commas. Put the hosts' own network here.
  --pod-dns SERVERS     Name servers for pods, separated by commas.
  --runtime NAME        Container runtime backend: podman (default) or crun.
                        crun removes podman/conmon and uses direct OCI with
                        per-pod user namespaces, hardened seccomp, and btrfs
                        rootfs quotas.
  --registry-mirror SPEC
                        Pull-through registry mirror(s), comma-separated
                        (e.g. docker.io=https://mirror.gcr.io).
  --blob-peer-listen ADDR
                        Serve verified local OCI blobs over Platform CA mTLS
                        to peer hosts (e.g. [::]:7446).
  --blob-peers URLS     Comma-separated peer host blob cache URLs
                        (e.g. https://[fd00::2]:7446).
  --image-store-max-gb N
                        Disk budget in GiB for direct OCI image store GC
                        (default 20; 0 disables budget cap).
  --no-edge             Do not take public traffic on this host.
  --wasm                Install and enable the fyrtal-wasm serverless function
                        runtime on this host (<pod-prefix>::f000:1).
  --firewall            Configure an opt-in nftables host firewall baseline
                        (ports 80/443 TCP+UDP, SSH, inter-host pod /64s).
  --ssh-port PORT       SSH port to allow with --firewall. Default: 22.
  --ssh-from CIDRS      Comma-separated CIDRs allowed to reach SSH (--firewall).
  --peer-prefix CIDRS   Comma-separated peer host IPv6 CIDRs allowed to reach
                        pod ports 7443/8443 (--firewall).
  --agent-arg ARG       One more argument for the agent, such as
                        --unlimited-volumes on a development machine. Repeat
                        for several.
END
}

control="" ca="" token="" zone="" prefix="" device="" pool_dir="" no_volumes=0
name="" deny="" dns="" runtime="podman" with_edge=1 with_wasm=0 extra=""
registry_mirror="" blob_peer_listen="" blob_peers="" image_store_max_gb=""
with_firewall=0 ssh_port="22" ssh_from="" peer_prefix=""
while [ $# -gt 0 ]; do
  case "$1" in
    --control-url) [ $# -ge 2 ] || die "$1 needs a value"; control="$2"; shift 2 ;;
    --ca-file) [ $# -ge 2 ] || die "$1 needs a value"; ca="$2"; shift 2 ;;
    --enroll-token) [ $# -ge 2 ] || die "$1 needs a value"; token="$2"; shift 2 ;;
    --zone) [ $# -ge 2 ] || die "$1 needs a value"; zone="$2"; shift 2 ;;
    --pod-prefix) [ $# -ge 2 ] || die "$1 needs a value"; prefix="$2"; shift 2 ;;
    --pool-device) [ $# -ge 2 ] || die "$1 needs a value"; device="$2"; shift 2 ;;
    --pool-dir) [ $# -ge 2 ] || die "$1 needs a value"; pool_dir="$2"; shift 2 ;;
    --no-volumes) no_volumes=1; shift ;;
    --name) [ $# -ge 2 ] || die "$1 needs a value"; name="$2"; shift 2 ;;
    --pod-deny) [ $# -ge 2 ] || die "$1 needs a value"; deny="$2"; shift 2 ;;
    --pod-dns) [ $# -ge 2 ] || die "$1 needs a value"; dns="$2"; shift 2 ;;
    --runtime) [ $# -ge 2 ] || die "$1 needs a value"; runtime="$2"; shift 2 ;;
    --registry-mirror) [ $# -ge 2 ] || die "$1 needs a value"; registry_mirror="$2"; shift 2 ;;
    --blob-peer-listen) [ $# -ge 2 ] || die "$1 needs a value"; blob_peer_listen="$2"; shift 2 ;;
    --blob-peers) [ $# -ge 2 ] || die "$1 needs a value"; blob_peers="$2"; shift 2 ;;
    --image-store-max-gb) [ $# -ge 2 ] || die "$1 needs a value"; image_store_max_gb="$2"; shift 2 ;;
    --no-edge) with_edge=0; shift ;;
    --wasm) with_wasm=1; shift ;;
    --firewall) with_firewall=1; shift ;;
    --ssh-port) [ $# -ge 2 ] || die "$1 needs a value"; ssh_port="$2"; shift 2 ;;
    --ssh-from) [ $# -ge 2 ] || die "$1 needs a value"; ssh_from="$2"; shift 2 ;;
    --peer-prefix) [ $# -ge 2 ] || die "$1 needs a value"; peer_prefix="$2"; shift 2 ;;
    --agent-arg) [ $# -ge 2 ] || die "$1 needs a value"; extra="$extra $2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done
need_root
need_value --control-url "$control"
need_value --ca-file "$ca"
need_value --enroll-token "$token"
need_value --zone "$zone"
need_value --pod-prefix "$prefix"
case "$control" in https://*) ;; *) die "--control-url must start with https://" ;; esac
case "$prefix" in *:*/64) ;; *) die "--pod-prefix must be an IPv6 /64, such as 2001:db8:1:2::/64" ;; esac
[ -f "$ca" ] || die "$ca does not exist"
grep -q "BEGIN CERTIFICATE" "$ca" || die "$ca is not a certificate"
chosen=0
[ -n "$device" ] && chosen=$((chosen + 1))
[ -n "$pool_dir" ] && chosen=$((chosen + 1))
[ "$no_volumes" = 1 ] && chosen=$((chosen + 1))
[ "$chosen" = 1 ] || die "give exactly one of --pool-device, --pool-dir and --no-volumes"

case "$runtime" in podman|crun) ;; *) die "--runtime must be podman or crun" ;; esac

say "installing packages"
rt_pkgs="$runtime"
[ "$runtime" = "crun" ] && rt_pkgs="crun tar zstd"
if command -v apt-get >/dev/null; then
  install_packages $rt_pkgs nftables btrfs-progs iproute2 curl util-linux procps
else
  install_packages $rt_pkgs nftables btrfs-progs iproute curl util-linux procps-ng
fi

say "installing the programs"
install_binary fyrtal-agent
install_binary fyrtal-supervisor
install_binary fyrtal-dbtool
[ "$with_edge" = 1 ] && install_binary fyrtal-edge
[ "$with_wasm" = 1 ] && install_binary fyrtal-wasm
mkdir -p "$etc_dir" /var/lib/fyrtal
chmod 0711 /var/lib/fyrtal
id fyrtal-proxy >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin fyrtal-proxy
if [ "$with_edge" = 1 ]; then
  id fyrtal-edge >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin fyrtal-edge
  mkdir -p /var/lib/fyrtal/edge
  chown root:fyrtal-edge /var/lib/fyrtal/edge
  chmod 2750 /var/lib/fyrtal/edge
fi
if [ "$with_wasm" = 1 ]; then
  id fyrtal-wasm >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin fyrtal-wasm
  mkdir -p /var/lib/fyrtal/wasm /run/fyrtal/wasm
  chown fyrtal-wasm:fyrtal-wasm /var/lib/fyrtal/wasm
  chmod 0750 /var/lib/fyrtal/wasm
  chown root:fyrtal-wasm /run/fyrtal/wasm
  chmod 2770 /run/fyrtal/wasm
fi
install -m 0644 "$ca" "$etc_dir/platform-ca.pem.new"
mv -f "$etc_dir/platform-ca.pem.new" "$etc_dir/platform-ca.pem"

pool=""
if [ -n "$device" ]; then
  pool=/var/lib/fyrtal/volumes
  [ -b "$device" ] || die "$device is not a block device"
  kind="$(blkid -o value -s TYPE "$device" 2>/dev/null || true)"
  case "$kind" in
    btrfs) say "$device already holds btrfs and is used as it is" ;;
    "")
      # Nothing blkid knows. Partitions on it would not show here, so look for those too.
      [ "$(lsblk -n -o NAME "$device" | wc -l)" = 1 ] || die "$device has partitions; give one partition or an empty disk"
      say "formatting $device as btrfs"
      mkfs.btrfs -q -L fyrtal-volumes "$device"
      ;;
    *) die "$device holds a $kind filesystem; it is not touched. Empty it yourself (wipefs -a $device) if that is intended" ;;
  esac
  mkdir -p "$pool"
  # nofail: without the disk the machine still boots and can be reached. The
  # agent needs the mount and stays down until it is there.
  uuid="$(blkid -o value -s UUID "$device")"
  [ -n "$uuid" ] || die "cannot read UUID of $device"
  grep -qF "UUID=$uuid" /etc/fstab || echo "UUID=$uuid $pool btrfs defaults,noatime,nofail,x-systemd.device-timeout=30s 0 0" >>/etc/fstab
  mountpoint -q "$pool" || mount "$pool"
elif [ -n "$pool_dir" ]; then
  pool="$pool_dir"
  mkdir -p "$pool"
  kind="$(stat -f -c %T "$pool")"
  [ "$kind" = btrfs ] || die "$pool is on $kind; volumes need btrfs, which can take snapshots"
fi

# Pods are reached from other hosts and reach the outside through this machine.
mkdir -p /etc/sysctl.d
cat >/etc/sysctl.d/60-fyrtal.conf <<'END'
net.ipv6.conf.all.forwarding = 1
net.ipv4.ip_forward = 1
END
sysctl -q --system >/dev/null 2>&1 || true

rootfs_pool=""
if [ "$runtime" = "crun" ] && [ -n "$pool" ]; then
  rootfs_pool="$pool/.rootfs"
  mkdir -p "$rootfs_pool"
fi
wasm_flag=""
[ "$with_wasm" = 1 ] && wasm_flag="true"

settings="$etc_dir/agent.env"
write_once "$settings" <<END || true
# Settings of the Fyrtal agent on this host. Read by systemd: one NAME=value per line.
# Every setting is described by: fyrtal-agent --help

FYRTAL_CONTROL_URL=$control
FYRTAL_CONTROL_CA=$etc_dir/platform-ca.pem
FYRTAL_ENROLL_TOKEN=$token
FYRTAL_ZONE=$zone
FYRTAL_POD_PREFIX=$prefix
FYRTAL_RUNTIME=$runtime
FYRTAL_PROXY_USER=fyrtal-proxy
${wasm_flag:+FYRTAL_WASM=$wasm_flag
}${name:+FYRTAL_HOST_NAME=$name
}${pool:+FYRTAL_VOLUME_POOL=$pool
}${rootfs_pool:+FYRTAL_ROOTFS_POOL=$rootfs_pool
}${deny:+FYRTAL_POD_DENY=$deny
}${dns:+FYRTAL_POD_DNS=$dns
}${registry_mirror:+FYRTAL_REGISTRY_MIRRORS=$registry_mirror
}${blob_peer_listen:+FYRTAL_BLOB_PEER_LISTEN=$blob_peer_listen
}${blob_peers:+FYRTAL_BLOB_PEERS=$blob_peers
}${image_store_max_gb:+FYRTAL_IMAGE_STORE_MAX_GB=$image_store_max_gb
}
END

say "writing the systemd units"
# KillMode=process: stopping or restarting the agent leaves the supervisors and
# their pods running. That is what makes upgrading the agent harmless.
cat >"$unit_dir/fyrtal-agent.service" <<END
[Unit]
Description=Fyrtal agent
After=network-online.target
Wants=network-online.target
${pool:+RequiresMountsFor=$pool}

[Service]
EnvironmentFile=$settings
ExecStart=$bin_dir/fyrtal-agent --supervisor $bin_dir/fyrtal-supervisor$extra
Restart=always
RestartSec=2
KillMode=process
Delegate=yes
LimitNOFILE=1048576
TasksMax=infinity

[Install]
WantedBy=multi-user.target
END

# Stopping the agent leaves pods alone, so something else has to stop them when
# the machine shuts down. This unit does nothing but that: it asks every
# supervisor to stop its pod and waits, so a database closes its files properly.
cat >"$unit_dir/fyrtal-pods.service" <<END
[Unit]
Description=Fyrtal pods (stops them at shutdown)
Before=fyrtal-agent.service
${pool:+RequiresMountsFor=$pool}

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true
ExecStop=/bin/sh -c 'pkill -TERM -x fyrtal-supervis; while pgrep -x fyrtal-supervis >/dev/null; do sleep 0.5; done'
TimeoutStopSec=120

[Install]
WantedBy=multi-user.target
END

if [ "$with_edge" = 1 ]; then
  # The edge runs unprivileged as fyrtal-edge, reading only /var/lib/fyrtal/edge/routes.json
  # (0640 root:fyrtal-edge) and holding only CAP_NET_BIND_SERVICE for ports 80 and 443.
  # Type=notify + ExecReload=SIGUSR2 + KillMode=process enables zero-downtime upgrades:
  # the replacement binds SO_REUSEPORT listeners, signals ready, takes over MAINPID,
  # and the old process drains in-flight connections cleanly.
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
ExecStart=$bin_dir/fyrtal-edge --routes /var/lib/fyrtal/edge/routes.json --local-prefix $prefix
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
fi

if [ "$with_wasm" = 1 ]; then
  wasm_ip="${prefix%::/64}::f000:1"
  cat >"$unit_dir/fyrtal-wasm.service" <<END
[Unit]
Description=Fyrtal Wasm serverless function runtime
After=network-online.target fyrtal-agent.service
Wants=network-online.target

[Service]
User=fyrtal-wasm
Group=fyrtal-wasm
ExecStartPre=+/sbin/ip -6 addr replace $wasm_ip/128 dev lo
ExecStartPre=+/bin/mkdir -p /run/fyrtal/wasm
ExecStartPre=+/bin/chown root:fyrtal-wasm /run/fyrtal/wasm
ExecStartPre=+/bin/chmod 2770 /run/fyrtal/wasm
ExecStart=$bin_dir/fyrtal-wasm run --listen-ip $wasm_ip --state-dir /var/lib/fyrtal/wasm --runtime-dir /run/fyrtal/wasm
Restart=always
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/fyrtal/wasm /run/fyrtal/wasm
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
END
fi

systemctl daemon-reload
systemctl enable fyrtal-pods fyrtal-agent >/dev/null 2>&1
systemctl start fyrtal-pods
systemctl restart fyrtal-agent
if [ "$with_edge" = 1 ]; then
  systemctl enable fyrtal-edge >/dev/null 2>&1
  systemctl restart fyrtal-edge
fi
if [ "$with_wasm" = 1 ]; then
  systemctl enable fyrtal-wasm >/dev/null 2>&1
  systemctl restart fyrtal-wasm
fi

if [ "$with_firewall" = 1 ]; then
  fw_args=(--role host --ssh-port "$ssh_port" --pod-prefix "$prefix")
  [ "$with_edge" = 1 ] && fw_args+=(--edge)
  [ -n "$ssh_from" ] && fw_args+=(--ssh-from "$ssh_from")
  [ -n "$peer_prefix" ] && fw_args+=(--peer-prefix "$peer_prefix")
  bash "$here/firewall.sh" "${fw_args[@]}"
fi

registered() { [ -s /var/lib/fyrtal/host-identity.pem ] || journalctl -u fyrtal-agent -t fyrtal-agent -n 200 --no-pager 2>/dev/null | grep -q "registered as host"; }
wait_for "the agent did not register with the control plane" 60 registered

cat <<END

This machine is a Fyrtal host: $(journalctl -u fyrtal-agent -t fyrtal-agent -n 200 --no-pager | grep "registered as host" | tail -1 | sed 's/.*registered as host //')

Check now:
  1. The host is listed in the console under Hosts, with its capacity.
  2. Another host can reach an address in $prefix. If not, the provider does
     not route the range to this machine and pods on different hosts cannot talk.
  3. journalctl -u fyrtal-agent -t fyrtal-agent shows no warning about volume size limits.
END

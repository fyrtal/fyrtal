# Shared by the install scripts. Source it; do not run it.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bin_dir=/usr/local/bin
etc_dir=/etc/fyrtal
unit_dir=/etc/systemd/system

say() { echo "==> $*"; }
die() { echo "error: $*" >&2; exit 1; }

need_root() { [ "$(id -u)" = 0 ] || die "run this as root"; }

# need_value FLAG VALUE: stops when a required flag was not given.
need_value() { [ -n "$2" ] || die "$1 is required (see --help)"; }

# install_packages NAME...: with whichever package manager this system has.
install_packages() {
  if command -v apt-get >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null
  elif command -v dnf >/dev/null; then
    dnf -y -q install "$@" >/dev/null
  else
    die "neither apt-get nor dnf found; install these yourself and run again: $*"
  fi
}

# install_binary NAME: copies a program next to this script into place. The new
# file replaces the old one in a single step, so a running program is not disturbed.
install_binary() {
  local name="$1" from="$here/bin/$1"
  [ -f "$from" ] || die "$from is missing; this script must be run from an unpacked release"
  install -m 0755 "$from" "$bin_dir/.$name.new"
  mv -f "$bin_dir/.$name.new" "$bin_dir/$name"
}

# random_hex BYTES
random_hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }

# write_once PATH: writes standard input to PATH with mode 0600, unless PATH
# exists. Settings hold keys that must never be replaced by a second run.
write_once() {
  local path="$1"
  if [ -e "$path" ]; then
    say "$path exists and is left as it is"
    cat >/dev/null
    return 1
  fi
  (umask 077; cat >"$path")
}

# wait_for WHAT SECONDS COMMAND...
wait_for() {
  local what="$1" seconds="$2"
  shift 2
  for _ in $(seq 1 "$seconds"); do
    "$@" >/dev/null 2>&1 && return 0
    sleep 1
  done
  die "$what (waited $seconds seconds); see: journalctl -u 'fyrtal-*' -n 50"
}

#!/usr/bin/env bash
# Plays a browser signing in through an organization's own provider (Keycloak).
#
# Usage: oidc-login.sh CONSOLE EMAIL USER PASSWORD JAR
# Follows the console's redirect to the provider, fills in its login form,
# follows the provider back to the console and leaves the session in JAR.
# Prints where the console sent the browser at the end.
set -euo pipefail
console="$1" email="$2" user="$3" password="$4" jar="$5"
rm -f "$jar"
c() { curl -s -m 20 -c "$jar" -b "$jar" "$@"; }

to_provider="$(c -o /dev/null -w '%{redirect_url}' "$console/v1/auth/oidc/start?email=$(printf %s "$email" | sed 's/@/%40/')")"
case "$to_provider" in
  "$console"*) echo "$to_provider"; exit 0 ;;  # sent back to the console: refused before the provider
esac
form="$(c "$to_provider")"
action="$(grep -o 'action="[^"]*"' <<<"$form" | head -1 | sed -e 's/^action="//' -e 's/"$//' -e 's/&amp;/\&/g')"
[ -n "$action" ] || { echo "no login form at $to_provider" >&2; exit 1; }
back="$(c -o /dev/null -w '%{redirect_url}' --data-urlencode "username=$user" --data-urlencode "password=$password" "$action")"
[ -n "$back" ] || { echo "the provider did not send the browser back" >&2; exit 1; }
c -o /dev/null -w '%{redirect_url}' "$back"

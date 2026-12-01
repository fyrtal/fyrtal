#!/usr/bin/env bash
# Data coming in and going back: what a pod can reach outside, copying another
# PostgreSQL database into one of a project's, and putting a database back to
# one of its snapshots.
#
# Usage: dev/try-data.sh          run and clean up
#        KEEP=1 dev/try-data.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
trap 'cleanup; rm -rf "$tmp"' EXIT
tmp="$(mktemp -d)"
start_stack
B="http://localhost:$UI_PORT"

project() { body_of "$(api GET /v1/projects/ledger)"; }
pod_of() { project | json "[p['id'] for p in d['pods'] if p['service']=='$1'][0]"; }
# inside COMMAND: runs a shell command in the app's pod; prints its exit code, then what it printed.
inside() {
  printf '%s' "$1" > "$tmp/command"
  docker cp -q "$tmp/command" "$host:/tmp/command"
  local r; r="$(body_of "$(api POST "/v1/projects/ledger/pods/$(pod_of app)/exec" "$OWNER" /tmp/command)")"
  json "d['exit_code']" <<<"$r"; json "d['stdout'].strip()" <<<"$r"
}
sql() { inside "psql \"\$DATABASE_URL\" -qAtc \"$1\"" | tail -n +2; }
# post PATH JSON: a request with a JSON body by the owner's token; prints the status, then the body.
post() { curl -s -m 60 -o "$tmp/body" -w '%{http_code}' -X POST -H "Authorization: Bearer $OWNER" -H 'Content-Type: application/json' --data-raw "$2" "$B$1"; echo; cat "$tmp/body"; }
last_run() { body_of "$(api GET /v1/projects/ledger/jobs)" | json "[r for r in d['runs'] if r['job']=='import-main'][0]$1"; }
volume() { project | json "[v for v in d['volumes'] if v['database']=='main'][0]$1"; }

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish
check "the project is deployed" test "$(status_of "$(api PUT /v1/projects/ledger/spec "$OWNER" /out/data.yaml)")" = 200
settled ledger
wait_until "the database and the app run" "d['deploy']['state']=='done' and all(p['phase']=='running' for p in d['pods'])" /v1/projects/ledger

echo "==> 1. what a pod can reach"
app="$(pod_of app)"
check "the pod has an IPv4 address of its own for the way out" \
  test "$(on_host "ip -n fy-$app -4 -o addr show dev eth0 | grep -c 'inet 100\.'")" = 1
check "it asks name servers it can reach, not the host's own"  test "$(inside 'grep -c "^nameserver 127\." /etc/resolv.conf' | tail -1)" = 0
check "it resolves a name on the internet"                     test "$(inside 'getent hosts example.com >/dev/null' | head -1)" = 0
check "it connects to the internet over IPv4"                  test "$(inside 'timeout 8 bash -c "exec 3<>/dev/tcp/1.1.1.1/443"' | head -1)" = 0
source_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$db")"
check "the control plane's database is on a private address" grep -Eq '^(10|172|192)\.' <<<"$source_ip"
check "which the pod cannot reach: private networks are closed" \
  test "$(inside "pg_isready -q -t 4 -h $source_ip" | head -1)" != 0
check "the host itself reaches it, so it is the firewall that says no" on_host "timeout 4 bash -c 'exec 3<>/dev/tcp/$source_ip/5432'"

echo "==> 2. copying another database in"
# The other database lives in the stand's own PostgreSQL container, on a private
# address; a real one would be on the internet. So the stand opens private ranges.
docker exec "$db" psql -q -U postgres -c "create database legacy" >/dev/null
docker exec "$db" psql -q -U postgres -d legacy -c "
  create table customers (id serial primary key, name text not null, joined date default current_date);
  insert into customers (name) values ('Ada'), ('Grace'), ('Edsger');
  create view recent as select name from customers order by id desc limit 2;
  create index on customers (name);" >/dev/null
AGENT_ARGS="--pods-reach-private"
restart_agent
sleep 4
check "with private ranges opened, the pod reaches it"   test "$(inside "pg_isready -q -t 4 -h $source_ip" | head -1)" = 0
source_url="postgres://postgres:dev@$source_ip:5432/legacy"
check "an address that is none is refused"               test "$(status_of "$(post /v1/projects/ledger/databases/main/import '{"source":"mysql://x"}')")" = 422
check "so is a database the project does not have"       test "$(status_of "$(post /v1/projects/ledger/databases/nope/import "{\"source\":\"$source_url\"}")")" = 404
r="$(post /v1/projects/ledger/databases/main/import "{\"source\":\"$source_url\"}")"
check "a copy is started"                                test "$(status_of "$r")" = 200
run_pod="$(body_of "$r" | json "d['pod']")"
check "a second one is refused while it runs"            test "$(status_of "$(post /v1/projects/ledger/databases/main/import "{\"source\":\"$source_url\"}")")" = 409
for _ in $(seq 1 90); do [ "$(last_run "['state']")" = running ] || break; sleep 2; done
check "it ends well"                                     test "$(last_run "['state']")" = succeeded
check "the rows are here"                                test "$(sql 'select count(*) from customers')" = 3
check "so are the view and what it shows"                test "$(sql 'select string_agg(name, chr(44)) from recent')" = "Edsger,Grace"
check "the sequence continues where the other left off"  test "$(sql "insert into customers (name) values ('Barbara') returning id")" = 4
log="$(body_of "$(api GET "/v1/projects/ledger/pods/$run_pod/logs?lines=200")")"
check "its log says the copy is complete"                grep -q "the copy is complete" <<<"$log"
check "and never shows the other database's password"    test "$(grep -c 'postgres:dev' <<<"$log")" = 0
check "the audit log names where the data came from, without the password" \
  test "$(body_of "$(api GET /v1/audit)" | json "[e['detail']['from'] for e in d['entries'] if e['action']=='database.import'][0]")" = "$source_ip:5432/legacy"
check "the address is not kept once the copy is over" \
  test "$(docker exec "$db" psql -U postgres -Atc "select count(*) from internal_secrets where name like 'import-source/%'")" = 0
r="$(post /v1/projects/ledger/databases/main/import "{\"source\":\"postgres://postgres:wrong@$source_ip:5432/legacy\"}")"
for _ in $(seq 1 60); do [ "$(last_run "['state']")" = running ] || break; sleep 2; done
check "a copy that cannot sign in fails"                 test "$(last_run "['state']")" = failed
check "and leaves what is here alone"                    test "$(sql 'select count(*) from customers')" = 4

echo "==> 3. putting a database back"
before="$(volume "['snapshot_times_ms'][0]")"
for _ in $(seq 1 30); do [ "$(volume "['snapshot_times_ms'][0]")" != "$before" ] && break; sleep 1; done
snapshot="$(volume "['snapshot_times_ms'][0]")"
check "a snapshot holds the four customers"              test -n "$snapshot" -a "$snapshot" != "$before"
check "then a customer is deleted by mistake"            test "$(sql "delete from customers where name = 'Ada' returning 1")" = 1
check "a snapshot that does not exist cannot be named"   test "$(status_of "$(post /v1/projects/ledger/volumes/main/restore '{"snapshot_ms":12345}')")" = 404
check "the database is put back to the snapshot"         test "$(status_of "$(post /v1/projects/ledger/volumes/main/restore "{\"snapshot_ms\":$snapshot}")")" = 200
for _ in $(seq 1 90); do [ "$(volume "['restore']['state']")" != waiting ] && break; sleep 2; done
check "the host reports it done"                         test "$(volume "['restore']['state']")" = done
wait_until "the database runs again" "all(p['phase']=='running' and p['health']!='unhealthy' for p in d['pods'])" /v1/projects/ledger
for _ in $(seq 1 30); do [ "$(sql 'select 1' 2>/dev/null)" = 1 ] && break; sleep 2; done
check "and the customer is back"                         test "$(sql "select count(*) from customers where name = 'Ada'")" = 1
check "with everything else as it was then"              test "$(sql 'select count(*) from customers')" = 4
check "the restore is in the audit log"                  test "$(body_of "$(api GET /v1/audit)" | json "[e['target'] for e in d['entries'] if e['action']=='volume.restore']")" = "['ledger/main']"

echo "==> 4. a new version of the database"
check "the data is kept as it is before a new database pod starts" \
  test "$(on_host "grep -c 'kept volume .* as it was before main-' /tmp/agent.log")" -ge 1

echo "==> 5. a secret of several lines"
# A private key is the usual case: it is several lines, and has to arrive as it was written.
printf -- '-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8w\n-----END PRIVATE KEY-----' > "$tmp/key.pem"
docker cp -q "$tmp/key.pem" "$host:/tmp/key.pem"
check "a value with line breaks is accepted"            test "$(status_of "$(api PUT /v1/projects/ledger/secrets/SIGNING_KEY "$OWNER" /tmp/key.pem)")" = 200
printf 'OTHER="first line\nsecond line"\nPLAIN=one\n' > "$tmp/many.env"
r="$(curl -s -m 60 -o "$tmp/body" -w '%{http_code}' -X POST -H "Authorization: Bearer $OWNER" --data-binary "@$tmp/many.env" "$B/v1/projects/ledger/secrets")"
check "so is one in a pasted file, between quotes"      test "$r" = 200
sed 's/^  zone: dev-1$/  zone: dev-1\n  secrets: [SIGNING_KEY, OTHER, PLAIN]/' "$(dirname "$0")/specs/data.yaml" > "$tmp/with-key.yaml"
r="$(curl -s -m 60 -o "$tmp/body" -w '%{http_code}' -X PUT -H "Authorization: Bearer $OWNER" --data-binary "@$tmp/with-key.yaml" "$B/v1/projects/ledger/spec")"
check "the spec that hands them to the pods is accepted" test "$r" = 200
settled ledger
wait_until "the pods run with them" "d['deploy']['state']=='done' and all(p['phase']=='running' for p in d['pods'])" /v1/projects/ledger
check "the key arrives in the pod line for line"        test "$(inside 'printf "%s" "$SIGNING_KEY" | sha256sum | cut -d" " -f1' | tail -1)" = "$(shasum -a 256 "$tmp/key.pem" | cut -d' ' -f1)"
check "as three lines"                                  test "$(inside 'printf "%s\n" "$SIGNING_KEY" | wc -l' | tail -1 | tr -d ' ')" = 3
check "the pasted one too"                              test "$(inside 'printf "%s" "$OTHER" | tail -1' | tail -1)" = "second line"
check "and a plain one beside them, as ever"            test "$(inside 'echo "$PLAIN"' | tail -1)" = one
check "the key is not in the file of the pod's environment" \
  test "$(on_host "grep -l 'PRIVATE KEY' /run/fyrtal/pods/*/env 2>/dev/null | wc -l")" = 0
check "nor on any command line"                         test "$(on_host "grep -l 'PRIVATE [K]EY' /proc/[0-9]*/cmdline 2>/dev/null | wc -l")" = 0

finish

#!/usr/bin/env bash
# A PostgreSQL database on a persistent volume, with snapshots.
#
# An application writes a row every second through its supervisor. The
# scenario checks that the data outlives the database's pod, a host reboot and
# the database's removal from the spec, and that a snapshot taken while the
# database was running opens as a working database.
#
# Usage: dev/try-database.sh          run and clean up
#        KEEP=1 dev/try-database.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
trap cleanup EXIT
start_stack

state=/var/lib/fyrtal
project() { body_of "$(api GET /v1/projects/notes)"; }
pod_of() { project | json "[p['id'] for p in d['pods'] if p['service']=='$1'][0]"; }
volume_field() { project | json "d['volumes'][0]['$1']"; }
# sql QUERY: runs a query inside the database's own container.
sql() { docker exec "$host" podman exec "fy-$(pod_of main)" psql -U app -d app -Atc "$1"; }

# Without a registered host nothing below can work, so stop here rather than time out step by step.
wait_until "host-a is registered with a volume pool" \
  "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. deploy a database and an application that uses it"
r="$(api PUT /v1/projects/notes/spec "$OWNER" /out/db-notes.yaml)"
check "the deploy is accepted"                 test "$(status_of "$r")" = 200
check "500 MB of volume space is reserved"     test "$(body_of "$r" | json "d['reserved']['volume_mb']")" = 500
wait_until "the database and the application are running" \
  "len(d['pods'])==2 and all(p['phase']=='running' for p in d['pods'])" /v1/projects/notes
wait_until "the database is healthy" \
  "[p['health'] for p in d['pods'] if p['service']=='main']==['healthy']" /v1/projects/notes
volume="$(volume_field id)"
db_pod="$(pod_of main)"
app_pod="$(pod_of app)"

echo "==> 2. the volume"
check "it is a snapshot-capable subvolume on the host" on_host "btrfs subvolume show $pool/$volume/data"
check "the control plane lists it as attached" test "$(volume_field state)" = attached
check "PostgreSQL keeps its files on it"       on_host "test -f $pool/$volume/data/pgdata/PG_VERSION"

echo "==> 3. the application reaches the database"
wait_on_host "rows are being written" "[ \"\$(grep -c '\"stream\":\"stdout\",\"line\":\"[0-9]' $state/pods/$app_pod/logs/log.jsonl)\" -ge 3 ]"
check "the application was given DATABASE_URL" on_host "grep -q '^DATABASE_URL=postgres://app:[0-9a-f]\\{64\\}@localhost:10000/app$' /run/fyrtal/pods/$app_pod/env"
check_fails "the address with the password is not in the pod's spec" on_host "grep -q 'postgres://' $state/pods/$app_pod/spec.json"
check_fails "nor anywhere in the host's state outside the volume" on_host "grep -rl 'postgres://app:' $state --exclude-dir=volumes"
check "the database is not reachable without going through its supervisor" \
  test "$(docker exec "$host" podman exec "fy-$app_pod" bash -c "pg_isready -q -t 3 -h $(project | json "[p['address'] for p in d['pods'] if p['service']=='main'][0]") -p 5432; echo \$?")" != 0

echo "==> 4. snapshots"
wait_until "snapshots are being taken" "d['volumes'][0]['snapshots'] is not None and d['volumes'][0]['snapshots']>=2" /v1/projects/notes
sleep 12
check "only the newest three are kept"         test "$(on_host "ls $pool/$volume/snaps | wc -l" | tr -d ' ')" = 3
check "the latest is seconds old"              test "$(volume_field latest_snapshot_age_secs | cut -d. -f1)" -le 15
check "snapshots are read-only"                on_host "btrfs property get $pool/$volume/snaps/\$(ls $pool/$volume/snaps | tail -1) ro | grep -q 'ro=true'"

echo "==> 4b. what the console shows about the volume"
wait_until "the space it uses is measured" "(d['volumes'][0]['used_mb'] or 0) > 0" /v1/projects/notes
check "the ages of its snapshots are listed, newest first" \
  test "$(project | json "(lambda a: len(a)==3 and a==sorted(a))(d['volumes'][0]['snapshot_ages_secs'])")" = True
check "it says the size is not enforced on this host" test "$(volume_field limited)" = False
r="$(api GET /v1/volumes)"
check "the operator's list has the volume with its project and host" \
  test "$(body_of "$r" | json "[(v['database'], v['project'], v['host'], v['state']) for v in d['volumes']]")" = "[('main', 'notes', 'host-a', 'attached')]"
check "the zone counts its volume space" \
  test "$(body_of "$(api GET /v1/zones)" | json "d['zones'][0]['capacity']['volume_mb']['reserved']")" = 500.0

echo "==> 5. a snapshot taken while the database ran opens as a database"
snap="$(on_host "ls $pool/$volume/snaps | tail -1")"
rows_now="$(sql 'select count(*) from notes')"
on_host "btrfs subvolume snapshot $pool/$volume/snaps/$snap $pool/restore-test >/dev/null"
restored="$(docker exec "$host" podman run --rm --network none -e PGDATA=/var/lib/postgresql/data/pgdata \
  -v "$pool/restore-test:/var/lib/postgresql/data" docker.io/library/postgres:17 bash -c '
    docker-entrypoint.sh postgres >/tmp/pg.log 2>&1 &
    for _ in $(seq 1 60); do psql -U app -d app -Atc "select 1" >/dev/null 2>&1 && break; sleep 1; done
    psql -U app -d app -Atc "select count(*) from notes"' 2>/dev/null | tail -1)"
check "the restored copy has rows"             test "${restored:-0}" -ge 1
check "and not more than the live database"    test "${restored:-999999}" -le "$rows_now"
check "the live database was not disturbed"    test "$(sql 'select count(*) from notes')" -ge "$rows_now"
on_host "btrfs subvolume delete $pool/restore-test >/dev/null"

echo "==> 6. the data outlives the database's pod"
before="$(sql 'select max(id) from notes')"
check "a change to the database is accepted"   test "$(status_of "$(api PUT /v1/projects/notes/spec "$OWNER" /out/db-notes-bigger.yaml)")" = 200
wait_until "a new database pod is running and healthy" \
  "[(p['phase'], p['health']) for p in d['pods'] if p['service']=='main' and p['id']!='$db_pod']==[('running','healthy')]" /v1/projects/notes
check "it is on the same volume"               test "$(volume_field id)" = "$volume"
check "it waited until the old pod had let go of the volume" \
  on_host "grep -q 'waits for volume $volume, still held by pod $db_pod' /tmp/agent.log"
check "the old pod stopped before the new one started" \
  on_host "[ \"\$(grep -n 'supervisor finished' $state/pods/$db_pod/supervisor.log | tail -1 | cut -d: -f1)\" -ge 1 ] && \
           [ \"\$(stat -c %Y $state/pods/$db_pod/status.json)\" -le \"\$(stat -c %W $state/pods/\$(ls $state/pods | grep ^main- | grep -v $db_pod)/logs/log.jsonl)\" ]"
check "the earlier rows are there"             test "$(sql 'select min(id) from notes')" = 1
wait_on_host "the application writes again" "[ \"\$(podman exec fy-$(pod_of main) psql -U app -d app -Atc 'select max(id) from notes')\" -gt $before ]"

echo "==> 7. the data outlives a host reboot without the control plane"
before="$(sql 'select max(id) from notes')"
db_pod="$(pod_of main)"
docker stop "$control" >/dev/null
reboot_host
on_host 'rm -rf /run/fyrtal'
start_agent
wait_on_host "the database is back and the application writes to it" \
  "[ \"\$(podman exec fy-$db_pod psql -U app -d app -Atc 'select max(id) from notes' 2>/dev/null || echo 0)\" -gt $before ]"
check "nothing was lost"                       test "$(docker exec "$host" podman exec "fy-$db_pod" psql -U app -d app -Atc 'select min(id) from notes')" = 1
docker start "$control" >/dev/null
wait_for_control

echo "==> 8. removing the database from the spec does not delete its data"
check "the spec without a database is accepted" test "$(status_of "$(api PUT /v1/projects/notes/spec "$OWNER" /out/db-notes-no-db.yaml)")" = 200
wait_until "only the application runs" "[p['service'] for p in d['pods']]==['app']" /v1/projects/notes
check "the volume is marked detached"          test "$(volume_field state)" = detached
check "its data is still on the host"          on_host "test -f $pool/$volume/data/pgdata/PG_VERSION"

finish

#!/usr/bin/env bash
# Off-host backups of a PostgreSQL database, and the way back.
#
# An S3 store (SeaweedFS) serves HTTPS with a certificate from a private
# authority, as an S3 on premises would. The database archives its
# write-ahead log there; a backup puts an encrypted dump and a base backup
# next to it. Then a table is dropped by mistake and brought back by
# point-in-time recovery, and the latest dump is restored.
#
# Usage: dev/try-backups.sh          run and clean up
#        KEEP=1 dev/try-backups.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
s3="$stack-s3"
laptop="$stack-laptop"
extra_cleanup() {
  [ "${KEEP:-0}" = 1 ] || docker rm -f "$s3" "$laptop" >/dev/null 2>&1
  cleanup
}
trap extra_cleanup EXIT
# The S3 store is in the Docker network, which is private: pods may reach it here.
AGENT_ARGS="--pods-reach-private"
start_stack
docker rm -f "$s3" "$laptop" >/dev/null 2>&1

echo "==> 0. an S3 store behind a private certificate authority"
certs="$out/s3-certs"
rm -rf "$certs" && mkdir -p "$certs"
docker run -d --name "$s3" --network "$net" -v "$certs":/certs:ro --entrypoint sleep chrislusf/seaweedfs infinity >/dev/null
s3_ip="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$s3")"
# Pods cannot use Docker's names, so the certificate names the address.
docker run --rm -v "$certs":/c postgres:17 sh -c "
  cd /c && openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj /CN=dev-s3-ca 2>/dev/null &&
  openssl req -newkey rsa:2048 -nodes -keyout s3.key -out s3.csr -subj /CN=$s3_ip 2>/dev/null &&
  printf 'subjectAltName=IP:$s3_ip\nbasicConstraints=CA:FALSE\n' > ext &&
  openssl x509 -req -in s3.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out s3.crt -days 2 -extfile ext 2>/dev/null &&
  chmod 644 *"
cat > "$certs/s3.json" <<'END'
{"identities":[{"name":"fyrtal","credentials":[{"accessKey":"devbackupaccess","secretKey":"devbackupsecret0123456789"}],"actions":["Admin","Read","Write","List","Tagging"]}]}
END
docker exec "$s3" mkdir -p /tmp/data
docker exec -d "$s3" weed server -dir=/tmp/data -s3 -s3.port=8333 -s3.config=/certs/s3.json \
  -s3.cert.file=/certs/s3.crt -s3.key.file=/certs/s3.key -filer.port=8888
# weed shell waits for the server without end; each try is given a few seconds.
weed_shell() { docker exec "$s3" sh -c "echo '$1' | timeout 10 weed shell" 2>/dev/null; }
for _ in $(seq 1 30); do
  weed_shell "s3.bucket.create -name fyrtal-backups" >/dev/null
  weed_shell "s3.bucket.list" | grep -q fyrtal-backups && break
  sleep 2
done
check "the store has the bucket"                 bash -c "docker exec $s3 sh -c \"echo s3.bucket.list | timeout 10 weed shell\" | grep -q fyrtal-backups"
check "and answers over HTTPS with the private CA" on_host "curl -s -o /dev/null --cacert /out/s3-certs/ca.pem https://$s3_ip:8333/"
check_fails "which nothing trusts by default"   on_host "curl -sf -o /dev/null https://$s3_ip:8333/"

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. a database that archives its log, with an application writing to it"
set_secret() { docker exec -i "$host" sh -c "cat > /tmp/secret.value" < "$2"; api PUT "/v1/projects/ledger/secrets/$1" "$OWNER" /tmp/secret.value; }
printf devbackupaccess > "$out/s3.key.value"; printf devbackupsecret0123456789 > "$out/s3.secret.value"
check "the store's key is set"    test "$(status_of "$(set_secret S3_KEY "$out/s3.key.value")")" = 200
check "its secret"                test "$(status_of "$(set_secret S3_SECRET "$out/s3.secret.value")")" = 200
check "and its authority's certificate" test "$(status_of "$(set_secret S3_CA "$certs/ca.pem")")" = 200
cat > "$out/ledger.yaml" <<END
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: ledger
spec:
  zone: dev-1
  secrets: [S3_KEY, S3_SECRET, S3_CA]
  buckets:
    backups:
      endpoint: https://$s3_ip:8333
      bucket: fyrtal-backups
      region: us-east-1
      forcePathStyle: true
      accessKeySecret: S3_KEY
      secretKeySecret: S3_SECRET
      caSecret: S3_CA
  databases:
    main:
      engine: postgres
      storage: 500Mi
      resources: {cpu: 0.5, memory: 512Mi}
      backup: {bucket: backups, pointInTime: true, retentionDays: 7}
  services:
    app:
      image: docker.io/library/postgres:17
      command:
        - bash
        - -c
        - |
          until psql "\$DATABASE_URL" -qc "create table if not exists notes (id serial primary key, body text)"; do sleep 1; done
          while true; do psql "\$DATABASE_URL" -qAtc "insert into notes (body) values ('tick')" || echo "insert failed"; sleep 1; done
      uses: [main]
END
r="$(api PUT /v1/projects/ledger/spec "$OWNER" /out/ledger.yaml)"
check "the deploy is accepted" test "$(status_of "$r")" = 200
[ "$(status_of "$r")" = 200 ] || body_of "$r"
wait_until "the database is healthy and the application runs" \
  "len(d['pods'])==2 and all(p['phase']=='running' for p in d['pods']) and [p['health'] for p in d['pods'] if p['service']=='main']==['healthy']" /v1/projects/ledger
db_pod="$(body_of "$(api GET /v1/projects/ledger)" | json "[p['id'] for p in d['pods'] if p['service']=='main'][0]")"
sql() { docker exec "$host" podman exec "fy-$db_pod" psql -U app -d app -qAtc "$1"; }
check "PostgreSQL archives its log"            test "$(sql 'show archive_mode')" = on
check "through the database tool"              bash -c "docker exec $host podman exec fy-$db_pod psql -U app -d app -qAtc 'show archive_command' | grep -q 'fyrtal-dbtool wal-push'"
check "the tool is mounted, not in the image"  docker exec "$host" podman exec "fy-$db_pod" test -x /usr/local/bin/fyrtal-dbtool
sql "select pg_switch_wal()" >/dev/null
for _ in $(seq 1 30); do [ "$(sql 'select archived_count from pg_stat_archiver')" -ge 1 ] 2>/dev/null && break; sleep 1; done
check "a segment reached the bucket"           test "$(sql 'select archived_count from pg_stat_archiver')" -ge 1
check "and none failed"                        test "$(sql 'select failed_count from pg_stat_archiver')" = 0

echo "==> 2. a backup"
run_job() { # run_job JOB -> waits for the newest run of JOB to end, prints its state
  for _ in $(seq 1 180); do
    st="$(body_of "$(api GET /v1/projects/ledger/jobs)" | json "[r['state'] for r in d['runs'] if r['job']=='$1'][0]" 2>/dev/null)"
    case "$st" in succeeded|failed|timed_out|cancelled) echo "$st"; return ;; esac
    sleep 1
  done
  echo "still $st"
}
job_log() { local pod; pod="$(body_of "$(api GET /v1/projects/ledger/jobs)" | json "[r['pod'] for r in d['runs'] if r['job']=='$1'][0]")"
  body_of "$(api GET "/v1/projects/ledger/pods/$pod/logs?lines=200")" | json "'\n'.join(l['line'] for l in d['lines'])"; }
check "a backup is started on demand" test "$(status_of "$(api POST /v1/projects/ledger/databases/main/backup)")" = 200
state="$(run_job backup-main)"
check "and succeeds" test "$state" = succeeded
[ "$state" = succeeded ] || job_log backup-main
log="$(job_log backup-main)"
check "it made a dump"                        grep -q "^dump: s3://fyrtal-backups/ledger/main/dumps/" <<<"$log"
check "and a base backup"                     grep -q "^base backup: s3://fyrtal-backups/ledger/main/base/" <<<"$log"
dump_key="$(grep -o 'ledger/main/dumps/[^ ]*' <<<"$log" | head -1)"
raw() { on_host "curl -sf -m 10 http://$s3_ip:8888/buckets/fyrtal-backups/$1"; }
check "what is in the bucket is encrypted"    bash -c "[ \"\$(docker exec $host curl -sf -m 10 http://$s3_ip:8888/buckets/fyrtal-backups/$dump_key | head -c 8)\" = FYRTALE1 ]"
check_fails "a dump's own header is not readable there" bash -c "docker exec $host curl -sf -m 10 http://$s3_ip:8888/buckets/fyrtal-backups/$dump_key | grep -aq PGDMP"

echo "==> 3. the key, kept apart, opens the backups without Fyrtal"
r="$(api GET /v1/projects/ledger/databases/main/backup-key)"
key="$(body_of "$r" | json "d['key']")"
check "an owner can take the key away"        test "${#key}" = 64
docker run -d --name "$laptop" --network "$net" -v "$out":/out:ro postgres:17 sleep infinity >/dev/null
offline() { docker exec -e AWS_ENDPOINT_URL_S3="https://$s3_ip:8333" -e AWS_REGION=us-east-1 -e AWS_ACCESS_KEY_ID=devbackupaccess \
  -e AWS_SECRET_ACCESS_KEY=devbackupsecret0123456789 -e S3_BUCKET=fyrtal-backups -e AWS_S3_FORCE_PATH_STYLE=true \
  -e AWS_CA_BUNDLE=/out/s3-certs/ca.pem -e FYRTAL_BACKUP_PREFIX=ledger/main/ -e "FYRTAL_BACKUP_KEY=$1" "$laptop" /out/fyrtal-dbtool "${@:2}"; }
listing="$(offline "$key" list)"
check "the bucket lists one dump and one base backup" bash -c "grep -q '^dumps: 1' <<<'$listing' && grep -q '^base backups: 1' <<<'$listing'"
check "and log segments"                      grep -q "^log segments: [1-9]" <<<"$listing"
segment="$(sql "select pg_walfile_name(pg_current_wal_lsn())")"
sql "select pg_switch_wal()" >/dev/null; sleep 3
check "a segment is decrypted on a laptop with the key" offline "$key" wal-fetch "$segment" /tmp/segment
check "and is a whole segment"                test "$(docker exec "$laptop" stat -c %s /tmp/segment)" = 16777216
check_fails "with another key it is refused"  offline "$(printf 'f%.0s' $(seq 1 64))" wal-fetch "$segment" /tmp/segment2

echo "==> 4. a table dropped by mistake comes back from a moment before"
sql "create table accounts (owner text, balance int); insert into accounts values ('ada', 100), ('bob', 250)"
sleep 2
moment="$(sql "select to_char(now() at time zone 'utc', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')")"
sleep 2
sql "drop table accounts"
check_fails "the table is gone" sql "select 1 from accounts"
# Close the segment that holds the drop, so the log is in the bucket up to and past the moment.
sql "select pg_switch_wal()" >/dev/null
before="$(sql 'select archived_count from pg_stat_archiver')"
for _ in $(seq 1 30); do [ "$(sql 'select archived_count from pg_stat_archiver')" -gt "$before" ] && break; sleep 1; done
to_host() { docker exec -i "$host" sh -c "cat > $1"; }
# api_json PATH FILE: POSTs a JSON body (the api helper sends no content type).
api_json() { on_host "code=\$(curl -s -m 40 -o /tmp/api.body -w '%{http_code}' -X POST http://$control:7000$1 -H 'Authorization: Bearer $OWNER' -H 'Content-Type: application/json' --data-binary @$2); echo \$code; cat /tmp/api.body"; }
to_host /tmp/restore.json <<<"{\"time\":\"$moment\"}"
r="$(api_json /v1/projects/ledger/databases/main/restore /tmp/restore.json)"
check "a restore to $moment is started"     test "$(status_of "$r")" = 200
[ "$(status_of "$r")" = 200 ] || body_of "$r"
state="$(run_job restore-main)"
check "and succeeds"                         test "$state" = succeeded
log="$(job_log restore-main)"
[ "$state" = succeeded ] || tail -40 <<<"$log"
check "it replayed the log to that moment"  grep -q "^recovered to " <<<"$log"
check "the table is back"                    test "$(sql "select string_agg(owner || '=' || balance, ',' order by owner) from accounts")" = "ada=100,bob=250"
check "the database as it was is kept first" grep -q "is kept as ledger/main/dumps/.*-before-restore" <<<"$log"
check "the application keeps writing"        bash -c "a=\$(docker exec $host podman exec fy-$db_pod psql -U app -d app -qAtc 'select max(id) from notes'); sleep 3; b=\$(docker exec $host podman exec fy-$db_pod psql -U app -d app -qAtc 'select max(id) from notes'); [ \"\$b\" -gt \"\$a\" ]"

echo "==> 5. the latest dump"
to_host /tmp/latest.json <<<'{}'
check "a restore of the latest dump is started" test "$(status_of "$(api_json /v1/projects/ledger/databases/main/restore /tmp/latest.json)")" = 200
state="$(run_job restore-main)"
check "and succeeds"                         test "$state" = succeeded
[ "$state" = succeeded ] || job_log restore-main | tail -30
check_fails "the table made after that dump is gone again" sql "select 1 from accounts"
check "the rows of the dump are there"       test "$(sql 'select count(*) > 0 from notes')" = t
to_host /tmp/both.json <<<'{"dump":"x","time":"2026-01-01T00:00:00Z"}'
check "a request for a dump and a time at once is refused" test "$(status_of "$(api_json /v1/projects/ledger/databases/main/restore /tmp/both.json)")" = 422
check "every restore is in the audit log"    bash -c "[ \"\$(curl -s 'http://127.0.0.1:$UI_PORT/v1/audit' -H 'Authorization: Bearer $OWNER' | grep -o 'database.restore' | wc -l)\" -ge 2 ]"

finish

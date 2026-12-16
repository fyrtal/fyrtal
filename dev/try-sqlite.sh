#!/usr/bin/env bash
# End-to-end check for SQLite (`engine: sqlite`, libSQL `sqld`):
#   1. Three writer pods share one SQLite server over the mTLS mesh
#   2. Console read-only query API works
#   3. `fyrtal db shell`, `fyrtal db dump`, and `fyrtal db load` work over an authenticated tunnel
#   4. Encrypted off-host S3 backup and restore bring back a dropped table
#
# Usage: dev/try-sqlite.sh          run and clean up
#        KEEP=1 dev/try-sqlite.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
s3="$stack-s3"
extra_cleanup() {
  [ "${KEEP:-0}" = 1 ] || docker rm -f "$s3" >/dev/null 2>&1
  cleanup
}
trap extra_cleanup EXIT
AGENT_ARGS="--pods-reach-private"
start_stack
docker rm -f "$s3" >/dev/null 2>&1

echo "==> 0. an S3 store behind a private CA"
certs="$out/s3-certs"
rm -rf "$certs" && mkdir -p "$certs"
docker run -d --name "$s3" --network "$net" -v "$certs":/certs:ro --entrypoint sleep chrislusf/seaweedfs infinity >/dev/null
s3_ip="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$s3")"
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
weed_shell() { docker exec "$s3" sh -c "echo '$1' | timeout 10 weed shell" 2>/dev/null; }
for _ in $(seq 1 30); do
  weed_shell "s3.bucket.create -name fyrtal-backups" >/dev/null
  weed_shell "s3.bucket.list" | grep -q fyrtal-backups && break
  sleep 2
done
check "the S3 store has the bucket" bash -c "docker exec $s3 sh -c \"echo s3.bucket.list | timeout 10 weed shell\" | grep -q fyrtal-backups"

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. deploy three writers sharing one SQLite database with S3 backups"
set_secret() { docker exec -i "$host" sh -c "cat > /tmp/secret.value" < "$2"; api PUT "/v1/projects/notes/secrets/$1" "$OWNER" /tmp/secret.value; }
printf devbackupaccess > "$out/s3.key.value"; printf devbackupsecret0123456789 > "$out/s3.secret.value"
check "S3 key is set"    test "$(status_of "$(set_secret S3_KEY "$out/s3.key.value")")" = 200
check "S3 secret is set" test "$(status_of "$(set_secret S3_SECRET "$out/s3.secret.value")")" = 200
check "S3 CA is set"     test "$(status_of "$(set_secret S3_CA "$certs/ca.pem")")" = 200

cat > "$out/notes-sqlite.yaml" <<END
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: notes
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
  services:
    writer:
      image: docker.io/library/busybox:1.36
      replicas: 3
      command:
        - sh
        - -c
        - |
          ask() { wget -q -O - --header "Authorization: Bearer \$SQLITE_AUTH_TOKEN" --header "Content-Type: application/json" --post-data "{\"requests\":[{\"type\":\"execute\",\"stmt\":{\"sql\":\"\$1\"}},{\"type\":\"close\"}]}" "\$SQLITE_URL/v2/pipeline"; }
          while true; do
            ask "CREATE TABLE IF NOT EXISTS notes (pod TEXT, at TEXT DEFAULT CURRENT_TIMESTAMP)" >/dev/null
            ask "INSERT INTO notes (pod) VALUES ('\$(hostname)')" >/dev/null
            sleep 4
          done
      resources:
        cpu: 0.1
        memory: 128Mi
      uses: [main]
  databases:
    main:
      engine: sqlite
      storage: 200Mi
      resources:
        cpu: 0.2
        memory: 128Mi
      backup:
        bucket: backups
END

check "notes is deployed" test "$(status_of "$(api PUT /v1/projects/notes/spec "$OWNER" /out/notes-sqlite.yaml)")" = 200
settled notes

echo "==> 2. verify multi-pod writes and console read-only query"
query_db() {
  on_host "curl -sS -X POST -H 'Authorization: Bearer $OWNER' -H 'Content-Type: application/json' \
    -d '{\"query\":\"$1\"}' http://$control:7000/v1/projects/notes/databases/main/query"
}
for _ in $(seq 1 30); do
  distinct="$(query_db "SELECT count(DISTINCT pod) FROM notes" | json "int(d['rows'][0][0])" 2>/dev/null || echo 0)"
  [ "${distinct:-0}" -ge 3 ] && break
  sleep 2
done
check "all three writer pods wrote to SQLite" test "${distinct:-0}" -ge 3

echo "==> 3. verify fyrtal db shell, dump, and load"
arch="$(on_host 'case "$(uname -m)" in x86_64) echo amd64 ;; *) echo arm64 ;; esac')"
cli="/out/cli/fyrtal-linux-$arch"
cli_env="FYRTAL_URL=http://$control:7000 FYRTAL_TOKEN=$OWNER"
shell_out="$(on_host "printf 'SELECT count(*) AS n FROM notes;\n' | $cli_env $cli db shell notes main")"
check "fyrtal db shell queries SQLite" grep -q '^n' <<<"$shell_out"
check "fyrtal db load creates a table and inserts rows" \
  on_host "printf 'CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT); INSERT INTO items VALUES (1, '\''alpha'\''), (2, '\''beta'\'');\n' | $cli_env $cli db load notes main -"
check "fyrtal db dump streams SQL containing the new table" \
  on_host "$cli_env $cli db dump notes main -o /tmp/notes.sql && grep -q 'CREATE TABLE items' /tmp/notes.sql && grep -q \"'alpha'\" /tmp/notes.sql"

echo "==> 4. verify encrypted S3 backup and restore"
wait_job() {
  local run="$1"
  for _ in $(seq 1 60); do
    st="$(body_of "$(api GET /v1/projects/notes/jobs)" | json "[r['state'] for r in d['runs'] if r['id']==$run][0]" 2>/dev/null)"
    [ "$st" = "succeeded" ] && return 0
    [ "$st" = "failed" ] && return 1
    sleep 2
  done
  return 1
}
backup_resp="$(api POST /v1/projects/notes/databases/main/backup "$OWNER")"
check "backup job started" test "$(status_of "$backup_resp")" = 200
backup_run="$(body_of "$backup_resp" | json "d['run']")"
check "backup job succeeded" wait_job "$backup_run"

check "items table dropped by mistake" \
  on_host "printf 'DROP TABLE items;\n' | $cli_env $cli db load notes main -"
check "items table is gone" \
  bash -c "query_out=\"\$(docker exec $host curl -sS -X POST -H 'Authorization: Bearer $OWNER' -H 'Content-Type: application/json' -d '{\"query\":\"SELECT count(*) FROM items\"}' http://$control:7000/v1/projects/notes/databases/main/query)\"; grep -qi 'no such table' <<<\"\$query_out\""

restore_resp="$(on_host "code=\$(curl -s -m 40 -o /tmp/restore.body -w '%{http_code}' -X POST http://$control:7000/v1/projects/notes/databases/main/restore -H 'Authorization: Bearer $OWNER' -H 'Content-Type: application/json' -d '{}'); echo \$code; cat /tmp/restore.body")"
check "restore job started" test "$(status_of "$restore_resp")" = 200
restore_run="$(body_of "$restore_resp" | json "d['run']")"
check "restore job succeeded" wait_job "$restore_run"
check "items table and rows are back after restore" \
  test "$(query_db "SELECT count(*) FROM items" | json "int(d['rows'][0][0])")" = 2

finish

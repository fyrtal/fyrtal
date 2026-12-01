#!/usr/bin/env bash
# Being told when something goes wrong: a deploy that failed, a job that
# failed, a service that keeps stopping, a month that passed its budget.
# Each is one message to the people who can act on it, not a stream of them.
#
# Usage: dev/try-notices.sh          run and clean up
#        KEEP=1 dev/try-notices.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
tmp="$(mktemp -d)"
outbox="$tmp/outbox"
: > "$outbox"
SMTP_PORT="${SMTP_PORT:-17095}"
python3 "$(dirname "$0")/smtp-stub.py" "$SMTP_PORT" "$outbox" &
smtp=$!
trap 'cleanup; kill "$smtp" 2>/dev/null; rm -rf "$tmp"' EXIT
CONTROL_ENV=(-e FYRTAL_SIGNUP=open -e FYRTAL_BILLING=true -e "FYRTAL_INVOICE_FROM=Example Cloud Ltd"
  -e "FYRTAL_SMTP_URL=smtp://host.docker.internal:$SMTP_PORT" -e "FYRTAL_MAIL_FROM=Example Cloud <hello@cloud.example>"
  -e "FYRTAL_CONSOLE_URL=http://localhost:$UI_PORT")
start_stack
B="http://localhost:$UI_PORT"
specs="$(dirname "$0")/specs"

as() {
  local who="$1" method="$2" path="$3" body="${4-}"
  local args=(-s -m 60 -o "$tmp/body" -w '%{http_code}' -X "$method" -b "$tmp/$who.jar" -c "$tmp/$who.jar" -H 'X-Fyrtal-Console: 1')
  case "$body" in
    "") ;;
    @*) args+=(-H 'Content-Type: text/plain' --data-binary "$body") ;;
    *)  args+=(-H 'Content-Type: application/json' --data-raw "$body") ;;
  esac
  : > "$tmp/body"
  curl "${args[@]}" "$B$path"; echo; cat "$tmp/body"
}
op() {
  local args=(-s -m 60 -o "$tmp/body" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $OWNER")
  [ -n "${3-}" ] && args+=(-H 'Content-Type: application/json' --data-raw "$3")
  : > "$tmp/body"
  curl "${args[@]}" "$B$2"; echo; cat "$tmp/body"
}
code() { status_of "$("$@")"; }
field() { body_of "$1" | json "$2"; }
sql() { docker exec "$db" psql -U postgres -Atc "$1"; }
# notices TO WORDS: how many messages to TO have WORDS in their subject.
notices() { python3 -c '
import json, sys
print(len([x for x in map(json.loads, open(sys.argv[1])) if x["to"] == sys.argv[2] and sys.argv[3] in x["subject"]]))' "$outbox" "$1" "$2" 2>/dev/null; }
# text_of TO WORDS: the text of the latest such message.
text_of() { python3 -c '
import json, sys
print([x for x in map(json.loads, open(sys.argv[1])) if x["to"] == sys.argv[2] and sys.argv[3] in x["subject"]][-1]["text"])' "$outbox" "$1" "$2" 2>/dev/null; }
# told TO WORDS COUNT: waits until COUNT such messages have arrived.
told() { for _ in $(seq 1 "${4:-60}"); do [ "$(notices "$1" "$2")" = "$3" ] && return 0; sleep 1; done; return 1; }
person() { printf '{"name":"%s","email":"%s","password":"%s","organization":"%s"}' "$1" "$2" "$3" "${4-}"; }
joins() {  # joins WHO NAME EMAIL ROLE: invited by Ada, with a link handed over
  local link; link="$(field "$(as ada POST /v1/invites "$(printf '{"role":"%s","note":"%s"}' "$4" "$1")")" "d['link']")"
  code as "$1" POST /v1/auth/signup "$(printf '{"name":"%s","email":"%s","password":"a long password for %s","invite":"%s"}' "$2" "$3" "$1" "$link")"
}

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. an organization with an owner, a developer and a viewer"
check "Ada signs up"                                    test "$(code as ada POST /v1/auth/signup "$(person Ada ada@example.com 'ada long password' acme)")" = 200
check "Bob joins as a developer"                        test "$(joins bob Bob bob@example.com developer)" = 200
check "Vi joins as a viewer"                            test "$(joins vi Vi vi@example.com viewer)" = 200
# Confirming addresses and filling in billing is not what this is about.
sql "update users set email_verified_at = now()" >/dev/null
check "who invoices go to is filled in, with a tiny budget" test "$(code as ada PUT /v1/billing/details '{"name":"Acme","address":"2 Mill Lane","budget":0.01}')" = 200
check "the account page offers the notices, switched on" test "$(field "$(as bob GET /v1/account)" "(d['mail'], d['notices'])")" = "(True, True)"

echo "==> 2. a deploy that fails"
sed 's/NAME/first/' "$specs/notices-bad.yaml" > "$tmp/first.yaml"
check "Bob deploys something that cannot start"         test "$(code as bob PUT /v1/projects/first/spec "@$tmp/first.yaml")" = 200
check "he is told that it failed"                       told bob@example.com "Deploy 1 of first failed" 1 120
check "with the reason and where to look"               grep -q "localhost:$UI_PORT/#/projects/first" <<<"$(text_of bob@example.com "Deploy 1 of first failed")"
check "nobody else is: he started it"                   test "$(notices ada@example.com "of first failed")" = 0
check "he tries again at once, and it fails again"      test "$(code as bob PUT /v1/projects/first/spec "@$tmp/first.yaml")" = 200
# Waited for as Bob: the project is in his organization, which the shared helper does not ask.
for _ in $(seq 1 90); do
  case "$(field "$(as bob GET /v1/projects/first)" "(d['deploy'] or {}).get('state')" 2>/dev/null)" in done|failed|cancelled) break ;; esac
  sleep 1
done
sleep 3
check "he is not told a second time so soon"            test "$(notices bob@example.com "of first failed")" = 1
token="$(field "$(as ada POST /v1/tokens '{"name":"ci","role":"developer"}')" "d['token']")"
sed 's/NAME/second/' "$specs/notices-bad.yaml" > "$tmp/second.yaml"
check "a pipeline's token deploys another that fails" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $token" -H 'Content-Type: text/plain' --data-binary "@$tmp/second.yaml" "$B/v1/projects/second/spec")" = 200
check "a program has no address, so the owner is told"  told ada@example.com "Deploy 1 of second failed" 1 120
check "and not the developer"                           test "$(notices bob@example.com "of second failed")" = 0

echo "==> 3. a service that keeps stopping"
check "a service that stops after a while is deployed"  test "$(code as ada PUT /v1/projects/noisy/spec "@$specs/notices.yaml")" = 200
check "the owner is told when it stops"                 told ada@example.com "flaky of noisy keeps stopping" 1 120
check "so is the developer"                             told bob@example.com "flaky of noisy keeps stopping" 1 20
check "with why it stopped"                             grep -q "exited with code 7" <<<"$(text_of ada@example.com "flaky of noisy keeps stopping")"
# Kept out of the function: the shell macOS ships misreads brackets and quotes nested in "$(...)".
twice='max([p.get("restarts") or 0 for p in d["pods"]] + [0]) >= 2'
# Asked as Ada: the project is in her organization, not the operators'.
restarted_twice() { test "$(field "$(as ada GET /v1/projects/noisy)" "$twice" 2>/dev/null)" = True; }
for _ in $(seq 1 60); do restarted_twice && break; sleep 1; done
check "it stops again"                                  restarted_twice
sleep 4
check "and they are told once, not every time"          test "$(notices ada@example.com "keeps stopping")$(notices bob@example.com "keeps stopping")" = 11
check "the viewer is told nothing of it"                test "$(notices vi@example.com "keeps stopping")$(notices vi@example.com "failed")" = 00

echo "==> 4. a job that fails"
check "Bob starts a job that fails"                     test "$(code as bob POST /v1/projects/noisy/jobs/broken/run)" = 200
check "the owner is told"                               told ada@example.com "Job broken of noisy failed" 1 120
check "and the developer"                               told bob@example.com "Job broken of noisy failed" 1 20
check "with how it ended"                               grep -q "exited with code 3" <<<"$(text_of ada@example.com "Job broken of noisy failed")"

echo "==> 5. someone who does not want them"
check "Bob switches the notices off"                    test "$(code as bob PUT /v1/account/notices '{"on":false}')" = 200
check "another job fails"                               test "$(code as ada POST /v1/projects/noisy/jobs/also-broken/run)" = 200
check "the owner is told"                               told ada@example.com "Job also-broken of noisy failed" 1 120
sleep 3
check "Bob is not"                                      test "$(notices bob@example.com "also-broken")" = 0
check "every notice says where to switch them off"      grep -q "localhost:$UI_PORT/#/account" <<<"$(text_of ada@example.com "Job also-broken")"

echo "==> 6. a month that passes its budget"
this="$(date -u +%Y-%m)"
# The project has now run since the month began. (On the first hours of a month this is still less than a cent.)
sql "update usage_periods set from_at = date_trunc('month', now()) - interval '1 month' where project = 'noisy' and job is null" >/dev/null
# What the installation does once an hour, done now. This month has not ended, so no invoice is written.
check "the hourly look at budgets is made"              test "$(code op POST /v1/invoices/issue "$(printf '{"period":"%s"}' "$this")")" = 409
check "the owner is told the month passed its budget"   told ada@example.com "acme has passed its budget for $this" 1 30
op POST /v1/invoices/issue "$(printf '{"period":"%s"}' "$this")" >/dev/null
sleep 3
check "once for the month, not every hour"              test "$(notices ada@example.com "passed its budget")" = 1
check "a developer is not told about money"             test "$(notices bob@example.com "passed its budget")" = 0

finish

#!/usr/bin/env bash
# Email: an address is confirmed before the first deploy, a forgotten password
# is replaced without anyone's help, and invitations, invoices and answers to
# tickets reach people. The mail server is a stand-in on this machine.
#
# Usage: dev/try-mail.sh          run and clean up
#        KEEP=1 dev/try-mail.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
tmp="$(mktemp -d)"
outbox="$tmp/outbox"
: > "$outbox"
SMTP_PORT="${SMTP_PORT:-17098}"
python3 "$(dirname "$0")/smtp-stub.py" "$SMTP_PORT" "$outbox" &
smtp=$!
trap 'cleanup; kill "$smtp" 2>/dev/null; rm -rf "$tmp"' EXIT
CONTROL_ENV=(-e FYRTAL_SIGNUP=open -e FYRTAL_BILLING=true -e "FYRTAL_INVOICE_FROM=Example Cloud Ltd"
  -e "FYRTAL_SMTP_URL=smtp://host.docker.internal:$SMTP_PORT" -e "FYRTAL_MAIL_FROM=Example Cloud <hello@cloud.example>"
  -e "FYRTAL_CONSOLE_URL=http://localhost:$UI_PORT" -e FYRTAL_SUPPORT_EMAIL=support@cloud.example)
start_stack
B="http://localhost:$UI_PORT"
specs="$(dirname "$0")/specs"

# as WHO METHOD PATH [JSON | @FILE]: a request with WHO's cookies; prints the status, then the body.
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
# mail TO EXPR: evaluates EXPR with `m`, the messages to TO in the order they arrived.
mail() { python3 -c '
import json, sys
m = [x for x in map(json.loads, open(sys.argv[1])) if x["to"] == sys.argv[2]]
print(eval(sys.argv[3]))' "$outbox" "$1" "$2" 2>/dev/null; }
# arrives TO COUNT: waits until COUNT messages to TO have arrived.
arrives() { for _ in $(seq 1 "${3:-20}"); do [ "$(mail "$1" "len(m)")" = "$2" ] && return 0; sleep 1; done; return 1; }
# The token at the end of the last link in a message.
token_in() { mail "$1" "m[$2]['text'].split('/#/$3/')[1].split()[0]"; }

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. an address is confirmed before the first deploy"
check "the installation says it sends email"            test "$(field "$(as nobody GET /v1/auth/config)" "d['mail']")" = True
check "Ada signs up"                                    test "$(code as ada POST /v1/auth/signup '{"name":"Ada","email":"ada@example.com","password":"ada long password","organization":"acme"}')" = 200
check "she is signed in at once, and told her address is not confirmed" test "$(field "$(as ada GET /v1/me)" "d['email_confirmed']")" = False
check "a message arrives at her address"                arrives ada@example.com 1
check "it is from the installation, by name"            test "$(mail ada@example.com "(m[0]['from'], m[0]['from_header'], m[0]['subject'])")" = "('hello@cloud.example', 'Example Cloud <hello@cloud.example>', 'Confirm your email address')"
check "it carries a date a mail program can read"       grep -qE "^[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} 20[0-9]{2} " <<<"$(mail ada@example.com "m[0]['date']")"
check "its link leads to the console"                   grep -q "http://localhost:$UI_PORT/#/verify/fyv_" <<<"$(mail ada@example.com "m[0]['text']")"
check "she fills in who invoices go to"                 test "$(code as ada PUT /v1/billing/details '{"name":"Acme GmbH","address":"2 Mill Lane"}')" = 200
check "a plan needs no confirmed address"               test "$(code as ada PUT '/v1/projects/shop/spec?dry_run=true' "@$specs/billing.yaml")" = 200
r="$(as ada PUT /v1/projects/shop/spec "@$specs/billing.yaml")"
check "a deploy does"                                   test "$(status_of "$r")" = 403
check "and says what to do"                             grep -q "confirm your email address" <<<"$(body_of "$r")"
check "a made-up link confirms nothing"                 test "$(code as nobody POST /v1/auth/verify '{"link":"fyv_0000"}')" = 404
first="$(token_in ada@example.com 0 verify)"
link_first="$(printf '{"link":"%s"}' "$first")"
check "she asks for the message again"                  test "$(field "$(as ada POST /v1/auth/verify/again)" "d['sent']")" = True
check "it arrives"                                      arrives ada@example.com 2
check "the first link no longer works"                  test "$(code as nobody POST /v1/auth/verify "$link_first")" = 404
second="$(token_in ada@example.com 1 verify)"
link_second="$(printf '{"link":"%s"}' "$second")"
check "the second does, without being signed in"        test "$(field "$(as nobody POST /v1/auth/verify "$link_second")" "d['email']")" = ada@example.com
check "and only once"                                   test "$(code as nobody POST /v1/auth/verify "$link_second")" = 404
check "her address counts as confirmed"                 test "$(field "$(as ada GET /v1/me)" "d['email_confirmed']")" = True
check "asking again sends nothing"                      test "$(field "$(as ada POST /v1/auth/verify/again)" "(d['confirmed'], d['sent'])")" = "(True, False)"
check "now the deploy goes through"                     test "$(code as ada PUT /v1/projects/shop/spec "@$specs/billing.yaml")" = 200
check "the operators' own organization was never asked" test "$(status_of "$(api PUT /v1/projects/shop/spec "$OWNER" /out/billing.yaml)")" = 200
check "nothing of a sent message's text is kept"        test "$(sql "select count(*) from emails where state = 'sent' and body <> ''")" = 0

echo "==> 2. a forgotten password"
check "asking for an unknown address looks the same as for a known one" \
  test "$(body_of "$(as nobody POST /v1/auth/forgot '{"email":"nobody@example.com"}')")" = "$(body_of "$(as nobody POST /v1/auth/forgot '{"email":"Ada@Example.com"}')")"
check "Ada gets a message"                              arrives ada@example.com 3
check "nobody else does"                                test "$(mail nobody@example.com "len(m)")" = 0
check "it is about a new password"                      test "$(mail ada@example.com "m[2]['subject']")" = "Set a new password"
reset="$(token_in ada@example.com 2 reset)"
# Built beforehand: the shell on a Mac misreads quotes within quotes within $( ).
body="$(printf '{"link":"%s","password":"ada new long password"}' "$reset")"
check "its link sets a new password"                    test "$(code as nobody POST /v1/auth/reset "$body")" = 200
check "the old password no longer signs in"             test "$(code as ada2 POST /v1/auth/signin '{"email":"ada@example.com","password":"ada long password"}')" = 401
check "the new one does"                                test "$(code as ada POST /v1/auth/signin '{"email":"ada@example.com","password":"ada new long password"}')" = 200
check "the request is on record"                        test "$(sql "select count(*) from audit_log where action = 'member.forgot-password' and target = 'ada@example.com'")" = 1
for _ in 1 2 3 4 5; do as nobody POST /v1/auth/forgot '{"email":"ada@example.com"}' >/dev/null; done
sleep 3
check "asking over and over does not flood her"         test "$(mail ada@example.com "len(m)")" = 4
check "and still answers the same"                      test "$(code as nobody POST /v1/auth/forgot '{"email":"ada@example.com"}')" = 200

echo "==> 3. an invitation by email"
invited="$(as ada POST /v1/invites '{"role":"developer","email":"Bob@Example.com"}')"
check "Ada invites Bob by his address"                  test "$(field "$invited" "d['emailed']")" = True
check "an address that is none is refused"              test "$(code as ada POST /v1/invites '{"role":"developer","email":"not an address"}')" = 422
check "Bob gets the invitation"                         arrives bob@example.com 1
check "it says who invites him to what"                 grep -q "ada@example.com invites you to the organization acme as developer" <<<"$(mail bob@example.com "m[0]['text']")"
join="$(token_in bob@example.com 0 join)"
body="$(printf '{"name":"Bob","email":"bob@example.com","password":"bob long password","invite":"%s"}' "$join")"
check "Bob joins through the link"                      test "$(code as bob POST /v1/auth/signup "$body")" = 200
check "he is asked to confirm his address too"          arrives bob@example.com 2
check "an invitation without an address is a link to hand over, as before" test "$(field "$(as ada POST /v1/invites '{"role":"viewer","note":"for Cy"}')" "(d['emailed'], d['link'][:4])")" = "(False, 'fyi_')"

echo "==> 4. an invoice"
for _ in $(seq 1 40); do [ "$(field "$(as ada GET /v1/projects/shop)" "(d['deploy'] or {}).get('state')")" = done ] && break; sleep 2; done
sql "update usage_periods set from_at = date_trunc('month', now()) - interval '2 months' where org_id = (select id from organizations where name = 'acme')" >/dev/null
last="$(python3 -c "import datetime; d = datetime.datetime.now(datetime.timezone.utc).replace(day=1); print((d - datetime.timedelta(days=1)).strftime('%Y-%m'))")"
before="$(mail ada@example.com "len(m)")"
body="$(printf '{"period":"%s"}' "$last")"
issued="$(op POST /v1/invoices/issue "$body")"
number="$(field "$issued" "d['issued'][0]")"
check "last month's invoice is issued"                  test -n "$number"
check "Ada, the owner, is told"                         arrives ada@example.com $((before + 1))
check "with its number, its month and its total"        test "$(mail ada@example.com "(m[-1]['subject'], 'Total:' in m[-1]['text'], 'EUR' in m[-1]['text'])")" = "('Invoice $number for $last', True, True)"
check "Bob, a developer, is not"                        test "$(mail bob@example.com "len(m)")" = 2

echo "==> 5. support"
made="$(as bob POST /v1/tickets '{"subject":"Среда не отговаря","body":"It stopped answering."}')"
id="$(field "$made" "d['id']")"
check "Bob opens a ticket"                              test "$(status_of "$made")" = 200
check "the support address is told"                     arrives support@cloud.example 1
check "with the organization and the subject, whatever alphabet it is in" test "$(mail support@cloud.example "m[0]['subject']")" = "[acme] Среда не отговаря"
check "and a link to the ticket"                        grep -q "/#/support/$id" <<<"$(mail support@cloud.example "m[0]['text']")"
check "support answers"                                 test "$(code op POST "/v1/tickets/$id/messages" '{"body":"Looking into it."}')" = 200
check "Bob, who asked, gets a message"                  arrives bob@example.com 3
check "it names his request"                            test "$(mail bob@example.com "m[2]['subject']")" = "An answer to: Среда не отговаря"
check "Ada does not: it was not her request"            test "$(mail ada@example.com "len(m)")" = $((before + 1))
check "Bob writes back"                                 test "$(code as bob POST "/v1/tickets/$id/messages" '{"body":"Thanks."}')" = 200
check "support is told again"                           arrives support@cloud.example 2

echo "==> 6. a mail server that is busy"
touch "$outbox.refuse"
check "Ada invites Cy while the mail server turns messages down" test "$(code as ada POST /v1/invites '{"role":"viewer","email":"cy@example.com"}')" = 200
sleep 3
check "nothing arrives"                                 test "$(mail cy@example.com "len(m)")" = 0
check "the message waits, with what the server said"    test "$(sql "select state, last_error like '%451%' from emails where to_address = 'cy@example.com'")" = "waiting|t"
rm -f "$outbox.refuse"
check "a minute later it is tried again and arrives"    arrives cy@example.com 1 90

finish

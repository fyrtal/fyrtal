#!/usr/bin/env bash
# Support: a customer writes a ticket, the people who run the installation
# answer it, and neither sees what is not theirs.
#
# Usage: dev/try-support.sh          run and clean up
#        KEEP=1 dev/try-support.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
trap 'cleanup; rm -rf "$tmp"' EXIT
tmp="$(mktemp -d)"
CONTROL_ENV=(-e FYRTAL_SIGNUP=open)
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
# op METHOD PATH [JSON]: a request by the operators' token.
op() {
  local args=(-s -m 60 -o "$tmp/body" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $OWNER")
  [ -n "${3-}" ] && args+=(-H 'Content-Type: application/json' --data-raw "$3")
  : > "$tmp/body"
  curl "${args[@]}" "$B$2"; echo; cat "$tmp/body"
}
code() { status_of "$("$@")"; }
field() { body_of "$1" | json "$2"; }

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish
check "Ada signs up" test "$(code as ada POST /v1/auth/signup '{"name":"Ada","email":"ada@example.com","password":"ada long password","organization":"acme"}')" = 200
check "Bob signs up" test "$(code as bob POST /v1/auth/signup '{"name":"Bob","email":"bob@example.com","password":"bob long password","organization":"bobs"}')" = 200
check "Ada deploys a project" test "$(code as ada PUT /v1/projects/shop/spec "@$specs/billing.yaml")" = 200
for _ in $(seq 1 40); do [ "$(field "$(as ada GET /v1/projects/shop)" "(d['deploy'] or {}).get('state')")" = done ] && break; sleep 2; done

echo "==> 1. writing a ticket"
check "a ticket needs a subject"                        test "$(code as ada POST /v1/tickets '{"subject":" ","body":"help"}')" = 422
check "and a message"                                   test "$(code as ada POST /v1/tickets '{"subject":"help","body":""}')" = 422
check "it cannot be about a project that is not hers"   test "$(code as ada POST /v1/tickets '{"subject":"help","body":"it fails","project":"nope"}')" = 404
made="$(as ada POST /v1/tickets '{"subject":"The page answers slowly","body":"Since this morning.\nNothing was deployed.","project":"shop"}')"
id="$(field "$made" "d['id']")"
check "Ada writes a ticket about her project"           test "$(status_of "$made")" = 200
check "it waits for support"                            test "$(field "$(as ada GET /v1/tickets)" "[(t['subject'], t['state'], t['project'], t['messages']) for t in d['tickets']]")" = "[('The page answers slowly', 'open', 'shop', 1)]"
check "nothing waits for Ada"                           test "$(field "$(as ada GET /v1/me)" "d['tickets_waiting']")" = 0

echo "==> 2. the other side"
check "one ticket waits for the operators"              test "$(field "$(op GET /v1/me)" "d['tickets_waiting']")" = 1
check "they see it with the organization it is from"    test "$(field "$(op GET /v1/tickets)" "(d['support'], [(t['id'], t['organization']) for t in d['tickets']])")" = "(True, [($id, 'acme')])"
seen="$(op GET "/v1/tickets/$id")"
check "they read the message as written, line breaks and all" test "$(field "$seen" "d['messages'][0]['body']")" = "Since this morning.
Nothing was deployed."
check "and see the project as it was: its pod and its deploy" test "$(field "$seen" "(d['context']['deploy']['state'], [p['service'] for p in d['context']['pods']], d['context']['reserved']['cpu'])")" = "('done', ['web'], 0.2)"
check "the operators answer"                            test "$(code op POST "/v1/tickets/$id/messages" '{"body":"A neighbour was busy. We moved it."}')" = 200
check "now it waits for Ada"                            test "$(field "$(as ada GET /v1/me)" "d['tickets_waiting']")" = 1
check "and for the operators no longer"                 test "$(field "$(op GET /v1/me)" "d['tickets_waiting']")" = 0
mine="$(as ada GET "/v1/tickets/$id")"
check "Ada reads the answer, signed by support and not by a name" test "$(field "$mine" "[(m['author'], m['from_support']) for m in d['messages']]")" = "[('ada@example.com', False), ('Support', True)]"
check "the project's state that went along is not shown back to her" test "$(field "$mine" "'context' in d")" = False
check "the operators see who of them answered"          test "$(field "$(op GET "/v1/tickets/$id")" "d['messages'][1]['author']")" = bootstrap

echo "==> 3. what is not theirs"
check "Bob sees no tickets"                             test "$(field "$(as bob GET /v1/tickets)" "len(d['tickets'])")" = 0
check "he cannot read Ada's"                            test "$(code as bob GET "/v1/tickets/$id")" = 404
check "nor write in it"                                 test "$(code as bob POST "/v1/tickets/$id/messages" '{"body":"me too"}')" = 404
check "nor close it"                                    test "$(code as bob POST "/v1/tickets/$id/close")" = 404
check "without signing in there are no tickets"         test "$(code as nobody GET /v1/tickets)" = 401

echo "==> 4. the rest of a ticket's life"
check "Ada writes back"                                 test "$(field "$(as ada POST "/v1/tickets/$id/messages" '{"body":"Fast again, thank you."}')" "d['state']")" = open
check "the operators close it"                          test "$(field "$(op POST "/v1/tickets/$id/close")" "d['state']")" = closed
check "a closed ticket waits for nobody"                test "$(field "$(op GET /v1/me)" "d['tickets_waiting']")$(field "$(as ada GET /v1/me)" "d['tickets_waiting']")" = 00
check "writing in it opens it again"                    test "$(field "$(as ada POST "/v1/tickets/$id/messages" '{"body":"It is slow again."}')" "d['state']")" = open
check "the list can be asked for one state"             test "$(field "$(op GET '/v1/tickets?state=closed')" "len(d['tickets'])")$(field "$(op GET '/v1/tickets?state=open')" "len(d['tickets'])")" = 01
check "the operators can write a ticket of their own, which is not from support" \
  test "$(field "$(op GET "/v1/tickets/$(field "$(op POST /v1/tickets '{"subject":"Note to self","body":"check the pool"}')" "d['id']")")" "(d['organization'], d['support'], d['messages'][0]['from_support'])")" = "('default', False, False)"
made="$(as ada POST /v1/tokens '{"name":"ci","role":"developer","project":"shop"}')"
token="$(field "$made" "d['token']")"
check "a token held to one project reaches no tickets"  test "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" "$B/v1/tickets")" = 403

finish

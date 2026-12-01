#!/usr/bin/env bash
# People and organizations: signing up, signing in, what one organization can
# see of another, invitations, roles, API tokens and limits.
#
# The checks speak to the console's port from this machine and keep cookies,
# the way a browser does.
#
# Usage: dev/try-accounts.sh          run and clean up
#        KEEP=1 dev/try-accounts.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
trap 'cleanup; rm -rf "$tmp"' EXIT
tmp="$(mktemp -d)"
# Anyone may sign up; a new organization may reserve one vCPU.
CONTROL_ENV=(-e FYRTAL_SIGNUP=open -e FYRTAL_APPS_DOMAIN=apps.fyrtal.test -e FYRTAL_NEW_ORG_CPU=1)
start_stack
B="http://localhost:$UI_PORT"
specs="$(dirname "$0")/specs"

# as WHO METHOD PATH [JSON | @FILE]: a request with WHO's cookies, as the console sends it.
# Prints the status, then the body.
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
# with_token TOKEN METHOD PATH: a request by API token, without cookies.
with_token() { curl -s -m 30 -o "$tmp/body" -w '%{http_code}' -X "$2" -H "Authorization: Bearer $1" "$B$3"; echo; cat "$tmp/body"; }
code() { status_of "$("$@")"; }
field() { body_of "$1" | json "$2"; }
person() { printf '{"name":"%s","email":"%s","password":"%s","organization":"%s"}' "$1" "$2" "$3" "${4-}"; }

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. signing up"
check "the installation says that anyone may sign up"  test "$(field "$(as nobody GET /v1/auth/config)" "d['signup']")" = open
check "nobody is signed in to begin with"              test "$(code as ada GET /v1/me)" = 401
check "an address that is none is refused"             test "$(code as x POST /v1/auth/signup "$(person Ada not-an-address 'long enough password' acme)")" = 422
check "a short password is refused"                    test "$(code as x POST /v1/auth/signup "$(person Ada ada@example.com short acme)")" = 422
check "a reserved organization name is refused"        test "$(code as x POST /v1/auth/signup "$(person Ada ada@example.com 'long enough password' console)")" = 422
check "Ada signs up with an organization"              test "$(code as ada POST /v1/auth/signup "$(person Ada Ada@Example.com 'ada long password' acme)")" = 200
me="$(as ada GET /v1/me)"
check "she is signed in as its owner"                  test "$(field "$me" "(d['name'], d['organization'], d['role'], d['person'], d['operator'])")" = "('ada@example.com', 'acme', 'owner', True, False)"
check "the session cookie is hidden from scripts"      grep -q '#HttpOnly_localhost' "$tmp/ada.jar"
check "the cookie alone, as another site would send it, is not a session" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -b "$tmp/ada.jar" "$B/v1/me")" = 401
check "the same address cannot sign up twice"          test "$(code as x POST /v1/auth/signup "$(person Ada ada@example.com 'another password' other)")" = 409
check "an organization name that is taken is refused"  test "$(code as x POST /v1/auth/signup "$(person Eve eve@example.com 'eve long password' acme)")" = 409

echo "==> 2. signing in"
login() { printf '{"email":"%s","password":"%s"}' "$1" "$2"; }
check "a wrong password is refused"                    test "$(code as x POST /v1/auth/signin "$(login ada@example.com 'not her password')")" = 401
r1="$(body_of "$(as x POST /v1/auth/signin "$(login ada@example.com wrong-password)")")"
r2="$(body_of "$(as x POST /v1/auth/signin "$(login ghost@example.com wrong-password)")")"
check "an unknown address gets the same answer"        test "$r1" = "$r2"
check "the right password signs in, on another device" test "$(code as ada2 POST /v1/auth/signin "$(login ada@example.com 'ada long password')")" = 200
for _ in 1 2 3 4 5; do as x POST /v1/auth/signin "$(login mallory@example.com guess)" >/dev/null; done
check "after five wrong passwords the address pauses"  test "$(code as x POST /v1/auth/signin "$(login mallory@example.com guess)")" = 429
check "other addresses are not paused with it"         test "$(code as ada3 POST /v1/auth/signin "$(login ada@example.com 'ada long password')")" = 200

echo "==> 3. one organization cannot see another"
check "the operators deploy a project"                 test "$(status_of "$(api PUT /v1/projects/shop/spec "$OWNER" /out/accounts-shop.yaml)")" = 200
check "Ada sees none of it"                            test "$(field "$(as ada GET /v1/projects)" "len(d['projects'])")" = 0
check "nor by its name"                                test "$(code as ada GET /v1/projects/shop)" = 404
for path in /v1/hosts /v1/zones /v1/volumes /v1/organizations; do
  check "an owner who is no operator is refused $path" test "$(code as ada GET "$path")" = 403
done
check "but she can ask which zones exist"               test "$(field "$(as ada GET /v1/zone-names)" "d['zones']")" = "['dev-1']"
check "Ada deploys a project with the same name"       test "$(code as ada PUT /v1/projects/shop/spec "@$specs/accounts-shop.yaml")" = 200
check "its hostname carries her organization"          test "$(field "$(as ada GET /v1/projects/shop)" "[h['hostname'] for h in d['hostnames']]")" = "['web-shop-acme.apps.fyrtal.test']"
check "the operators' keeps the plain one"             test "$(body_of "$(api GET /v1/projects/shop)" | json "[h['hostname'] for h in d['hostnames']]")" = "['web-shop.apps.fyrtal.test']"
check "her audit log has her entries only"             test "$(field "$(as ada GET /v1/audit)" "sorted({e['actor'] for e in d['entries']})")" = "['ada@example.com']"
check "the operators' has none of hers"                test "$(body_of "$(api GET /v1/audit)" | json "any(e['actor']=='ada@example.com' for e in d['entries'])")" = False

echo "==> 4. limits"
r="$(as ada PUT /v1/projects/big/spec "@$specs/accounts-big.yaml")"
check "a project past the organization's limit is refused" test "$(status_of "$r")" = 409
check "with the figures that explain why"              grep -q "1.7 vCPU of CPU.*limit is 1 vCPU" <<<"$(body_of "$r")"
check "Ada cannot raise her own limit"                 test "$(code as ada PUT /v1/organizations/acme/limit '{"cpu":8}')" = 403
on_host 'printf %s "{\"cpu\":4,\"memory_mb\":8192,\"volume_mb\":null}" > /tmp/limit.json'
check "an operator raises it" \
  test "$(docker exec "$host" curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $OWNER" -H 'Content-Type: application/json' --data-binary @/tmp/limit.json "http://$control:7000/v1/organizations/acme/limit")" = 200
check "and the project is accepted"                    test "$(code as ada PUT /v1/projects/big/spec "@$specs/accounts-big.yaml")" = 200
check "operators see what each organization reserves"  test "$(body_of "$(api GET /v1/organizations)" | json "[(o['name'], o['projects'], o['limit']['cpu']) for o in d['organizations']]")" = "[('default', 1, None), ('acme', 2, 4.0)]"

echo "==> 5. invitations and roles"
invite="$(as ada POST /v1/invites '{"role":"developer","note":"bob"}')"
link="$(field "$invite" "d['link']")"
check "Ada makes an invitation"                        test "$(status_of "$invite")" = 200
check "the link says what it is for"                   test "$(field "$(as nobody GET "/v1/auth/links/$link")" "(d['organization'], d['role'])")" = "('acme', 'developer')"
# Built outside the checks: the shell macOS ships does not read escaped quotes inside "$(...)" reliably.
joining="$(printf '{"name":"Bob","email":"bob@example.com","password":"bob long password","invite":"%s"}' "$link")"
check "Bob signs up with it"                           test "$(code as bob POST /v1/auth/signup "$joining")" = 200
check "and is a developer in Ada's organization"       test "$(field "$(as bob GET /v1/me)" "(d['organization'], d['role'])")" = "('acme', 'developer')"
check "the link does not work a second time"           test "$(code as nobody GET "/v1/auth/links/$link")" = 404
check "a developer sees the projects"                  test "$(field "$(as bob GET /v1/projects)" "len(d['projects'])")" = 2
check "but invites nobody"                             test "$(code as bob POST /v1/invites '{"role":"viewer"}')" = 403
bob="$(field "$(as ada GET /v1/members)" "[m['id'] for m in d['members'] if m['email']=='bob@example.com'][0]")"
ada="$(field "$(as ada GET /v1/members)" "[m['id'] for m in d['members'] if m['you']][0]")"
check "nor changes roles"                              test "$(code as bob PUT "/v1/members/$ada" '{"role":"viewer"}')" = 403
check "a developer may deploy"                         test "$(code as bob PUT '/v1/projects/shop/spec?dry_run=true' "@$specs/accounts-shop.yaml")" = 200
check "Ada makes Bob a viewer"                         test "$(code as ada PUT "/v1/members/$bob" '{"role":"viewer"}')" = 200
check "and his open session may deploy no longer"      test "$(code as bob PUT '/v1/projects/shop/spec?dry_run=true' "@$specs/accounts-shop.yaml")" = 403
check "the only owner cannot step down"                test "$(code as ada PUT "/v1/members/$ada" '{"role":"developer"}')" = 409
check "nor leave"                                      test "$(code as ada DELETE "/v1/members/$ada")" = 409

echo "==> 6. API tokens"
check "a viewer cannot make a token that may deploy"   test "$(code as bob POST /v1/tokens '{"name":"ci","role":"developer"}')" = 403
made="$(as ada POST /v1/tokens '{"name":"ci","role":"developer"}')"
token="$(field "$made" "d['token']")"
check "Ada makes a token for a pipeline"               test "$(status_of "$made")" = 200
check "it acts for her organization with its own role" test "$(field "$(with_token "$token" GET /v1/me)" "(d['name'], d['organization'], d['role'], d['person'])")" = "('ci', 'acme', 'developer', False)"
check "a token is no person: it changes no password"   test "$(status_of "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $token" -H 'Content-Type: application/json' --data-raw '{"current":"a","new":"long enough password"}' "$B/v1/auth/password")")" = 403
check "Bob does not see Ada's token"                   test "$(field "$(as bob GET /v1/tokens)" "len(d['tokens'])")" = 0
id="$(field "$made" "d['id']")"
check "nor can he revoke it"                           test "$(code as bob DELETE "/v1/tokens/$id")" = 404
check "Ada revokes it"                                 test "$(code as ada DELETE "/v1/tokens/$id")" = 200
check "and it stops working at once"                   test "$(code with_token "$token" GET /v1/me)" = 401

echo "==> 7. passwords"
reset="$(field "$(as ada POST "/v1/members/$bob/reset")" "d['link']")"
check "Ada makes a link for Bob's new password"        test -n "$reset"
resetting="$(printf '{"link":"%s","password":"bob newer password"}' "$reset")"
check "Bob sets one with it"                           test "$(code as nobody POST /v1/auth/reset "$resetting")" = 200
check "his old session is over"                        test "$(code as bob GET /v1/me)" = 401
check "the old password is too"                        test "$(code as bob POST /v1/auth/signin "$(login bob@example.com 'bob long password')")" = 401
check "the new one signs him in"                       test "$(code as bob POST /v1/auth/signin "$(login bob@example.com 'bob newer password')")" = 200
check "Ada changes her own, knowing the current one"   test "$(code as ada POST /v1/auth/password '{"current":"ada long password","new":"ada newer password"}')" = 200
check "her other sessions are signed out"              test "$(code as ada2 GET /v1/me)" = 401
check "the one she used is not"                        test "$(code as ada GET /v1/me)" = 200
check "a wrong current password changes nothing"       test "$(code as ada POST /v1/auth/password '{"current":"nope","new":"ada newest password"}')" = 403

echo "==> 8. more than one organization"
check "Bob starts an organization of his own"          test "$(code as bob POST /v1/organizations '{"organization":"bobs"}')" = 200
check "and is its owner, with nothing in it"           test "$(field "$(as bob GET /v1/me)" "(d['organization'], d['role'], len(d['organizations']))")" = "('bobs', 'owner', 2)"
check "he switches back to Ada's"                      test "$(code as bob POST /v1/auth/switch '{"organization":"acme"}')" = 200
check "where he is still a viewer"                     test "$(field "$(as bob GET /v1/me)" "(d['organization'], d['role'])")" = "('acme', 'viewer')"
check "he cannot switch to one he is not in"           test "$(code as bob POST /v1/auth/switch '{"organization":"default"}')" = 404
check "Ada can no longer reset the password of someone who is also elsewhere" test "$(code as ada POST "/v1/members/$bob/reset")" = 409
check "Ada removes Bob"                                test "$(code as ada DELETE "/v1/members/$bob")" = 200
check "his session in her organization is over"        test "$(code as bob GET /v1/me)" = 401
check "he signs in again, into his own"                test "$(code as bob POST /v1/auth/signin "$(login bob@example.com 'bob newer password')")" = 200
check "and sees nothing of Ada's"                      test "$(field "$(as bob GET /v1/me)" "(d['organization'], len(d['organizations']))")" = "('bobs', 1)"

echo "==> 9. asking to delete an account"
sql() { docker exec "$db" psql -U postgres -Atc "$1"; }
on_delete() { field "$(as "$1" GET /v1/account)" "[(o['name'], o['on_delete']) for o in d['organizations']]"; }
ask() { as "$1" POST /v1/account/delete "$(printf '{"password":"%s"}' "$2")"; }
# The wait is a week; the checks move the date instead of waiting.
due_now() { sql "UPDATE users SET delete_after = now() WHERE email = '$1'" >/dev/null; }
gone() { test "$(sql "SELECT count(*) FROM users WHERE email = '$1'")" = 0; }
kept() { test "$(sql "SELECT count(*) FROM users WHERE email = '$1' AND delete_after IS NULL")" = 1; }
wait_for() { for _ in $(seq 1 45); do "$@" && return 0; sleep 1; done; return 1; }

check "Ada's account shows who she is"                 test "$(field "$(as ada GET /v1/account)" "(d['name'], d['email'], d['delete_after'])")" = "('Ada', 'ada@example.com', None)"
check "and that her organization's project is in the way" test "$(on_delete ada)" = "[('acme', 'blocked')]"
check "so asking is refused"                           test "$(code ask ada 'ada newer password')" = 409
made="$(as bob POST /v1/tokens '{"name":"left-behind","role":"developer"}')"
bobs_token="$(field "$made" "d['token']")"
check "Bob's organization has a token"                 test "$(code with_token "$bobs_token" GET /v1/me)" = 200
check "an API token has no account to look at"         test "$(code with_token "$bobs_token" GET /v1/account)" = 403
invite="$(as bob POST /v1/invites '{"role":"developer","note":"cy"}')"
joining="$(printf '{"name":"Cy","email":"cy@example.com","password":"cy long password","invite":"%s"}' "$(field "$invite" "d['link']")")"
check "Cy joins Bob's organization"                    test "$(code as cy POST /v1/auth/signup "$joining")" = 200
check "Bob, the only owner among two, cannot ask"      test "$(on_delete bob)" = "[('bobs', 'blocked')]"
check "the refusal says what to do"                    grep -q "only owner of bobs" <<<"$(ask bob 'bob newer password')"
check "Cy would just leave"                            test "$(on_delete cy)" = "[('bobs', 'leave')]"
check "a wrong password asks for nothing"              test "$(code ask cy 'not his password')" = 403
check "Cy asks for his account to be deleted"          test "$(code ask cy 'cy long password')" = 200
check "it is not deleted: he is still signed in"       test "$(code as cy GET /v1/me)" = 200
check "and is told when it will be, a week from now"   test "$(field "$(as cy GET /v1/me)" "6.9 < (d['delete_after'] - __import__('time').time()) / 86400 < 7.1")" = True
sleep 25
check "it is left alone while the week runs"           test "$(code as cy GET /v1/me)" = 200
check "he takes the request back"                      test "$(code as cy POST /v1/account/keep)" = 200
check "and nothing is pending"                         test "$(field "$(as cy GET /v1/me)" "d['delete_after']")" = None
check "he asks again"                                  test "$(code ask cy 'cy long password')" = 200
due_now cy@example.com
check "when the week is over the account is deleted"   wait_for gone cy@example.com
check "his session is over"                            test "$(code as cy GET /v1/me)" = 401
check "and he cannot sign in"                          test "$(code as cy POST /v1/auth/signin "$(login cy@example.com 'cy long password')")" = 401
check "Bob's organization lost a member, not more"     test "$(field "$(as bob GET /v1/members)" "[m['email'] for m in d['members']]")" = "['bob@example.com']"
check "its audit log has the request and the deletion" test "$(field "$(as bob GET /v1/audit)" "sorted({e['action'] for e in d['entries'] if e['action'].startswith('account.')})")" = "['account.delete', 'account.delete-request', 'account.keep']"
check "alone again, Bob's organization would be closed" test "$(on_delete bob)" = "[('bobs', 'close')]"
check "Bob asks"                                       test "$(code ask bob 'bob newer password')" = 200
check "then deploys a project after all"               test "$(code as bob PUT /v1/projects/shop/spec "@$specs/accounts-shop.yaml")" = 200
due_now bob@example.com
check "with a project in the way the request is dropped" wait_for kept bob@example.com
check "and he is still there"                          test "$(code as bob GET /v1/me)" = 200
check "he deletes the project"                         test "$(code as bob DELETE /v1/projects/shop)" = 200
gone_project() { test "$(code as bob GET /v1/projects/shop)" = 404; }
check "which goes"                                     wait_for gone_project
check "and asks once more"                             test "$(code ask bob 'bob newer password')" = 200
due_now bob@example.com
check "this time the account is deleted"               wait_for gone bob@example.com
check "he cannot sign in"                              test "$(code as bob POST /v1/auth/signin "$(login bob@example.com 'bob newer password')")" = 401
check "the token of his organization is gone"          test "$(code with_token "$bobs_token" GET /v1/me)" = 401
check "the operators see the organization as closed"   test "$(body_of "$(api GET /v1/organizations)" | json "[(o['members'], o['closed']) for o in d['organizations'] if o['name']=='bobs']")" = "[(0, True)]"
check "Ada's is not"                                   test "$(body_of "$(api GET /v1/organizations)" | json "[o['closed'] for o in d['organizations'] if o['name']=='acme']")" = "[False]"
check "its name is not given to anyone else"           test "$(code as x POST /v1/auth/signup "$(person Eve eve@example.com 'eve long password' bobs)")" = 409
check "Bob's address can sign up afresh"               test "$(code as bob POST /v1/auth/signup "$(person Bob bob@example.com 'bob third password' bobs-again)")" = 200

echo "==> 10. a second factor at sign-in"
# The code an authenticator app would show for a secret: totp SECRET [STEPS-FROM-NOW]
totp() {
  python3 - "$1" "${2-0}" <<'PY'
import base64, hashlib, hmac, struct, sys, time
secret = base64.b32decode(sys.argv[1] + "=" * (-len(sys.argv[1]) % 8))
mac = hmac.new(secret, struct.pack(">Q", int(time.time()) // 30 + int(sys.argv[2])), hashlib.sha1).digest()
at = mac[-1] & 15
print("%06d" % ((struct.unpack(">I", mac[at:at + 4])[0] & 0x7fffffff) % 1000000))
PY
}
with_code() { printf '{"email":"%s","password":"%s","code":"%s"}' "$1" "$2" "$3"; }
check "Dora signs up"                                  test "$(code as dora POST /v1/auth/signup "$(person Dora dora@example.com 'dora long password' doras)")" = 200
check "her account has no second factor"               test "$(field "$(as dora GET /v1/account)" "d['second_factor']")" = False
check "setting one up needs her password"              test "$(code as dora POST /v1/account/second-factor/start '{"password":"not hers"}')" = 403
started="$(as dora POST /v1/account/second-factor/start '{"password":"dora long password"}')"
secret="$(field "$started" "d['secret']")"
check "she is shown a secret, as text and as a QR code" test "$(field "$started" "(len(d['secret']), d['uri'].startswith('otpauth://totp/Fyrtal:dora@example.com?secret=' + d['secret']), len(d['qr']) == len(d['qr'][0]) > 20)")" = "(32, True, True)"
check "until a code confirms it, nothing has changed"  test "$(code as dora2 POST /v1/auth/signin "$(login dora@example.com 'dora long password')")" = 200
check "a wrong code does not switch it on"             test "$(code as dora POST /v1/account/second-factor/confirm '{"code":"000000"}')" = 422
confirmed="$(as dora POST /v1/account/second-factor/confirm "$(printf '{"code":"%s"}' "$(totp "$secret")")")"
check "the code from her app does"                     test "$(status_of "$confirmed")" = 200
recovery="$(field "$confirmed" "d['recovery_codes'][0]")"
second="$(field "$confirmed" "d['recovery_codes'][1]")"
check "she gets eight recovery codes"                  test "$(field "$confirmed" "len(set(d['recovery_codes']))")" = 8
check "her other session is signed out"                test "$(code as dora2 GET /v1/me)" = 401
check "the one she used is not"                        test "$(code as dora GET /v1/me)" = 200
check "the account says the second factor is on"       test "$(field "$(as dora GET /v1/account)" "(d['second_factor'], d['recovery_codes_left'])")" = "(True, 8)"
check "the secret is not kept in the clear"            test "$(sql "SELECT count(*) FROM users WHERE email = 'dora@example.com' AND totp_secret LIKE '%$secret%'")" = 0
r="$(as dora3 POST /v1/auth/signin "$(login dora@example.com 'dora long password')")"
check "the password alone no longer signs in"          test "$(status_of "$r")" = 401
check "the answer asks for the code"                   test "$(field "$r" "d['second_factor']")" = True
check "no session was made"                            test "$(code as dora3 GET /v1/me)" = 401
check "a wrong password is not asked for a code"       test "$(field "$(as dora3 POST /v1/auth/signin "$(login dora@example.com 'wrong password 1')")" "d.get('second_factor')")" = None
check "a wrong code is refused"                        test "$(code as dora3 POST /v1/auth/signin "$(with_code dora@example.com 'dora long password' 000000)")" = 401
# The step after the one used to confirm: a code is good once.
next="$(totp "$secret" 1)"
check "password and code sign in"                      test "$(code as dora3 POST /v1/auth/signin "$(with_code dora@example.com 'dora long password' "$next")")" = 200
check "the same code does not work a second time"      test "$(code as dora4 POST /v1/auth/signin "$(with_code dora@example.com 'dora long password' "$next")")" = 401
check "a recovery code signs in without the device"    test "$(code as dora4 POST /v1/auth/signin "$(with_code dora@example.com 'dora long password' "$recovery")")" = 200
check "it works once"                                  test "$(code as dora5 POST /v1/auth/signin "$(with_code dora@example.com 'dora long password' "$recovery")")" = 401
check "and seven are left"                             test "$(field "$(as dora GET /v1/account)" "d['recovery_codes_left']")" = 7
check "an API token is not asked for a code"           test "$(code with_token "$(field "$(as dora POST /v1/tokens '{"name":"ci","role":"developer"}')" "d['token']")" GET /v1/me)" = 200
check "switching it off needs the password"            test "$(code as dora POST /v1/account/second-factor/off "$(printf '{"password":"nope","code":"%s"}' "$second")")" = 403
check "and a code"                                     test "$(code as dora POST /v1/account/second-factor/off '{"password":"dora long password","code":"000000"}')" = 403
check "with both it is switched off"                   test "$(code as dora POST /v1/account/second-factor/off "$(printf '{"password":"dora long password","code":"%s"}' "$second")")" = 200
check "the password alone signs in again"              test "$(code as dora5 POST /v1/auth/signin "$(login dora@example.com 'dora long password')")" = 200
check "the old recovery codes are gone"                test "$(sql "SELECT count(*) FROM recovery_codes")" = 0
# Someone who lost device and codes: an operator clears it.
started="$(as dora POST /v1/account/second-factor/start '{"password":"dora long password"}')"
secret="$(field "$started" "d['secret']")"
check "she sets one up again"                          test "$(code as dora POST /v1/account/second-factor/confirm "$(printf '{"code":"%s"}' "$(totp "$secret")")")" = 200
check "an owner who is no operator cannot clear it"    test "$(code as ada POST /v1/users/second-factor/clear '{"email":"dora@example.com"}')" = 403
on_host 'printf %s "{\"email\":\"dora@example.com\"}" > /tmp/clear.json'
check "an operator can" \
  test "$(docker exec "$host" curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $OWNER" -H 'Content-Type: application/json' --data-binary @/tmp/clear.json "http://$control:7000/v1/users/second-factor/clear")" = 200
check "her sessions ended with it"                     test "$(code as dora GET /v1/me)" = 401
check "and the password alone signs her in"            test "$(code as dora POST /v1/auth/signin "$(login dora@example.com 'dora long password')")" = 200
check "her organization's audit log has it all"        test "$(field "$(as dora GET /v1/audit)" "sorted({e['action'] for e in d['entries'] if 'second-factor' in e['action']})")" = "['account.second-factor-off', 'account.second-factor-on']"

echo "==> 11. signing out"
check "Ada signs out"                                  test "$(code as ada POST /v1/auth/signout)" = 200
check "and is signed out"                              test "$(code as ada GET /v1/me)" = 401
check "the bootstrap token still works for operators"  test "$(body_of "$(api GET /v1/me)" | json "(d['organization'], d['operator'])")" = "('default', True)"

finish

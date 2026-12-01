#!/usr/bin/env bash
# Billing: what an organization reserved becomes invoices, credit is taken off
# first, an operator records payment, and unpaid invoices can put deploys on hold.
#
# Invoices cover whole calendar months, so the scenario moves a project's
# history back in time in the database instead of waiting for a month to pass.
#
# Usage: dev/try-billing.sh          run and clean up
#        KEEP=1 dev/try-billing.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
tmp="$(mktemp -d)"
# The seller is in Bulgaria. VAT numbers are checked with a stand-in for the EU's
# register, running on this machine, so the scenario asks nothing of the real one.
VIES_PORT="${VIES_PORT:-17099}"
python3 "$(dirname "$0")/vies-stub.py" "$VIES_PORT" &
vies=$!
trap 'cleanup; kill "$vies" 2>/dev/null; rm -rf "$tmp"' EXIT
CONTROL_ENV=(-e FYRTAL_BILLING=true -e FYRTAL_SIGNUP=open -e FYRTAL_NEW_ORG_CREDIT=5 -e "FYRTAL_INVOICE_FROM=Example Cloud Ltd, 1 Harbour Road"
  -e FYRTAL_SELLER_COUNTRY=BG -e FYRTAL_VAT_RATE=20 -e "FYRTAL_VIES_URL=http://host.docker.internal:$VIES_PORT/check")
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
billing() { field "$(as ada GET /v1/billing)" "$1"; }
sql() { docker exec "$db" psql -U postgres -Atc "$1"; }
month_back() { python3 -c "
import datetime, sys
d = datetime.datetime.now(datetime.timezone.utc).replace(day=1)
for _ in range(int(sys.argv[1])): d = (d - datetime.timedelta(days=1)).replace(day=1)
print(d.strftime('%Y-%m'))" "$1"; }

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. a new organization"
signup='{"name":"Ada","email":"ada@example.com","password":"ada long password","organization":"acme"}'
check "Ada signs up"                                    test "$(code as ada POST /v1/auth/signup "$signup")" = 200
check "billing is on for her organization"              test "$(billing "d['enabled']")" = True
check "it starts with the installation's credit"        test "$(billing "d['credit']")" = 5.0
check "a plan needs nothing from billing"               test "$(code as ada PUT '/v1/projects/shop/spec?dry_run=true' "@$specs/billing.yaml")" = 200
r="$(as ada PUT /v1/projects/shop/spec "@$specs/billing.yaml")"
check "a deploy is refused until invoices have someone to go to" test "$(status_of "$r")" = 402
check "and says where to fill that in"                  grep -q "Billing tab" <<<"$(body_of "$r")"
check "an address without a name is not enough"         test "$(code as ada PUT /v1/billing/details '{"name":"","address":"2 Mill Lane"}')" = 422
check "nor is one without a country: it decides the tax" test "$(code as ada PUT /v1/billing/details '{"name":"Acme GmbH","address":"2 Mill Lane"}')" = 422
check "a VAT number that is not shaped like one is refused" test "$(code as ada PUT /v1/billing/details '{"name":"Acme GmbH","address":"2 Mill Lane","country":"DE","vat_id":"DE 12/34"}')" = 422
saved="$(as ada PUT /v1/billing/details '{"name":"Acme GmbH","address":"2 Mill Lane\n10115 Berlin","country":"de","vat_id":"de 123 456 789","budget":0.01}')"
check "Ada says who the invoices go to"                 test "$(status_of "$saved")" = 200
check "her VAT number is tidied and confirmed by the register" test "$(field "$saved" "(d['vat_id'], d['vat']['valid'], d['vat']['name'])")" = "('DE123456789', True, 'ACME GMBH')"
check "the deploy goes through"                         test "$(code as ada PUT /v1/projects/shop/spec "@$specs/billing.yaml")" = 200
check "the operators' own organization is never asked"  test "$(status_of "$(api PUT /v1/projects/shop/spec "$OWNER" /out/billing.yaml)")" = 200
check "at what is reserved now, a month costs 3.15"     test "$(billing "d['month']['at_this_rate']")" = 3.15

echo "==> 2. the history behind an invoice"
check "the reservation was recorded with the deploy"    test "$(sql "select count(*) from usage_periods where org_id = (select id from organizations where name = 'acme') and project = 'shop' and job is null and to_at is null and cpu = 0.2 and memory_mb = 128")" = 1
check "Ada starts a job by hand"                        test "$(code as ada POST /v1/projects/shop/jobs/once/run)" = 200
for _ in $(seq 1 40); do [ "$(sql "select count(*) from usage_periods where job = 'once'")" = 1 ] && break; sleep 2; done
check "its run is recorded with what it reserved and for how long" \
  test "$(sql "select count(*) from usage_periods where job = 'once' and cpu > 0 and to_at > from_at and to_at - from_at < interval '5 minutes'")" = 1
# The project has now existed, unchanged, since three months ago.
sql "update usage_periods set from_at = date_trunc('month', now()) - interval '3 months' where org_id = (select id from organizations where name = 'acme') and project = 'shop' and job is null" >/dev/null
check "the month so far is more than the budget Ada set" test "$(billing "d['over_budget']")" = True
check "and less than a whole month"                     test "$(billing "0 < d['month']['so_far'] <= 3.15")" = True

echo "==> 3. invoices"
last="$(month_back 1)"; before="$(month_back 2)"; earliest="$(month_back 3)"; this="$(month_back 0)"
check "Ada cannot issue invoices"                       test "$(code as ada POST /v1/invoices/issue "{\"period\":\"$last\"}")" = 403
check "a month that has not ended has no invoice"       test "$(code op POST /v1/invoices/issue "{\"period\":\"$this\"}")" = 409
issued="$(op POST /v1/invoices/issue "{\"period\":\"$last\"}")"
check "the operator issues last month's"                test "$(field "$issued" "len(d['issued'])")" = 1
first="$(field "$issued" "d['issued'][0]")"
check "a whole month at 0.2 vCPU and 128 MB is 3.15"    test "$(billing "[(i['period'], i['subtotal']) for i in d['invoices']]")" = "[('$last', 3.15)]"
check "the credit covers it, so nothing is owed"        test "$(billing "[(i['credit'], i['total'], i['state']) for i in d['invoices']]")" = "[(3.15, 0.0, 'paid')]"
check "1.85 of credit is left"                          test "$(billing "d['credit']")" = 1.85
check "issuing the same month again writes nothing"     test "$(field "$(op POST /v1/invoices/issue "{\"period\":\"$last\"}")" "d['issued']")" = "[]"
check "the operators' own organization gets no invoice" test "$(sql "select count(*) from invoices i join organizations o on o.id = i.org_id where o.operator")" = 0
issued="$(op POST /v1/invoices/issue "{\"period\":\"$before\"}")"
second="$(field "$issued" "d['issued'][0]")"
check "the month before takes the rest of the credit and leaves 1.30 to pay" \
  test "$(billing "[(i['credit'], i['total'], i['state']) for i in d['invoices'] if i['number']=='$second']")" = "[(1.85, 1.3, 'open')]"
check "which shows as unpaid, with no credit left"      test "$(billing "(d['unpaid'], d['credit'])")" = "(1.3, 0.0)"
inv="$(as ada GET "/v1/billing/invoices/$second")"
check "the invoice says who it is from"                 test "$(field "$inv" "d['content']['from']")" = "Example Cloud Ltd, 1 Harbour Road"
check "who it is to, as it was when issued"             test "$(field "$inv" "(d['content']['to']['details']['name'], d['content']['to']['details']['vat_id'])")" = "('Acme GmbH', 'DE123456789')"
check "its lines, with the amounts behind the total"    test "$(field "$inv" "[(l['project'], l['kind'], l['cpu_months'], l['cost']['cpu'], l['cost']['memory'], l['amount']) for l in d['content']['lines']]")" = "[('shop', 'project', 0.2, 2.4, 0.75, 3.15)]"
check "and the prices it was made with"                 test "$(field "$inv" "d['content']['prices']['cpu']")" = 12.0
check "a business elsewhere in the EU is charged no VAT" test "$(field "$inv" "(d['content']['tax']['kind'], d['vat'], d['total'])")" = "('reverse_charge', 0.0, 1.3)"
check "and the invoice says why"                        test "$(field "$inv" "'Reverse charge' in d['content']['tax']['note'] and 'Article 196' in d['content']['tax']['note']")" = True

echo "==> 4. what one organization sees of another's billing"
check "Bob signs up with an organization of his own"    test "$(code as bob POST /v1/auth/signup '{"name":"Bob","email":"bob@example.com","password":"bob long password","organization":"bobs"}')" = 200
check "he has no invoices"                              test "$(field "$(as bob GET /v1/billing)" "len(d['invoices'])")" = 0
check "and cannot read Ada's"                           test "$(code as bob GET "/v1/billing/invoices/$second")" = 404
check "an operator can"                                 test "$(code op GET "/v1/billing/invoices/$second")" = 200
for path in /v1/invoices; do check "Ada cannot list everyone's invoices" test "$(code as ada GET "$path")" = 403; done
check "nor record her own as paid"                      test "$(code as ada POST "/v1/invoices/$second/paid")" = 403
check "nor give herself credit"                         test "$(code as ada POST /v1/organizations/acme/credit '{"amount":100}')" = 403
check "operators see what each organization owes"       test "$(field "$(op GET /v1/organizations)" "[(o['name'], o['unpaid'], o['suspended']) for o in d['organizations'] if o['name']=='acme']")" = "[('acme', 1.3, False)]"

echo "==> 5. an unpaid invoice"
check "the operator puts Acme's deploys on hold"        test "$(code op PUT /v1/organizations/acme/suspended '{"suspended":true}')" = 200
sed 's/memory: 128Mi/memory: 256Mi/' "$specs/billing.yaml" > "$tmp/bigger.yaml"
r="$(as ada PUT /v1/projects/shop/spec "@$tmp/bigger.yaml")"
check "a deploy is refused"                             test "$(status_of "$r")" = 402
check "with the reason"                                 grep -q "invoice is unpaid" <<<"$(body_of "$r")"
check "what runs keeps running"                         test "$(field "$(as ada GET /v1/projects/shop)" "all(p['phase']=='running' for p in d['pods'])")" = True
check "the operators' organization cannot be put on hold" test "$(code op PUT /v1/organizations/default/suspended '{"suspended":true}')" = 404
check "the operator records the payment"                test "$(code op POST "/v1/invoices/$second/paid" '{"note":"bank transfer of 3 December"}')" = 200
check "the invoice is paid, with the note"              test "$(billing "[(i['state'], i['settled_note']) for i in d['invoices'] if i['number']=='$second']")" = "[('paid', 'bank transfer of 3 December')]"
check "it cannot be paid twice"                         test "$(code op POST "/v1/invoices/$second/paid")" = 409
check "the hold is lifted"                              test "$(code op PUT /v1/organizations/acme/suspended '{"suspended":false}')" = 200
check "and Ada deploys again"                           test "$(code as ada PUT /v1/projects/shop/spec "@$tmp/bigger.yaml")" = 200
check "the change closed one stretch and opened the next" test "$(sql "select count(*) filter (where to_at is not null), count(*) filter (where to_at is null and memory_mb = 256) from usage_periods where org_id = (select id from organizations where name = 'acme') and project = 'shop' and job is null")" = "1|1"

echo "==> 6. credit, and an invoice taken back"
check "the operator gives Acme ten in credit"           test "$(field "$(op POST /v1/organizations/acme/credit '{"amount":10,"note":"goodwill"}')" "d['credit']")" = 10.0
check "more cannot be taken away than there is"         test "$(code op POST /v1/organizations/acme/credit '{"amount":-11}')" = 409
issued="$(op POST /v1/invoices/issue "{\"period\":\"$earliest\"}")"
third="$(field "$issued" "d['issued'][0]")"
check "an older month is invoiced and covered by it"    test "$(billing "(d['credit'], [i['state'] for i in d['invoices'] if i['number']=='$third'])")" = "(6.85, ['paid'])"
sql "update invoices set state = 'open', total_cents = 1 where number = '$third'" >/dev/null
check "an open invoice is taken back"                   test "$(code op POST "/v1/invoices/$third/void" '{"note":"issued by mistake"}')" = 200
check "and the credit it took is given back"            test "$(billing "d['credit']")" = 10.0
wanted="{'billing.credit', 'billing.hold', 'invoice.issue', 'invoice.paid', 'invoice.void'}"
check "all of this is in the operators' audit log"      test "$(body_of "$(api GET /v1/audit)" | json "len($wanted - {e['action'] for e in d['entries']})")" = 0

echo "==> 7. value added tax"
# Bob's organization reserves the same as Ada's did, for the same three months.
check "Bob's credit is taken away, to see the tax on a whole amount" test "$(code op POST /v1/organizations/bobs/credit '{"amount":-5,"note":"for the test"}')" = 200
check "Bob is in Bulgaria, like the seller, without a VAT number" test "$(code as bob PUT /v1/billing/details '{"name":"Bob EOOD","address":"1 Vitosha Blvd, Sofia","country":"BG"}')" = 200
check "he deploys"                                      test "$(code as bob PUT /v1/projects/shop/spec "@$specs/billing.yaml")" = 200
sql "update usage_periods set from_at = date_trunc('month', now()) - interval '3 months' where org_id = (select id from organizations where name = 'bobs') and job is null" >/dev/null
bobs() { field "$(as bob GET /v1/billing)" "[(i['subtotal'], i['vat_rate'], i['vat'], i['total']) for i in d['invoices'] if i['period']=='$1']"; }
kind() { field "$(as bob GET "/v1/billing/invoices/$(field "$(as bob GET /v1/billing)" "[i['number'] for i in d['invoices'] if i['period']=='$1'][0]")")" "d['content']['tax']['kind']"; }
op POST /v1/invoices/issue "{\"period\":\"$last\"}" >/dev/null
check "at home the seller's 20% is added: 3.15 and 0.63" test "$(bobs "$last")" = "[(3.15, 20.0, 0.63, 3.78)]"
check "as a sale within the country"                    test "$(kind "$last")" = domestic
saved="$(as bob PUT /v1/billing/details '{"name":"Bob SARL","address":"1 Rue de Rivoli, Paris","country":"FR","vat_id":"FR 912345678"}')"
check "he moves to France; the register cannot be asked about his number just now" test "$(field "$saved" "d['vat']['valid']")" = None
op POST /v1/invoices/issue "{\"period\":\"$before\"}" >/dev/null
check "a number nobody confirmed does not lift the tax" test "$(bobs "$before")" = "[(3.15, 20.0, 0.63, 3.78)]"
check "and the invoice says it is charged for want of one" test "$(kind "$before")" = eu_without_number
check "a number the register does not know is kept, as not valid" test "$(field "$(as bob PUT /v1/billing/details '{"name":"Bob SARL","address":"1 Rue de Rivoli, Paris","country":"FR","vat_id":"FR 512345678"}')" "d['vat']['valid']")" = False
check "he moves to the United States"                   test "$(code as bob PUT /v1/billing/details '{"name":"Bob Inc","address":"1 Main St, Springfield","country":"US"}')" = 200
op POST /v1/invoices/issue "{\"period\":\"$earliest\"}" >/dev/null
check "outside the EU no VAT is charged"                test "$(bobs "$earliest")" = "[(3.15, 0.0, 0.0, 3.15)]"
check "as a sale outside it"                            test "$(kind "$earliest")" = outside_eu
check "invoices are numbered with ten digits, one after another, none left out" \
  test "$(sql "select bool_and(number ~ '^[0-9]{10}$'), count(*) = max(number::bigint), min(number::bigint) from invoices")" = "t|t|1"

echo "==> 8. the end of a project"
check "Ada deletes the project"                         test "$(code as ada DELETE /v1/projects/shop)" = 200
check "its last stretch is closed, and kept"            test "$(sql "select count(*) filter (where to_at is null), count(*) from usage_periods where org_id = (select id from organizations where name = 'acme') and project = 'shop' and job is null")" = "0|2"
check "nothing more is reserved"                        test "$(billing "d['month']['at_this_rate']")" = 0.0
check "the month so far still counts what it held"      test "$(billing "d['month']['so_far'] > 0")" = True

finish

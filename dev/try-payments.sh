#!/usr/bin/env bash
# Paying by card: a card is added, invoices are charged to it, a charge fails,
# and an invoice is paid on the provider's page by someone without a card.
#
# Mollie is played by dev/mollie-stub.py, which also plays the customer on the
# payment page. No money and no card number are involved anywhere.
#
# Usage: dev/try-payments.sh          run and clean up
#        KEEP=1 dev/try-payments.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
tmp="$(mktemp -d)"
MOLLIE_PORT="${MOLLIE_PORT:-17098}"
M="http://localhost:$MOLLIE_PORT"
python3 "$(dirname "$0")/mollie-stub.py" "$MOLLIE_PORT" "$M" &
mollie=$!
trap 'cleanup; kill "$mollie" 2>/dev/null; rm -rf "$tmp"' EXIT
# No tax and no starting credit, so an invoice is exactly a month's price.
CONTROL_ENV=(-e FYRTAL_BILLING=true -e FYRTAL_SIGNUP=open -e "FYRTAL_INVOICE_FROM=Example Cloud Ltd, 1 Harbour Road"
  -e FYRTAL_MOLLIE_KEY=test_a-key-for-the-stand-in -e "FYRTAL_MOLLIE_URL=http://host.docker.internal:$MOLLIE_PORT"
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
billing() { field "$(as ada GET /v1/billing)" "$1"; }
sql() { docker exec "$db" psql -U postgres -Atc "$1"; }
# What the stand-in was asked for and what became of it.
asked() { curl -s -m 10 "$M/stub/payments" | json "$1"; }
# The customer's part: opens the payment page and takes an outcome.
customer() { curl -s -m 20 -o /dev/null -w '%{http_code}' "$1?outcome=$2"; }
until_true() { for _ in $(seq 1 30); do "$@" && return 0; sleep 1; done; return 1; }
invoice_state() { sql "select state from invoices where number = '$1'"; }
month_back() { python3 -c "
import datetime, sys
d = datetime.datetime.now(datetime.timezone.utc).replace(day=1)
for _ in range(int(sys.argv[1])): d = (d - datetime.timedelta(days=1)).replace(day=1)
print(d.strftime('%Y-%m'))" "$1"; }
issue() { field "$(op POST /v1/invoices/issue "$(printf '{"period":"%s"}' "$1")")" "d['issued'][0]"; }

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. an organization that owes something"
signup='{"name":"Ada","email":"ada@example.com","password":"ada long password","organization":"acme"}'
check "Ada signs up"                                    test "$(code as ada POST /v1/auth/signup "$signup")" = 200
check "she says who the invoices go to"                 test "$(code as ada PUT /v1/billing/details '{"name":"Acme GmbH","address":"2 Mill Lane"}')" = 200
check "and deploys a project"                           test "$(code as ada PUT /v1/projects/shop/spec "@$specs/billing.yaml")" = 200
sql "update usage_periods set from_at = date_trunc('month', now()) - interval '4 months' where project = 'shop' and job is null" >/dev/null
check "the installation takes cards, in test mode"      test "$(billing "(d['payments']['enabled'], d['payments']['test'], d['payments']['card'])")" = "(True, True, None)"

echo "==> 2. adding a card"
adding="$(as ada POST /v1/billing/card)"
page="$(field "$adding" "d['checkout']")"
check "Ada is sent to the provider's page"              grep -q "^$M/checkout/tr_" <<<"$page"
first_payment='[(p["asked"]["amount"]["value"], p["asked"]["sequenceType"], p["asked"]["method"], p["asked"]["redirectUrl"]) for p in d][0]'
check "nothing is charged for it: it only asks for her consent" \
  test "$(asked "$first_payment")" = "('0.00', 'first', 'creditcard', '$B/#/organization/billing')"
check "the provider is told where to send word"         test "$(asked 'd[0]["asked"]["webhookUrl"]')" = "$B/v1/billing/mollie"
check "until she has done it there is no card"          test "$(billing "d['payments']['card']")" = None
check "she enters her card there and is sent back"      test "$(customer "$page" paid)" = 302
has_card() { test "$(billing "sorted((d['payments']['card'] or {}).items())" 2>/dev/null)" = "[('expires', '2029-12-31'), ('label', 'Visa'), ('last4', '4242')]"; }
check "the card shows by brand, last digits and expiry" until_true has_card
check "nothing more of it is kept"                      test "$(sql "select card - 'mandate' - 'label' - 'last4' - 'expires' - 'holder' from organizations where name = 'acme'")" = "{}"
check "an API token of a viewer cannot add a card"      test "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $(field "$(as ada POST /v1/tokens '{"name":"look","role":"viewer"}')" "d['token']")" "$B/v1/billing/card")" = 403

echo "==> 3. an invoice is charged to the card as it is issued"
one="$(issue "$(month_back 1)")"
check "last month's invoice is issued"                  test -n "$one"
paid_one() { test "$(invoice_state "$one")" = paid; }
check "and is paid without anyone doing anything"       until_true paid_one
charge='[(p["asked"]["amount"]["value"], p["asked"]["sequenceType"], p["asked"]["description"], "redirectUrl" in p["asked"]) for p in d if p["asked"].get("metadata", {}).get("invoice") == "%s"]'
check "the card was charged the invoice's total, with nobody present" \
  test "$(asked "$(printf "$charge" "$one")")" = "[('3.15', 'recurring', 'Invoice $one', False)]"
check "the invoice says how it was paid"                grep -q "paid by card (tr_" <<<"$(sql "select settled_note from invoices where number = '$one'")"
check "the audit log has the card and the payment"      test "$(field "$(as ada GET /v1/audit)" "sorted({e['action'] for e in d['entries'] if e['actor'] == 'Mollie'})")" = "['billing.card-added', 'invoice.paid']"

echo "==> 4. a charge that fails"
curl -s -m 10 -X POST "$M/stub/fail-next" >/dev/null
two="$(issue "$(month_back 2)")"
failed_two() { test "$(billing "d['payments']['invoices'].get('$two')" 2>/dev/null)" = failed; }
check "the next invoice cannot be charged"              until_true failed_two
check "it stays open"                                   test "$(invoice_state "$two")" = open
check "and is counted as unpaid"                        test "$(billing "d['unpaid']")" = 3.15
check "Ada has it charged again, and this time it works" test "$(code as ada POST "/v1/billing/invoices/$two/pay")" = 200
paid_two() { test "$(invoice_state "$two")" = paid; }
check "the invoice is paid"                             until_true paid_two
check "an invoice that is paid cannot be paid again"    test "$(code as ada POST "/v1/billing/invoices/$two/pay")" = 409

echo "==> 5. without a card"
check "Ada removes her card"                            test "$(code as ada DELETE /v1/billing/card)" = 200
check "it is gone here"                                 test "$(billing "d['payments']['card']")" = None
before="$(asked 'len(d)')"
three="$(issue "$(month_back 3)")"
sleep 2
check "the next invoice is not charged to anything"     test "$(asked 'len(d)')" = "$before"
check "the provider no longer accepts charges to that card" grep -q "no suitable mandates" <<<"$(curl -s -m 10 -X POST -H 'Authorization: Bearer test_x' -H 'Content-Type: application/json' \
  -d '{"amount":{"currency":"EUR","value":"1.00"},"description":"x","customerId":"cst_stub0001","sequenceType":"recurring"}' "$M/v2/payments")"
paying="$(as ada POST "/v1/billing/invoices/$three/pay")"
page="$(field "$paying" "d['checkout']")"
check "paying it leads to the provider's page"          grep -q "^$M/checkout/tr_" <<<"$page"
check "asking twice does not make a second payment"     test "$(field "$(as ada POST "/v1/billing/invoices/$three/pay")" "d['checkout']")" = "$page"
check "the provider was asked once"                     test "$(asked "$(printf 'len([p for p in d if p["asked"].get("metadata", {}).get("invoice") == "%s"])' "$three")")" = 1

echo "==> 6. nobody's word is taken for a payment"
open_payment="${page##*/}"
check "a notice that names the payment is accepted politely" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -X POST -d "id=$open_payment" "$B/v1/billing/mollie")" = 200
check "but the provider says it is not paid, so it is not" test "$(invoice_state "$three")" = open
check "a notice about a payment nobody made changes nothing" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -X POST -d "id=tr_never_made" "$B/v1/billing/mollie")" = 200
check "nor does one that is no payment id at all" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -X POST -d "id=../../v2/customers" "$B/v1/billing/mollie")" = 200

echo "==> 7. where the provider's notices do not arrive"
curl -s -m 10 -X POST "$M/stub/quiet" >/dev/null
check "Ada pays on the provider's page"                 test "$(customer "$page" paid)" = 302
sleep 2
check "no word of it came"                              test "$(invoice_state "$three")" = open
check "coming back to her billing page asks the provider" test "$(billing "[i['state'] for i in d['invoices'] if i['number'] == '$three']")" = "['paid']"

echo "==> 8. a payment page that is left"
four="$(issue "$(month_back 4)")"
page="$(field "$(as ada POST "/v1/billing/invoices/$four/pay")" "d['checkout']")"
check "Ada cancels on the provider's page"              test "$(customer "$page" canceled)" = 302
check "the invoice is still open"                       test "$(billing "[i['state'] for i in d['invoices'] if i['number'] == '$four']")" = "['open']"
check "and can be paid with a fresh attempt"            test "$(field "$(as ada POST "/v1/billing/invoices/$four/pay")" "d['checkout'] != '$page'")" = True
check "an operator can still record a payment by hand"  test "$(code op POST "/v1/invoices/$four/paid" '{"note":"bank transfer"}')" = 200

finish

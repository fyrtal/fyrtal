# Fyrtal — billing

Status: the mechanics are built as of 2026-11-26 and paying by card as of 2026-11-27 (see "What is built"); the prices are still a proposal. Card payments have run against a stand-in for the provider only, never against the provider itself.

## Model

Customers pay for the resources their spec reserves, not for measured consumption. The model follows Kubernetes: each pod declares what it reserves, and the reservation is what is billed.

- **The price is a function of the spec.** The cost of a change is known before it is applied, and the plan shows it.
- **Nothing has to be metered.** A month's invoice is the history of spec revisions multiplied by time, and the control plane stores revisions anyway.
- **It matches how the platform works.** There is no autoscaling, and resources on the host really are reserved.

## What a pod declares

```yaml
services:
  api:
    resources:
      cpu: 0.5        # vCPU; reserved and billed
      memory: 512Mi   # reserved and billed; also the hard limit
      cpuLimit: 2     # optional burst ceiling, not billed
```

- **1 vCPU is one hardware thread, sold with 2× overcommit.** Under full contention on a host, a pod is guaranteed half a thread per reserved vCPU. This is stated openly wherever the price is shown.
- **Burst is free.** A pod may use idle capacity above its reservation, up to `cpuLimit`.
- **Memory** is never overcommitted: the reservation is the limit. This avoids pods being killed because a neighbour grew.
- **Values are free-form**, not a fixed list of sizes.

## What is billed

| Item | Unit | Notes |
|---|---|---|
| CPU | per vCPU, per hour | reserved amount, summed over replicas |
| Memory | per GB, per hour | reserved amount, summed over replicas |
| Volume | per GB, per hour | declared size, not used size |
| Traffic | per GB above the included amount | see below |

Included in those prices, with no separate line:

- snapshots for a fixed retention period;
- replication of snapshots to a second host;
- TLS certificates, logs, the edge;
- an amount of outbound traffic.

Jobs are billed for the time they run. Preview environments use the same formula and expire.

## Traffic

Some outbound traffic is included with every project; traffic above that amount is billed per GB. On rented hardware traffic costs little, and egress fees are a main complaint about AWS, so the included amount should be generous. The amount itself is not set yet.

## What goes into the price

Prices are derived from hardware cost, not copied from competitors:

- the monthly cost of a host divided by the capacity that can actually be sold;
- **failover headroom:** with two hosts, each must be able to take over the other's projects, so at most half of the hardware can be sold. The share grows with the number of hosts;
- storage for replicated snapshots;
- the control plane and the edge;
- CPU overcommit ratio of 2×, since reserved CPU is rarely fully used. Memory is not overcommitted.

## Proposed prices

A first proposal, not a decision. All amounts are net of VAT.

| Item | Price | Notes |
|---|---|---|
| CPU | **€12 per vCPU per month** | 1 vCPU is one hardware thread, sold with 2× overcommit |
| Memory | **€6 per GB per month** | not overcommitted |
| Volume | **€0.25 per GB per month** | includes 7 days of snapshots and replication to a second host |
| Traffic | **1 TB per project per month included**, then €0.01 per GB | |
| Stopped project | volumes only | CPU and memory are released |

Minimum reservation per pod: 0.1 vCPU and 128 MB. No platform fee per project for now.

### Prices per architecture

Hosts are `amd64` or `arm64`, and the price list has a column for each. The prices above are for `amd64`; `arm64` prices are not set, because no ARM hardware has been priced yet.

The meaning of a vCPU differs and must be stated per architecture. On `amd64` a vCPU is one hardware thread, two per core. ARM server processors usually have no simultaneous multithreading, so there a vCPU is a whole core.

### Where the numbers come from

Hardware reference: Hetzner AX102, listed at €259 per month plus a €129 setup fee on 2026-11-25 (Ryzen 9 7950X3D with 16 cores and 32 threads, 128 GB RAM, 2 × 1.92 TB NVMe; traffic unlimited on a 1 Gbit port).

Cost per host, with setup fee spread over two years and a share of the control-plane machine: about **€300 per month**.

Sellable capacity of one host in a two-host installation:

| Resource | Physical | After host overhead | After failover headroom (50%) |
|---|---|---|---|
| Memory | 128 GB | 120 GB | **60 GB** |
| CPU | 32 threads | 30 threads, 60 vCPU at 2× overcommit | **30 vCPU** |
| Volume space | 1.9 TB mirrored | 1.4 TB with free-space reserve | **0.7 TB**, the other half holds the peer's snapshots |

Revenue per host at the proposed prices:

| Sold share of sellable capacity | Memory | CPU | Volumes | Total | Gross margin on €300 |
|---|---|---|---|---|---|
| 60% | €216 | €216 | €105 | **€537** | 44% |
| 100% | €360 | €360 | €175 | **€895** | 66% |

Failover headroom is the largest cost. With five hosts instead of two, only a fifth of the hardware stays in reserve, and sellable capacity per host grows by 60%.

### How it compares

A typical small backend: two API pods (0.5 vCPU, 512 MB each), a worker (0.5 vCPU, 1 GB), PostgreSQL (1 vCPU, 2 GB, 50 GB volume). That is 2.5 vCPU, 4 GB and 50 GB.

| Provider | Monthly cost | Basis |
|---|---|---|
| **Fyrtal** | **about €67** | 2.5 × €12 + 4 × €6 + 50 × €0.25 |
| Railway | about $98 | $20 per vCPU, $10 per GB RAM, $0.15 per GB volume |
| Render | well above $100 | fixed instances: 1 CPU with 2 GB is $25, 2 CPU with 4 GB is $85, database extra |

An AWS equivalent (Fargate, a Multi-AZ RDS instance, a load balancer and a NAT gateway) was not priced from current sources; from memory it lands at roughly two to three times the Fyrtal figure.

### Risks to these numbers

- **Hardware prices are moving.** Hetzner raised prices three times in 2026; the AX102 went from about €107 at the start of the year to €259 for new orders. Existing rentals keep their price. The price list needs a review every quarter.
- **2× CPU overcommit is a bet** that reserved CPU is mostly idle. Under full contention a pod gets half a thread per reserved vCPU. The pricing page says so in plain words, so the customer knows what a vCPU is.
- **The MVP does not need AX102.** Two AX42 (€99 each: 8 cores, 64 GB RAM, 2 × 512 GB NVMe) are enough for our own project and development, and cost less per GB and per thread. Their limit is that a project must fit on one host.

Considered and set aside on 2026-11-25: selling one physical core as one CPU with no overcommit. It is the most honest unit, but only 7.5 cores per host could be sold, the price would be about €40 per core, and the margin with two hosts fell to 35%.

## Mechanics

- One invoice per month in arrears, in euros, for what was reserved and for how long.
- The billing account belongs to the organization, not to a project or a user.
- Amounts and tax are calculated by Fyrtal, which writes the invoice. A payment provider, Mollie, only takes the money: cards now, and it offers SEPA direct debit the same way.
- A payment method is required before the first deploy. There is no free tier, because free compute attracts abuse; new organizations get a starting credit instead.
- An alert threshold warns before the monthly amount is exceeded.

## What is built

Switched on with `FYRTAL_BILLING`; without it nothing is invoiced and nothing is asked of anyone. Shown by `dev/try-billing.sh`.

- **Every change to a reservation is recorded with its time,** by a trigger in the database on the table of projects, so no code path that changes a reservation can forget to. The record keeps no reference to the project and outlives it. Each run of a job is recorded with what it reserved and for how long. Recording happens whether billing is on or not, so switching it on later has a history to start from.
- **An amount is those records multiplied by prices.** A whole calendar month at an unchanged reservation costs exactly the monthly price, whether the month has 28 days or 31; part of a month costs that part. Each amount is rounded to cents once, per line and resource, so the lines add up to the total.
- **An invoice covers one calendar month** and is issued within an hour of the month ending, or at once by an operator. It is written once and never recomputed: it keeps its lines, the prices behind them, and who it is from (`FYRTAL_INVOICE_FROM`) and to, as they were. An organization has at most one invoice per month. The operators' own organization is never invoiced.
- **Credit comes first.** An organization's credit is taken off an invoice before anything is owed; an invoice that credit covers is paid. A new organization starts with `FYRTAL_NEW_ORG_CREDIT`, and operators give or take credit.
- **Who the invoices go to** is filled in by an owner: name, address, VAT number, an address for questions. With billing on, the first deploy is refused until the name and address are there. A plan is never refused.
- **Payment is recorded by an operator,** with a note such as the date of a bank transfer. An open invoice can also be voided, which gives back the credit it took.
- **Paying by card,** when the installation has a Mollie key (`FYRTAL_MOLLIE_KEY`). Shown by `dev/try-payments.sh`.
  - **Adding a card** sends an owner to Mollie's page and back. It is a payment of nothing that leaves behind the consent to charge the card again. Card numbers never reach Fyrtal; it keeps the brand, the last four digits and the expiry, to show them.
  - **An invoice is charged to the card as it is issued,** with nobody present. If the charge fails the invoice stays open, the owners are told by email, and the invoice has a button to try again.
  - **Without a card,** an open invoice has a Pay button that leads to Mollie's page for that one amount. Asking twice does not make a second payment.
  - **What became of a payment is asked of Mollie,** never taken from a caller. Mollie's notice that something changed names the payment and nothing else, and anyone could send one; a customer coming back from Mollie's page triggers the same question. So the state is right even where Mollie's notices cannot arrive, as on a developer's machine.
  - **Money received settles an invoice and is never recorded as credit,** for the reason given under Value added tax.
  - **Removing the card** withdraws the consent at Mollie as well.
  - A key that starts with `test_` moves no money, and the console says so.
- **A hold.** An operator can put an organization's deploys on hold for unpaid invoices and lift the hold. Nothing that runs is stopped by it.
- **A budget.** An owner sets an amount a month should stay under; the console warns above it and stops nothing.
- **The console** shows the month so far line by line, what a whole month costs at what is reserved now, credit, what is unpaid, and every invoice in a form to print. Operators have a list of all invoices and see each organization's credit and unpaid amount.

## Value added tax

Switched on by naming the member state the seller is registered in and its standard rate: `FYRTAL_SELLER_COUNTRY=BG`, `FYRTAL_VAT_RATE=20`. Without them every amount is net and tax is not mentioned.

Prices are without VAT. What an invoice adds follows from where the buyer is, which the buyer says in the billing details, and from whether the buyer's VAT number is confirmed by the EU's register, VIES:

| Buyer | On the invoice |
|---|---|
| In the seller's country | the seller's rate |
| A business in another member state, number confirmed | no VAT; reverse charge, with the reference to Article 196 of the VAT Directive |
| Anyone else in the EU | the seller's rate |
| Outside the EU | no VAT; the place of supply is outside the EU |

- **A VAT number is checked when it is entered.** The register of a member state is often away; a number that could not be checked is kept, shown as unchecked, and checked once more when the next invoice is written. Until it is confirmed, the seller's rate is charged.
- **Credit lowers the taxable amount.** It is treated as a reduction of the price. That is right for a starting credit or goodwill, and wrong for money received in advance, which is taxed when it is received: such payments must not be recorded as credit.
- **Invoices are numbered with ten digits, one after another, none left out.** The count is raised in the same transaction that writes the invoice.
- **An invoice keeps what it was made with:** the buyer's country and number as they were, what the register said, the rate, and the sentence that explains it.

Not done, and to be settled with an accountant in the seller's country before an invoice is relied on:

- **Consumers in other member states** are charged the seller's rate. That is right only while such sales stay under 10,000 euros a year across the EU; above it each sale is taxed at the buyer's country's rate through the one-stop shop, which is not built.
- **The buyer's country is what the buyer says.** No second piece of evidence is collected, which the rules for sales to consumers ask for.
- **Correcting an invoice.** An open invoice can be voided here, which is not how an issued tax invoice is corrected; that takes a credit note, which does not exist.
- **The form of the invoice** has not been checked against national law: language, the seller's and buyer's company numbers, the date of the tax event, and the wording of the grounds for charging no VAT.
- **Reporting.** Nothing is produced for a VAT return or a recapitulative statement.

## What is not built

- **Paying, beyond cards.** No direct debit, and no rule that a deploy needs a card: it needs an address, as before. A card that expires or is refused leads to an email and an open invoice, not to a hold.
- **Refunds through the provider,** and chargebacks: a payment that is later reversed is not noticed.
- **Tax beyond the basic rule.** See "Value added tax" below for what is done and what is not.
- **The invoice as an attachment.** Owners are emailed that an invoice was issued, paid or could not be charged, with a link; the invoice itself is read and printed in the console.
- **Reminders and automatic holds.** Nothing happens by itself when an invoice stays unpaid.
- **Traffic.** It is not counted, so the included terabyte and the price above it are not applied.
- **A volume that outlives its project** stays on the host and is not invoiced to anyone.
- **Prices per architecture,** and prices that change over time: one price list is compiled in. An invoice keeps the prices it was made with, but a month that spans a price change would be invoiced at the new prices throughout.
- **Refunds and corrections.** An issued invoice can be voided while open; a paid one cannot be corrected by a credit note.

## Order of building

1. **Cost of a spec** as a pure function, shown in the plan and on the billing screen. Useful in the MVP, with placeholder prices. *Done 2026-11-25:* the control plane computes it per resource with the proposed prices, each line rounded to cents and the total being the sum of the lines; the console shows it in every plan and as a breakdown behind the monthly figure.
2. **Accrual** from the history of reservations. *Done 2026-11-26.*
3. **Manual invoices** for the first outside customers. *Done 2026-11-26:* invoices are issued by themselves, payment is recorded by hand.
4. **A payment provider.** *Done 2026-11-27 with Mollie:* cards, charged as invoices are issued. Fyrtal keeps writing the invoices and working out the tax itself.
5. **Traffic accounting** at the edge, credits, alert thresholds.

The MVP needs only step 1: the only customer is ourselves.

## Open questions

- Whether the proposed prices and the 1 TB of included traffic are accepted.
- Whether a small platform fee per project is needed to cover projects that reserve almost nothing.

Decided: a stopped project is billed for its volumes only. Decided: the CPU unit is the vCPU, one hardware thread with 2× overcommit, disclosed on the pricing page.

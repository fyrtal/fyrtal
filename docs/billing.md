# Billing

Whether an installation charges at all, and what, is up to whoever runs it. This page describes how billing works where it is switched on. The prices are shown in the console.

## What you pay for

You pay for what your specs reserve, not for what your applications happen to use:

- vCPU and memory of every service, times its replicas;
- vCPU, memory and storage of every database;
- a job, for as long as each run takes.

So the cost of a project follows from its spec. Every plan shows what the project will cost a month after the change, and what it costs now. A click on the monthly figure shows it line by line.

Charging is by the hour. A whole calendar month at an unchanged spec costs exactly the monthly price, whether the month has 28 days or 31; part of a month costs that part.

Traffic is not counted at present, and so not charged.

## Before the first deploy

An owner says who the invoices go to, on the organization's Billing tab: a name, an address, and the country where tax applies. A VAT number, if you have one, is checked against the EU's register. A plan is never refused for this; a deploy is, until it is filled in.

## Invoices

- One invoice per calendar month, issued after the month has ended.
- It lists every project with what it held and for how long, and the prices behind the amounts.
- Credit your organization has is taken off first. An invoice that credit covers is paid.
- Where the installation's seller is in the EU, an invoice adds VAT, except for a business elsewhere in the EU whose VAT number the register confirms, and for customers outside the EU.
- Every invoice can be opened in the console and printed or saved as a PDF from the browser.
- Owners are told by email when an invoice is issued, where the installation sends email.

## Paying by card

Where the installation takes cards, the Billing tab has a Card section.

- **Adding a card** takes you to the payment provider's page and back. Nothing is charged for it. The card's number never reaches the installation; it knows the brand, the last four digits and the expiry, to show them to you.
- **With a card, each invoice is charged as it is issued.** You are told by email when it is paid, and when a charge fails.
- **A charge that failed** leaves the invoice open, with a button to try again.
- **Without a card,** every open invoice has a Pay button that takes you to the provider's page for that amount.
- **Removing the card** also withdraws the permission to charge it.

Where the installation takes no cards, the invoice itself says how to pay.

## A budget

On the Billing tab an owner can set an amount a month should stay under. The page warns once the month has passed it. Nothing is stopped.

## If an invoice stays unpaid

The people who run the installation can put an organization's deploys on hold. What runs keeps running; new deploys are refused until the invoice is settled.

## Limits

An organization may reserve up to a set amount of vCPU, memory and storage across its projects. The Team tab shows what is reserved against the limit. A spec that would pass it is refused with the figures. Ask through Support to have a limit raised.

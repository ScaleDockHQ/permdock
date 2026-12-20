# E-invoicing and audit files

## Send and receive e-invoices

The `invoices` block sends through two ports: an `EInvoiceFormat` (renders the
issued invoice, `peppolBis3Format` ships with the library) and an
`EInvoiceChannel` (an access point; its package owns the credentials and
implements `lookup`).

```ts
await invoices.setEInvoiceEndpoint({
  organizationId,
  partyKind: "company",
  partyId: companyId,
  endpoint: { scheme: "0106", id: "12345678" },
});

await invoices
  .sendEInvoice({ invoice: issued, format: peppolBis3Format, channel })
  .orThrow();

// On a schedule:
await invoices.syncEInvoices({ organizationId, channel }).orThrow();
await invoices.receiveEInvoices({ organizationId, channel }).orThrow();
```

- Sending needs `invoices.send`, an issued invoice and a participant id on the
  buyer's company. Errors: `E_INVOICE_NOT_ISSUED`, `E_INVOICE_NO_RECIPIENT`,
  `E_INVOICE_RECIPIENT_UNREACHABLE`, `E_INVOICE_ALREADY_SENT` (pass `resend`).
- `syncEInvoices` moves pending deliveries to `delivered` or `rejected`.
  `receiveEInvoices` makes purchase bills of the company that owns the sender's
  participant id; documents it can't match stay `unmatched`.
- A German buyer takes XRechnung 3.0: `xrechnungFormat` (or `toUbl(invoice,
  { profile: "xrechnung-3.0" })`) with `xrechnungValidator()`. It needs a buyer
  reference (the Leitweg-ID), an IBAN, the seller's contact name, phone and
  email, and the city and postal code of both parties; `toUbl` throws naming
  what is missing.
- `respondToEInvoice({ organizationId, invoiceId, channel, answer: { code,
  reasons, actions } })` answers the seller of a received invoice (Peppol
  Invoice Response: `UQ`, `CA`, `AP`, `RE`, `PD`). The log keeps the last code
  as `responseCode`, for sent and received documents. The answer is reserved
  before the send: `E_INVOICE_RESPONSE_PENDING` means another answer is on its
  way or may have arrived, so retry with the same answer. `AP`, `CA`, `RE`, `PD`
  and `acceptEInvoice` need a person, not an agent.
- `applyInvoiceResponse({ channel, messageId, response })` takes the parsed
  document and refuses one that is not from the buyer or not about that invoice
  (`E_INVOICE_RESPONSE_MISMATCH`).
- The delivery log is `e_invoice_deliveries`. Docs:
  `https://bettersupabase.com/docs/concepts/e-invoicing`.

## Factur-X and ordering documents

- `toCii(invoice, { seller, buyer })` writes the invoice as CII and
  `embedFacturX(pdf, cii, { writer, modifiedAt })` puts it in the PDF through a
  `FacturXWriter` over the app's PDF library. The writer and the renderer answer
  for PDF/A-3; don't claim it before a validator such as veraPDF says so.
  `fromCii(xml)` reads the XML of a received one.
- `toUblOrder`, `fromUblOrder`, `toUblOrderResponse`, `toUblDespatchAdvice` and
  `toUblCatalogue` write the Peppol documents around an order. They take the
  data of the `inventory`, `rfqs`, `shipments` and `catalog` blocks and an `item`
  callback. Send them with `channel.sendDocument`.
- A received order is a request from outside: take prices from your own list.
- Docs: `https://bettersupabase.com/docs/concepts/factur-x` and
  `https://bettersupabase.com/docs/concepts/ordering-documents`.

## Audit files (SAF-T)

`better-supabase/audit-files` reads and writes audit files for the books.
`defineAuditFileAdapter` checks one adapter (`apiVersion: 1`, `key`, `format`,
`version`, `parse(source)` that yields records, `export(books)` that yields
chunks). Parsed records reach the ledger through an `AuditImportPort`, which the
`imports` client satisfies with `upsertBatch`. The `accounting` block exports
and imports through the adapter you pass. Docs:
`https://bettersupabase.com/docs/concepts/audit-files`.

## Tax reports

`TaxReportFormat.render(report)` maps the boxes of `tax.prepareReturn` to a
country's return. Start from the template in
`https://bettersupabase.com/docs/extending/write-an-adapter`.

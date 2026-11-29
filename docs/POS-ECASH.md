# Phone eCash at the till

A paired Flash POS takes a sale paid with Fedimint eCash notes. The customer's wallet (Fedi, or
any Fedimint client) hands notes of **this till's federation** to the app, and the app uploads
them to the till. The till checks them, reissues them into its own wallet with the stock
Fedimint client, and records the sale in its ledger (`GET /v1/sales`) under the app's
`client_ref`.

Code: `host/sidecar/src/pos_ecash.rs` (routes, receipts) and `host/sidecar/src/wallet/receive.rs`
(the wallet's reissue). Tests: `host/sidecar/tests/pos_ecash.rs`.

## Auth

Both routes need the till's POS token (`till pair`) as `Authorization: Bearer <token>`, **from
every peer, loopback included**. This is the same rule as the Flash sweep routes. The loopback
exemption of the sales routes does not apply here. A pay-scope token (`till pair --scope pay`)
gets `403 forbidden`. A missing or wrong token gets `401 unauthorized`. A till with no POS token
takes no phone eCash.

## POST /pos/ecash/receive

```json
{"client_ref": "<1-128 bytes, unique per sale>", "amount_msat": 21000, "notes": "<eCash string>"}
```

- `client_ref`: the sale's reference. It must be unique per sale across every register of this
  till, and must not be one the app used for a card charge or quote. It can't contain control
  characters.
- `amount_msat`: the sale price in millisatoshis, from 1 through 2^40.
- `merchant_pays_fee`: optional boolean, default false. Flash POS sets it to true.
- `notes`: the eCash, in one of the serializations of the federation's own mint:
  - **mint v1** (most federations, and Fedi): `OOBNotes` as base64 (URL-safe or standard, which
    Fedi and `fedimint-cli` print), or as base32 with the `fedimint` prefix. It may include an
    invite code.
  - **mint v2**: `ECash` as base32 with the `fedimint` prefix.

  A `fedimint:` or `ecash:` URI wrapper is ignored, and so are spaces and line breaks. At most
  512 KiB.

Unknown fields are refused. The body is at most 1 MiB.

### The exact amount and the reissue fee

With `merchant_pays_fee: true`, the customer supplies notes worth exactly the displayed sale price. The merchant absorbs the mint fee. A paid receipt reports `amount_msat` for the sale, `mint_fee_msat` for the fee and `net_msat` for the amount credited.

With the default fee policy, the notes must cover **`amount_msat` plus the till’s reissue fee**. The reissue fee
is the federation's fee for spending the notes and issuing their value as the till's own notes.
The till gets it from the Fedimint client's own quote (`reissue_fee_quote` for v1,
`receive_fee_quote` for v2), worked out against the till's wallet as it is at that moment. On a
federation without mint fees, the fee is 0 and the notes must be worth exactly `amount_msat`.

If the notes are worth any other amount, the till refuses them with nothing taken, and says what
it needs:

```json
{"ok": false, "error": "amount_mismatch", "detail": "…",
 "notes_msat": 21000, "reissue_fee_msat": 400, "required_notes_msat": 21400}
```

The app still holds the notes it sent. It can ask the customer for notes worth
`required_notes_msat`, or upload the same notes again with `amount_msat` set to
`notes_msat - reissue_fee_msat` if the price allows. The fee depends on the till's wallet at that
moment, so it can change slightly between two requests.

### What is checked before anything is consumed

Nothing is written, and the notes stay the phone's, when any of these checks fails:

| HTTP | `error` | Why |
|---|---|---|
| 400 | `bad_request` | The body is malformed (it's never echoed, because it holds the notes), or `client_ref`/`amount_msat` is out of range |
| 400 | `unsupported_notes` | Not a Fedimint eCash string this till reads |
| 400 | `invalid_notes` | A note isn't validly signed by this federation's mint, has an unknown denomination, appears twice, or the notes are worth nothing |
| 409 | `wrong_federation` | The notes (or their invite) name another federation |
| 409 | `wrong_mint` | Mint v1 notes on a mint v2 federation, or the other way round |
| 409 | `wrong_asset` | Mint v2 notes of a unit other than Bitcoin |
| 409 | `uneconomical_notes` | Mint v2: a note is worth no more than the fee to reissue it |
| 409 | `amount_mismatch` | See above |
| 409 | `notes_already_used` | These notes were already handed to this till under another `client_ref` |
| 409 | `conflict` | This `client_ref` holds another eCash payment (other notes or amount), or a card sale, charge or quote |
| 503 | `fee_unknown` | The till couldn't price the reissue right now. Try again |
| 503 | `ecash_unavailable` | This till takes no phone eCash |

These errors use the till's usual error body `{"ok": false, "error", "detail"}`.

### The answer

Once the notes pass these checks, the till writes a receipt for `client_ref` to disk and only then
hands the notes to its wallet. The answer has this shape, and so does every status lookup:

```json
{"client_ref": "sale-41", "amount_msat": 21000, "status": "paid", "sale_id": 17}
```

| `status` | HTTP | Meaning |
|---|---|---|
| `"paid"` | 200 | The federation accepted the reissue, and the till's new notes are issued into its wallet. `sale_id` is the sale in `GET /v1/sales`. It's missing only if the ledger couldn't be written yet; the till adds it in the background. |
| `"pending"` | 202 | The wallet has the notes but the outcome isn't known yet (waits 30 s). The federation may be slow or unreachable. **Don't treat it as paid or failed.** Look it up later. |
| `"failed"` | 200 | Nothing was credited, and nothing ever will be under this `client_ref`. The reply adds `error`, and usually `detail`. |

`failed` gives one of these `error` codes:

- `rejected`: the federation refused the notes, usually because one was already spent elsewhere.
- `interrupted`: the till stopped after writing the receipt and before taking the notes. The
  phone still holds valid notes.
- `submit_failed`: the wallet didn't take the notes. The phone still holds them.
- `notes_already_used`: another `client_ref` took these notes first.
- `amount_mismatch`: when an interrupted upload was resumed, the fee had changed. Nothing was
  taken.

After `interrupted`, `submit_failed` or `amount_mismatch`, the notes are still good. They can pay
the sale under a **new** `client_ref`.

## GET /pos/ecash/status/{client_ref}

This recovers the outcome after a lost response, a crash on either side, or a `pending` answer. It
returns the same body as above (it waits up to 3 s for a pending reissue). An unknown reference
gets `404 {"ok": false, "error": "unknown"}`, which means nothing was taken under it.

## Retries and repeats

- **Lost response, or an upload cut short.** Send the same `POST` again with the same
  `client_ref`, `amount_msat` and notes. The serialization can differ, for example base64 instead
  of base32. Alternatively, `GET` the status. Either way the reply is the same receipt, and the
  notes are never credited twice.
- **Till restarted mid-upload.** The receipt says how far it got:
  - The notes reached the wallet: the till follows the reissue to its end.
  - The notes never reached the wallet: the phone's own retry of the `POST` resumes the upload. A
    status lookup instead closes the receipt as `failed`/`interrupted`. This is final, so the
    till can never take those notes under that reference later.
- **The same notes at two registers, or under two references.** The Fedimint client derives the
  reissue's operation id from the notes, and the till keeps a claim per set of notes. The first
  reference gets the sale. Every other reference gets `409 notes_already_used` and nothing is
  taken. Two uploads at the same moment are handled one at a time.
- **Card and phone under one reference.** A `client_ref` held by a phone eCash receipt is refused
  by `POST /v1/charge` and by quoted card sales (`409 conflict`). A reference held by a card sale
  is refused here.
- **Phone never comes back.** A background task on the till finishes open receipts every 30 s and
  records their sales.

## What the till keeps

`<data_dir>/pos-ecash/<sha256(client_ref)>.json` holds one receipt per sale (mode 0600, written
atomically). `<data_dir>/pos-ecash/notes/<notes key>.json` holds the reference that claimed a set
of notes. The notes key is the sha256 of the notes' sorted nonces. **Neither holds the notes.**
The till never logs the notes or echoes them in an answer. As usual for a Fedimint wallet, the
till's own client database records the reissue.

A sale has `price_msat = amount_msat` and `fees_msat` set to the reissue's fee as the client
recorded it. `received_msat` is what the wallet gained, and `inputs`/`change` are empty. If the
real fee differed from the quote, `received_msat` (and `overpaid_msat` or a warning) says so.

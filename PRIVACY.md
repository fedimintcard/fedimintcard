# Privacy policy

Fedimint Card Setup and Fedimint Card POS ("the apps") are published by Island Bitcoin LLC.
This policy says what the apps and the Fedimint Card registry they work with collect, and why.

Updated 30 November 2026.

## What we do not do

- No advertising, no ad identifiers, no analytics or tracking SDKs.
- We do not sell or share data with third parties for their own use.
- The apps never ask for your name, email address, phone number, location, contacts or photos.
  The camera is used only to scan QR codes on screen, and images are not stored or sent anywhere.

## Fedimint Card Setup

Used by card operators.

- **Operator account.** You sign in to a Fedimint Card registry with an operator name and password
  that the registry's administrator created for you. The registry stores the name and a salted hash
  of the password, never the password itself, and keeps a record of your sign-in sessions.
- **Cards you set up.** For each card, the registry stores a short card identifier, the card's
  public keys, the federation it belongs to, its batch, its PIN policy (not the PIN) and when it was
  set up. The card creates its private spending keys and keeps them on the chip.
- **Resetting a card.** The registry records the chip identifier, its issuing operator and reset history.
  The chip identifier can link separate issuances of the same physical card. The registry keeps the
  card-management keys it issued. With the card present, those keys allow the applet to be deleted
  or reinstalled. An encrypted registry backup also contains the management keys.
- **Tills you approve.** The registry stores each till's name and a hash of its access token.
  When a till requests pairing, the registry uses a hash of its network address to limit requests.
  This counter uses an hourly window.

## Fedimint Card POS

Used by merchants. The app has no accounts.

- The app talks to the merchant's own till, a service the merchant runs and pairs the phone with.
  It sends the till the amounts entered, the card's identifier and the signatures the card makes, so
  the till can charge, check or top up the card.
- **Your card PIN.** When you pay online, the POS phone sends the PIN you enter to the merchant’s paired till.
  When you choose a PIN through POS, the till receives your new PIN. When you change it, the till
  receives both your current and new PINs. The till can read these digits and uses them to ask the card
  to check or set the PIN. HTTPS protects the connection when the till uses an HTTPS address.
  For an offline payment, the phone checks the PIN with the card. The payment record it later sends
  to the till contains no PIN. The registry receives no PIN in any of these steps.
- To process a payment, the till sends the card identifier, amount and the card's signed eCash notes
  to the Fedimint Card registry, which records the card's notes and transactions so a card cannot be
  spent twice. The hosted registry operator can see the card's balance and payment history.
  An issuer or merchant who knows who used a card may be able to associate those records with its holder.
- If the phone cannot reach the till, the app can still take a card payment. It keeps that payment
  (the card identifier, the amount and the signatures the card made) in the app's private storage on
  the phone, which is left out of backups, until the phone reaches the till again and hands it over.
  The till then sends it to the registry as above.

- **Optional payouts to a Fedi wallet.** If a merchant enables this feature, their till sends
  eCash to the selected recipient in an encrypted Fedi chat. The chat service handles the
  participating accounts, room and message times. The till keeps the payout amount, destination
  and receipt so it can reconcile delivery and redemption.

## Where data is kept and for how long

The hosted registry runs on Cloudflare's infrastructure and exports encrypted backups to
Cloudflare R2. Older backups can still contain records removed from the live registry. Card, note and transaction records are kept for
as long as the card is in use, because they are what make the card's balance correct. Operator
accounts and till records are kept until they are removed or revoked. A till's own data stays on the
server the merchant runs it on and is under the merchant's control.

## Your choices

An operator can ask the registry's administrator to delete their account. A cardholder can ask the
operator who issued the card to retire it. For anything else, contact us.

## Contact

Island Bitcoin LLC, apple@islandbitcoin.com

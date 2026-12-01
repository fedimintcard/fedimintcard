# Fedi payout companion

This private 4.1 component delivers a till’s eCash export to a merchant’s Fedi wallet through an encrypted direct chat. Run one companion for each recipient, alongside the till on a trusted machine. The recipient must have joined the source federation. An independent encrypted acknowledgement from the recipient’s app records the mint reissue.

## Pair the recipient

Use Node 24 and a dedicated Fedi Matrix account and device. Install dependencies with `npm ci`. Give the companion a persistent directory readable only by the service user (mode `0700`). Set `FEDI_PAYOUT_DIR` to its absolute path. Put that dedicated device’s authenticated Matrix session (`user_id`, `device_id`, `access_token`) in `sender-session.json` there with mode `0600`. Set a recognizable display name for the till account. Generate the private local API credential with `(umask 077; openssl rand -hex 32 > "$FEDI_PAYOUT_DIR/bearer-token")`.

Read the merchant’s full Matrix ID from their Fedi profile. Run `node pair.cjs '@recipient:m1.8fa.in'` with that actual ID. Give the displayed challenge to the merchant through an independent channel. They open a fresh one-to-one Fedi chat with the displayed till account and send the challenge. Pairing verifies encryption, both members and both devices. Additional devices or membership changes pause delivery. Treat replacing either device as a new enrollment. Reconcile old receipts before replacing a pairing.

## Run

Start the companion with `npm start`. It listens on IPv4 loopback, by default on port 35981. Set `FEDI_PAYOUT_PORT` to use another port. The till reads the local bearer credential and endpoint from its wallet-specific configuration. Use the merchant’s confirmed fingerprint when enabling payouts.

The local API accepts authenticated `GET /v1/recipient` and `PUT /v1/transfers/{stable_payout_id}`. Each transfer binds the sender’s mint operation, federation, amount, recipient, room, fingerprint and note contents. A retry uses the original encrypted event. The till retains the pending transfer until the recipient’s shipping app confirms redemption. A delivery acknowledgement alone means the encrypted message reached the chat server. The recipient can open Fedi to complete a pending claim.

Back up the stopped companion’s entire private directory with the corresponding till wallets. It holds session credentials, encryption keys and the durable outbox. Only one process may use an identity. After restoration reconcile any transfer made since the backup before enabling new sends. Keep the outbox and encryption database together.

## Packaged till

The image includes Node 24, the pairing helper at `/opt/fedi-payout/pair.cjs`, and
`/usr/local/bin/card-fedi-companions`. Run the supervisor alongside the till in
the same network namespace. Each federation wallet gets a private directory at
`/data/fedi-companions/<full lowercase federation ID>/` with its own sender
device, credentials, pairing and outbox. Complete enrollment first, then write
the unique local TCP port as a decimal number in the directory’s `port` file.
Set the wallet’s `fedi-companion.json` endpoint and bearer to match. Restart the
supervisor to load these entries. With no entries the till can operate normally.

Restore all wallet and companion data together while both services are stopped.
Before starting a restored installation, create `/data/fedi-restore-hold`.
The supervisor leaves every sender offline while this marker exists. Retire
the previous instance, reconcile transfers made after the backup, and verify
the sender and recipient devices before removing the marker and restarting
the supervisor. An old backup alone cannot establish that later transfers
were never received.

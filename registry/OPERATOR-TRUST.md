# Registry trust settings for a 4.1 upgrade

## Before enabling writes

1. Keep an encrypted registry snapshot and its separately held decryption identity. Check the snapshot contains the existing card-manager escrows and federation keys. Each newly issued card-manager key set incorporates fresh randomness. A later issuance on the same chip produces different keys. An existing escrow continues to return its original bytes.
2. Compare each operator’s federation ID, mint scheme and complete set of denomination keys with an independently authenticated copy of the guardians’ client configuration. For a new federation, approve that configuration before starting the till. Existing pins survive an upgrade and retain their original provenance. An exact approval against an existing pin is safe to repeat. A conflict needs investigation before accepting payments.
3. Identify the tills that need to add or renew keys during a physical card tap. Review their operator, software, pairing and access to the reader. Enable slot-key writes only on these tills. The migration starts all till grants off. Ordinary use of existing keys and exact retries continue. A sale requiring a new or renewed slot needs a trusted reader.

## Approve a mint configuration

Use the normal operator session issued by `POST /auth/operator/session` over HTTPS against the intended registry. These examples assume `REGISTRY_URL` is its HTTPS origin, and `OPERATOR_CURL_CONFIG` names a private, owner-readable curl configuration containing the session bearer header. Keep the credential out of shell history and logs.

Prepare `verified-mint.json` using the federation configuration obtained independently of the till. Include `federation_id` (64 lowercase hex characters), `mint_version` (`v1` or `v2`), and `tbs_pks`, an object mapping **every** decimal denomination in millisatoshis to its compressed aggregate G2 key in hex. Preserve denomination strings exactly.

```sh
curl --fail-with-body --config "$OPERATOR_CURL_CONFIG" \
  --json @verified-mint.json "$REGISTRY_URL/registry/federation-keys"
```

A successful response allows matching reports from that operator’s paired tills. A 409 indicates a conflicting pinned configuration. Retain the original record and reconcile it with the guardians. There is no in-place rotation through this endpoint.

## Grant a reader permission to update card slot keys

```sh
curl --fail-with-body --config "$OPERATOR_CURL_CONFIG" "$REGISTRY_URL/tills"
curl --fail-with-body --config "$OPERATOR_CURL_CONFIG" --request PUT \
  --json '{"enabled":true}' "$REGISTRY_URL/tills/$TILL_ID/slot-key-access"
```

Select the live till by its numeric ID. Repeating the request with `{"enabled":false}` removes write permission. Removing a lost till through the existing revocation flow disables its token entirely. A grant authorizes this reader for cards under its operator. It relies on the reader software and its handling of the physical card. Keep the reader’s credentials private.

## After an offline restore

Format 3 (schema 18) includes offline spent and change holds, their original first-seen times and reporting tills, signed releases, pending card identity reservations, approved federation configurations and manager-key escrows. After a complete restore, recover each operator account, issue fresh till credentials and reauthorize trusted readers. Imported passwords, till tokens and slot-key grants are disabled.

Format 1 (schemas 15 and 16) and format 2 (schema 17) omitted every offline slot hold. Both load into a fresh database for inspection. The importer records a durable recovery hold in the same transaction. Every registry-backed reader, writer and health check returns 503. The public Bitcoin header is independent of registry state. Further exports retain the hold and its source archive date. The registry has no command to lift it. Use a verified complete backup from the authoritative database for service recovery. A partial card scan, expired grace period or fresh credentials cannot establish the missing history. Format 1 also omitted outstanding card identity reservations.

An in-place upgrade preserves the holds in the existing database. If historical disabled-credential markers identify a previous archive restore, the migration quarantines that database too. The original archive date and schema are unknown in that case. Before upgrading or creating a serviceable format 4 backup, confirm the database is authoritative and has never been reconstructed from an archive that omitted holds. If its recovery history is uncertain, keep it out of service and obtain the authoritative copy. Do not start an older binary on a quarantined database. Earlier schemas require their own inspection tools.

A registered card retains its original certified attestation identity. Use the verified reset and reissue process when a replacement identity is needed.

### Pending offline payments after a registry restore

A freshly paired till may need to finish a payment that the registry recorded under its old till ID. Match the merchant, card, transaction and replacement till against the merchant’s original receipt and pairing first. With the owning operator’s session, send a POST to `/registry/offline-reports/recover` with `short_id`, `txid`, `original_till` and `replacement_till`. This authorizes the replacement to retry that one saved payment. The replacement’s next sync must present the exact original receipt. A change release also requires the same card and slot keys. The original till keeps its place in the payment history and its old credential stays disabled.

A previously revoked till, an older refusal with incomplete evidence, or an archive missing payment holds requires manual reconciliation. An ambiguous receipt stays queued. Some held slots need a later settlement check before the card can receive its change.

Format 4 also preserves eligibility to reconcile an individual receipt after successive restores. Each restore disables every old credential and requires pairing and approval again. Explicit revocation cancels the old till’s recovery eligibility. Format 3 includes the slot holds but cannot recover eligibility lost by a previous restore.

## Independent settlement checks

Set the registry deployment's `SETTLEMENT_GUARDIANS` JSON map from an independently verified federation client configuration. Each federation ID maps to its mint `version` (`v1` or `v2`), numeric mint instance `module`, and `guardians`, an array of the HTTPS JSON-RPC URLs of **all** configured peers, one per guardian. Confirm the federation ID, mint instance and denomination keys against the operator-approved configuration. An omitted peer changes the quorum. Each endpoint must support JSON-RPC batches over HTTPS. An Iroh-only federation needs an independently operated authenticated transport before it can be enabled here.

The registry checks each responding guardian's federation ID in the same batch. For mint v1 it asks about the exact note nonce. For mint v2 it checks the consensus recovery history and can resume on a later report. Missing configuration, disagreement with the till, or insufficient guardian replies leaves the note held. Change reported without a companion input or prior release stays held for reconciliation.

An unspent answer describes the observation time. The existing 37-day recovery policy depends on tills registering a sale before submitting it to the federation and honoring the registry's release. It cannot invalidate a privately retained signed transaction at the federation.

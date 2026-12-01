# Iroh settlement verification

Run one registry-operated bridge per federation and mint module on a host independent of the tills. The bridge opens a read-only connection to each guardian named in the federation configuration. The Worker collects the replies and calculates the quorum. When it cannot obtain a quorum, the payment stays held.

Build from the host workspace with `cargo build --locked --release --bin settlement-bridge`. Run the binary with the following environment, under a service account with read access to the federation invite file. The bridge needs no wallet database, card PIN or issuer signing key.

| Variable | Island Bitcoin Community |
|---|---|
| SETTLEMENT_FEDERATION | `9dc886ab35c45c162b27fa3da6fe356375b074b5496c7e9afa5b1c8e7fd61288` |
| SETTLEMENT_MODULE | `1` |
| SETTLEMENT_PORT | An available loopback port |
| SETTLEMENT_INVITE_FILE | Path to the independently obtained invite |

Route the protected HTTPS origin to the loopback listener through a private tunnel. Require a registry-only Cloudflare Access service token on the whole origin. Configure the Worker's `SETTLEMENT_GUARDIANS` **secret** as a JSON object keyed by the federation ID. Set `version` to `v1`, `module` to `1`, and `guardians` to the four distinct HTTPS URLs at paths `/guardians/0` through `/guardians/3`. The `access` object has fields `origin` (scheme and host), `clientId`, and `clientSecret`. Every URL must match that origin to receive the credentials. Restrict the origin to the bridge and disable public access to the local listener.

Before enabling a federation, compare the full peer set and module with its independent client configuration. Check a fresh public nonce through the Worker's verifier and require the pinned federation ID and the expected quorum. A missing route, expired Access token or unavailable quorum leaves the result unknown. Rotate the service token at the proxy and in the Worker secret together.

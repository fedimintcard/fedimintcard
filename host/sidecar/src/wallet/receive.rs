//! Phone eCash into the till's wallet (`crate::pos_ecash`, docs/POS-ECASH.md).
//!
//! Four steps, each on the stock client of the federation's own Bitcoin mint:
//!
//! 1. [`Wallet::check_phone_notes`]: recognize the serialization, then check, with nothing
//!    consumed, that the notes are this federation's, of its Bitcoin mint, signed under its keys,
//!    each note once, none uneconomical. The reissue's operation id is derived here, exactly as the
//!    client derives it, so a record can name the operation before it exists.
//! 2. [`Wallet::phone_receive_fee_msat`]: the client's own dry-run quote of the reissue's fees
//!    (`reissue_fee_quote` / `receive_fee_quote`), over the wallet as it is now.
//! 3. [`Wallet::submit_phone_receive`]: the stock reissue (`reissue_external_notes` / `receive`).
//!    Its operation id is a hash of the notes, so handing the same notes in again is refused by the
//!    client as already received: never a second credit.
//! 4. [`Wallet::phone_receive_outcome`]: the operation, followed in the client's durable state to
//!    its end. `Credited` only once the new notes are issued into the wallet.
//!
//! The notes never reach a log, an error message or a `Debug` print ([`CheckedNotes`]).

use std::collections::BTreeSet;
use std::str::FromStr as _;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use fedimint_card_pos_core::mint::MintFee;
use fedimint_core::base32::{FEDIMINT_PREFIX, decode_prefixed};
use fedimint_core::bitcoin::hashes::{Hash as _, sha256};
use fedimint_core::core::OperationId;
use fedimint_core::encoding::Encodable as _;
use fedimint_mint_client::{MintOperationMetaVariant, OOBNotes, ReissueExternalNotesError, ReissueExternalNotesState};
use fedimint_mintv2_client::{ECash, FinalReceiveOperationState, ReceiveECashError};
use futures::StreamExt as _;

use super::{MintVersion, Wallet};

/// URI wrappers a phone may put around the notes string. Each has a `:`, which neither base64
/// nor fedimint's base32 alphabet contains, so stripping one never eats part of a bare string.
const URI_PREFIXES: [&str; 4] = ["fedimint://", "fedimint:", "ecash://", "ecash:"];

/// The notes string as the decoders take it: the URI wrapper (if any) dropped, and every space or
/// line break removed (a string copied out of a chat or a QR scanner often carries them).
pub fn note_text(text: &str) -> String {
    let mut t = text.trim();
    loop {
        let before = t;
        for p in URI_PREFIXES {
            if t.get(..p.len()).is_some_and(|head| head.eq_ignore_ascii_case(p)) {
                t = t[p.len()..].trim_start();
                break;
            }
        }
        if t.len() == before.len() {
            break;
        }
    }
    t.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Why phone eCash was refused before anything was consumed: an API code and a sentence. Neither
/// ever quotes the notes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveRefusal {
    pub code: &'static str,
    pub detail: String,
}

fn refuse(code: &'static str, detail: impl Into<String>) -> ReceiveRefusal {
    ReceiveRefusal { code, detail: detail.into() }
}

pub(crate) enum IncomingNotes {
    V1(OOBNotes),
    V2(ECash),
}

/// Notes [`Wallet::check_phone_notes`] accepted. `Debug` shows amounts and ids, never the notes.
pub struct CheckedNotes {
    pub(crate) notes: IncomingNotes,
    /// The notes' face value.
    pub face_msat: u64,
    pub note_count: usize,
    /// The id the stock client gives the reissue of exactly these notes.
    pub operation_id: OperationId,
    /// sha256 (hex) of the mint version and the notes' sorted nonces: the same notes under any
    /// packaging (with or without an invite, base64 or base32) give the same key.
    pub notes_key: String,
}

impl std::fmt::Debug for CheckedNotes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedNotes")
            .field("face_msat", &self.face_msat)
            .field("note_count", &self.note_count)
            .field("operation_id", &hex::encode(self.operation_id.0))
            .finish_non_exhaustive()
    }
}

/// Where a phone receive stands in the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiveOutcome {
    /// The reissue was accepted and its new notes are issued into the wallet. `fee_msat`: what the
    /// client recorded the transaction paid, when it says.
    Credited { txid: String, fee_msat: Option<u64> },
    /// The federation refused the transaction (a note was spent already): nothing was credited,
    /// and nothing ever will be for this operation.
    Rejected(String),
    /// Not over yet (or not within the wait).
    Pending,
}

fn notes_key(version: &[u8], mut nonces: Vec<[u8; 33]>) -> String {
    nonces.sort_unstable();
    let mut bytes = version.to_vec();
    for n in &nonces {
        bytes.extend_from_slice(n);
    }
    sha256::Hash::hash(&bytes).to_string()
}

/// The id `MintClientModule::reissue_external_notes` (fedimint v0.13) gives the reissue of
/// `oob`: `sha256("oob-reissue" ‖ consensus encoding of the notes)`, the `OOBReissueTag` hash.
/// The invite and the federation prefix are not part of it.
pub fn v1_reissue_operation_id(oob: &OOBNotes) -> OperationId {
    let mut bytes = b"oob-reissue".to_vec();
    bytes.extend(oob.notes().consensus_encode_to_vec());
    OperationId(sha256::Hash::hash(&bytes).to_byte_array())
}

impl Wallet {
    /// Recognize and check phone eCash against this federation's own mint, consuming nothing.
    ///
    /// Takes the stock serializations of the mint the wallet uses: for mint v1, `OOBNotes` in
    /// base64 (URL-safe or standard, as Fedi and fedimint-cli print them) or `fedimint`-prefixed
    /// base32, with or without an invite; for mint v2, the `fedimint`-prefixed base32 `ECash`. A
    /// `fedimint:` or `ecash:` URI wrapper and whitespace are ignored ([`note_text`]).
    pub fn check_phone_notes(&self, text: &str) -> std::result::Result<CheckedNotes, ReceiveRefusal> {
        let t = note_text(text);
        if t.is_empty() {
            return Err(refuse("unsupported_notes", "the request carries no eCash notes"));
        }
        let v1 = || OOBNotes::from_str(&t).ok();
        let v2 = || decode_prefixed::<ECash>(FEDIMINT_PREFIX, &t).ok();
        let unsupported = || refuse("unsupported_notes", "the notes are not in a Fedimint eCash format this till reads");
        match self.mint_version {
            MintVersion::V1 => match v1() {
                Some(n) => self.check_v1(n),
                None if v2().is_some() => {
                    Err(refuse("wrong_mint", "these are mint v2 eCash notes; this till's federation uses the mint v1 module"))
                }
                None => Err(unsupported()),
            },
            MintVersion::V2 => match v2() {
                Some(n) => self.check_v2(n),
                None if v1().is_some() => {
                    Err(refuse("wrong_mint", "these are mint v1 eCash notes; this till's federation uses the mint v2 module"))
                }
                None => Err(unsupported()),
            },
        }
    }

    fn check_v1(&self, oob: OOBNotes) -> std::result::Result<CheckedNotes, ReceiveRefusal> {
        let ours = self.federation_id();
        if oob.federation_id_prefix() != ours.to_prefix() || oob.federation_invite().is_some_and(|i| i.federation_id() != ours) {
            return Err(refuse("wrong_federation", "the notes were issued by another federation"));
        }
        let mut seen = BTreeSet::new();
        let mut nonces = vec![];
        for (_, note) in oob.notes().iter_items() {
            let nonce = note.spend_key.public_key();
            if !seen.insert(nonce) {
                return Err(refuse("invalid_notes", "the same note appears twice"));
            }
            nonces.push(nonce.serialize());
        }
        if nonces.is_empty() {
            return Err(refuse("invalid_notes", "the request carries no eCash notes"));
        }
        let mint = self.mint().map_err(|_| refuse("mint_unavailable", "the till's Bitcoin mint client is not available"))?;
        // Signatures under this federation's keys, known denominations, spend keys matching nonces.
        let face =
            mint.validate_notes(&oob).map_err(|_| refuse("invalid_notes", "a note is not validly signed by this federation's mint"))?.msats;
        if face == 0 {
            return Err(refuse("invalid_notes", "the notes are worth nothing"));
        }
        Ok(CheckedNotes {
            face_msat: face,
            note_count: nonces.len(),
            operation_id: v1_reissue_operation_id(&oob),
            notes_key: notes_key(b"mint-v1", nonces),
            notes: IncomingNotes::V1(oob),
        })
    }

    fn check_v2(&self, ecash: ECash) -> std::result::Result<CheckedNotes, ReceiveRefusal> {
        if !ecash.unit().is_bitcoin() {
            return Err(refuse("wrong_asset", "the notes are not Bitcoin eCash"));
        }
        if ecash.mint() != Some(self.federation_id()) {
            return Err(refuse("wrong_federation", "the notes were issued by another federation"));
        }
        // Federation, unit, denominations, signatures and duplicates, as `ecash import` checks.
        let face = self.validate_v2_ecash(&ecash).map_err(|e| refuse("invalid_notes", format!("{e:#}")))?.msats;
        let notes = ecash.notes();
        if let MintFee::V2(f) = &self.mint_cfg.fee_consensus
            && notes.iter().any(|n| n.amount() <= f.base_fee())
        {
            return Err(refuse("uneconomical_notes", "a note is worth no more than the fee to reissue it"));
        }
        let nonces = notes.iter().map(|n| n.keypair.public_key().serialize()).collect::<Vec<_>>();
        Ok(CheckedNotes {
            face_msat: face,
            note_count: nonces.len(),
            operation_id: OperationId::from_encodable(&ecash),
            notes_key: notes_key(b"mint-v2", nonces),
            notes: IncomingNotes::V2(ecash),
        })
    }

    /// The client's own quote of the federation fees reissuing these notes pays now: their input
    /// fees and the issuance of the change, over the wallet's current notes. A dry run.
    pub async fn phone_receive_fee_msat(&self, n: &CheckedNotes) -> Result<u64> {
        Ok(match &n.notes {
            IncomingNotes::V1(oob) => self.mint()?.reissue_fee_quote(oob).await?.total().get_bitcoin().msats,
            IncomingNotes::V2(e) => self.mint_v2()?.receive_fee_quote(e).await?.total().get_bitcoin().msats,
        })
    }

    /// Whether the client has operation `op` (submitted, whatever came of it).
    pub async fn operation_known(&self, op: OperationId) -> bool {
        self.client.operation_log().get_operation(op).await.is_some()
    }

    /// Hand the notes to the stock reissue, tagged with `client_ref`. Answers the operation; notes
    /// the client already received answer their earlier operation. An error means the client
    /// recorded nothing (its submission is one database transaction).
    pub async fn submit_phone_receive(&self, n: CheckedNotes, client_ref: &str) -> Result<OperationId> {
        let meta = serde_json::json!({ "pos_ecash_client_ref": client_ref });
        let op = n.operation_id;
        match n.notes {
            IncomingNotes::V1(oob) => match self.mint()?.reissue_external_notes(oob, meta).await {
                Ok(id) => {
                    if id != op {
                        tracing::warn!("phone eCash {client_ref}: the client named its reissue differently than expected");
                    }
                    Ok(id)
                }
                Err(ReissueExternalNotesError::AlreadyReissued) => Ok(op),
                Err(e) => Err(anyhow!("the reissue was not submitted: {e}")),
            },
            IncomingNotes::V2(e) => match self.mint_v2()?.receive(e, meta).await {
                Ok(id) => Ok(id),
                Err(ReceiveECashError::AlreadyReceived) => Ok(op),
                Err(e) => Err(anyhow!("the receive was not submitted: {e}")),
            },
        }
    }

    /// Follow the receive `op` in the client's durable state for up to `wait`. Read again after a
    /// restart, it answers from what the client recorded.
    pub async fn phone_receive_outcome(&self, op: OperationId, wait: Duration) -> Result<ReceiveOutcome> {
        let deadline = Instant::now() + wait;
        let left = || deadline.saturating_duration_since(Instant::now());
        let entry = self.client.operation_log().get_operation(op).await.context("the wallet has no such receive operation")?;
        let txid = match self.mint_version {
            MintVersion::V1 => {
                let meta: fedimint_mint_client::MintOperationMeta = entry.try_meta().context("reading the reissue's record")?;
                let txid = match meta.variant {
                    MintOperationMetaVariant::Reissuance { txid: Some(t), .. } => t,
                    MintOperationMetaVariant::Reissuance { legacy_out_point: Some(o), .. } => o.txid,
                    _ => bail!("the operation is not a reissue"),
                };
                let updates = self.client.transaction_updates(op).await;
                match tokio::time::timeout(left(), updates.await_tx_accepted(txid)).await {
                    Err(_) => return Ok(ReceiveOutcome::Pending),
                    Ok(Err(e)) => return Ok(ReceiveOutcome::Rejected(e)),
                    Ok(Ok(())) => {}
                }
                // Accepted: credited once every new note is issued.
                let mint = self.mint()?;
                let mut stream = mint.subscribe_reissue_external_notes(op).await?.into_stream();
                let issued = tokio::time::timeout(left(), async {
                    while let Some(state) = stream.next().await {
                        match state {
                            ReissueExternalNotesState::Done => return Ok(()),
                            ReissueExternalNotesState::Failed(e) => return Err(e),
                            ReissueExternalNotesState::Created | ReissueExternalNotesState::Issuing => {}
                        }
                    }
                    Err("the reissue's updates ended early".to_owned())
                })
                .await;
                match issued {
                    Err(_) => return Ok(ReceiveOutcome::Pending),
                    Ok(Err(e)) => {
                        tracing::warn!("a phone eCash reissue was accepted but its notes are not issued yet: {e}");
                        return Ok(ReceiveOutcome::Pending);
                    }
                    Ok(Ok(())) => {}
                }
                txid
            }
            MintVersion::V2 => {
                match tokio::time::timeout(left(), self.mint_v2()?.await_final_receive_operation_state(op)).await {
                    Err(_) => return Ok(ReceiveOutcome::Pending),
                    Ok(Err(e)) => return Err(anyhow!("reading the receive: {e}")),
                    Ok(Ok(FinalReceiveOperationState::Rejected)) => {
                        return Ok(ReceiveOutcome::Rejected("the federation refused the notes: one was already spent".into()));
                    }
                    Ok(Ok(FinalReceiveOperationState::Success)) => {}
                }
                let fedimint_mintv2_client::MintOperationMeta::Receive { change_outpoint_range, .. } =
                    entry.try_meta::<fedimint_mintv2_client::MintOperationMeta>().context("reading the receive's record")?
                else {
                    bail!("the operation is not a mint v2 receive");
                };
                let txid = change_outpoint_range.txid();
                let outputs = change_outpoint_range.into_iter().collect();
                match tokio::time::timeout(left(), self.client.await_primary_bitcoin_module_outputs(op, outputs)).await {
                    Err(_) => return Ok(ReceiveOutcome::Pending),
                    Ok(Err(e)) => {
                        tracing::warn!("a phone eCash receive was accepted but its notes are not issued yet: {e}");
                        return Ok(ReceiveOutcome::Pending);
                    }
                    Ok(Ok(())) => {}
                }
                txid
            }
        };
        let fee_msat = self.client.get_operation_fees(op).await.ok().flatten().map(|a| a.get_bitcoin().msats);
        Ok(ReceiveOutcome::Credited { txid: txid.to_string(), fee_msat })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_wrappers_and_whitespace_are_dropped_and_nothing_else() {
        assert_eq!(note_text("  AwEE nUrj\ngAD7=  "), "AwEEnUrjgAD7=");
        assert_eq!(note_text("fedimint:AwEEnUrj"), "AwEEnUrj");
        assert_eq!(note_text("FEDIMINT://AwEEnUrj"), "AwEEnUrj");
        assert_eq!(note_text("ecash:fedimint0abc"), "fedimint0abc");
        assert_eq!(note_text("ecash://  fedimint:abc"), "abc");
        // Base32 notes start with the bare prefix: it is the decoder's, not a wrapper.
        assert_eq!(note_text("fedimint0abc"), "fedimint0abc");
        // Standard base64 may hold `/` and `+`; no colon, so no wrapper is taken off.
        assert_eq!(note_text("ab/cd+ef=="), "ab/cd+ef==");
        assert_eq!(note_text("é:x"), "é:x");
        assert_eq!(note_text(" \n "), "");
    }

    #[test]
    fn the_notes_key_ignores_order() {
        let a = [2u8; 33];
        let b = [3u8; 33];
        assert_eq!(notes_key(b"mint-v1", vec![a, b]), notes_key(b"mint-v1", vec![b, a]));
        assert_ne!(notes_key(b"mint-v1", vec![a, b]), notes_key(b"mint-v2", vec![a, b]));
        assert_ne!(notes_key(b"mint-v1", vec![a]), notes_key(b"mint-v1", vec![a, b]));
    }
}

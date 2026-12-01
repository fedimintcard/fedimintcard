//! `card_state.json`: everything the host must remember about the card.
//!
//! The card holds only keys. Which key backs which note, the note's BLS signature, and the
//! blinding keys for in-flight issuances live here, so the file is written (atomically, with
//! fsync) *before* anything is sent to the federation or the card.
//!
//! Slot lifecycle: a slot with a cached pubkey and no note record is `free`. A topup or change
//! output records a `pending` note on it; once the federation signed it, it is `live`; after the
//! federation reports the note spent it is `spent`. A spent or `dead` slot still holds the old
//! key and must be overwritten (GEN_KEY with P2 = 1) before it can carry another note.
//!
//! An online tap may also hold slots back for one job ([`Held`], ENG-867): a 3.0 card's SPENT
//! slot whose note this file calls live, or its CHANGE slot whose key never carried a note, for a
//! transaction nobody here knows. A held note is no live note and a held slot no free one.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use fedimint_card_host_card::is_change_slot;
use serde::{Deserialize, Serialize};

// Moved to the core the POS phones share (docs/POS-OFFLINE.md); kept at the old paths.
pub use fedimint_card_pos_core::files::{HostKind, HostPending, LoadNote, create_private_dir, private_options, write_private_json};

pub const STATE_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoteStatus {
    /// Signed by the federation, not yet seen spent.
    Live,
    /// Output submitted (or about to be); blind signature not yet combined.
    Pending,
    /// The federation reports the nonce spent.
    Spent,
    /// Never became money (rejected transaction) or abandoned. The slot may be overwritten.
    Dead,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NoteRec {
    pub slot: u8,
    pub amount_msat: u64,
    /// 33-byte compressed public key (even parity) of the slot key, hex.
    pub nonce: String,
    /// 48-byte BLS signature (consensus encoding), hex. Present once `live`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    pub status: NoteStatus,
    /// Blinding key (consensus encoding), hex. Kept while `pending`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blinding_key: Option<String>,
    /// Transaction that created the note, hex, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    /// Index of the note's output in that transaction, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_idx: Option<u64>,
    /// The registry's signature over the note (DER ECDSA P-256, hex), from ops once the note is
    /// live there. A 4.0 card takes a note (`SET_NOTE`) only with it; a note without one waits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reg_sig: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlotRec {
    pub slot: u8,
    /// x-only public key, hex.
    pub pubkey: String,
    /// The card already held this key when we first saw the slot, so we do not know who else
    /// has seen it or what it was used for. Never used as a nonce; overwritten when needed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unknown: bool,
}

/// A slot overwrite that was started and may or may not have reached the card.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingOverwrite {
    pub slot: u8,
    pub old_pubkey: String,
}

/// A transaction the host built and (maybe) sent: the outputs it creates are tracked in `notes`
/// and `host_pending` under the same txid.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingTx {
    pub txid: String,
    /// Consensus encoding of the signed transaction. Resubmitting it is idempotent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_hex: Option<String>,
    /// Unsigned transaction and approval that a quoted online charge interrupted inside SIGN
    /// must finish. Only a repeat of that quote with the original card may sign this transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quoted_signing: Option<QuotedSigning>,
    /// Set (and saved) immediately before the first submission. If false after a restart the
    /// transaction never left this machine and the group is abandoned.
    #[serde(default)]
    pub submitted: bool,
    /// The federation accepted it; only collection of outputs remains.
    #[serde(default)]
    pub accepted: bool,
    /// On ops: the signed bytes were posted to ops (`submitted`) and no definitive answer came
    /// back. Never sent, never abandoned on that alone: the next job with the card posts the same
    /// bytes again, and sends only once ops has taken them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ops_unconfirmed: bool,
    /// This exact `tx_hex` received a definitive federation rejection. Saved before sending
    /// the conditional registry outcome so a restart can finish the same outcome.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub federation_rejected: bool,
    /// Nonces (hex) of the card notes it spends.
    #[serde(default)]
    pub inputs: Vec<String>,
    /// The till service's `client_ref` for this sale. Written in the same save that creates the
    /// record, so a repeat of the ref can always find its transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ref: Option<String>,
    /// Face acknowledged by the wallet, saved together with removal of its collection secrets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_msat: Option<u64>,
    /// What the sale looked like when it was built, so a sale recovered later is complete.
    #[serde(default)]
    pub price_msat: u64,
    #[serde(default)]
    pub ts_unix_ms: u64,
    #[serde(default)]
    pub overpay_msat: u64,
    #[serde(default)]
    pub fees_msat: u64,
    /// (slot, msat) of the card notes spent and of the change notes created.
    #[serde(default)]
    pub spent: Vec<(u8, u64)>,
    #[serde(default)]
    pub change: Vec<(u8, u64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuotedSigning {
    pub quote_id: String,
    pub unsigned_hex: String,
}

/// Cross-file journal for the interval between the Fedimint operation commit and the card file's txid save.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssueSubmission {
    pub operation: fedimint_core::core::OperationId,
    pub client_ref: Option<String>,
    pub notes: Vec<LoadNote>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CardState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_submission: Option<IssueSubmission>,
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub slots: Vec<SlotRec>,
    #[serde(default)]
    pub notes: Vec<NoteRec>,
    #[serde(default)]
    pub pending_overwrites: Vec<PendingOverwrite>,
    #[serde(default)]
    pub host_pending: Vec<HostPending>,
    #[serde(default)]
    pub pending_txs: Vec<PendingTx>,
    /// Sales whose `PendingTx` was removed by a process that had no sales ledger to record them
    /// in. The till service turns them into sales (and removes them) on its next sync.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tombstones: Vec<Tombstone>,
    /// Finished `issue` calls, keyed by the app's `client_ref`. Written in the save that records
    /// the notes, before the federation is charged, so a repeat of the ref gets the same answer
    /// even after a crash.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<IssueRec>,
    /// Writes a till on ops still owes the registry, oldest first (docs/OPS-PLAN.md § 6). Saved
    /// before they are sent and dropped once the registry has them, so a till that dies or loses
    /// ops in between sends them on its next job with this card.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ops_outbox: Vec<OpsWrite>,
    /// Slots this job holds back ([`Held`]). Never saved: every job swaps in the card's file and
    /// reads the card again (`CardWallet::card_strands` in `crate::ops`).
    #[serde(skip)]
    pub held: Vec<Held>,
    /// Registry signatures over notes that this card refused (`6982`) or that did not verify
    /// under the registry's key, newest last, at most [`MAX_REFUSED_REG_SIGS`]. Never kept again,
    /// so such a note waits and is asked for again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused_reg_sigs: Vec<String>,
    /// The transactions whose note signatures this till asked the registry for again, by txid
    /// (`crate::ops`): kept while one of their notes still waits.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub sig_asks: std::collections::BTreeMap<String, SigAsk>,
    /// When this till last asked the holder's load route for note signatures (ms; 0: never).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub load_ask_ms: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// At most this many refused registry signatures a card file keeps.
pub const MAX_REFUSED_REG_SIGS: usize = 64;

/// One transaction whose note signatures a till asked the registry for again.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SigAsk {
    /// When it was last asked (ms).
    pub last_ms: u64,
    /// Askings in a row that brought no signature, and card refusals of what they brought.
    pub misses: u32,
    /// The registry does not know it as a transaction (`404`): a holder's load, asked at the
    /// load route.
    #[serde(default)]
    pub load: bool,
}

impl CardState {
    /// Remember a registry signature the card refused, so no answer brings it back.
    pub fn refuse_reg_sig(&mut self, der_hex: &str) {
        if !self.refused_reg_sigs.iter().any(|s| s == der_hex) {
            self.refused_reg_sigs.push(der_hex.to_owned());
        }
        let over = self.refused_reg_sigs.len().saturating_sub(MAX_REFUSED_REG_SIGS);
        self.refused_reg_sigs.drain(..over);
    }
}

/// Why an online tap holds a slot back (ENG-867).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldKind {
    /// The card signed the slot's note away; the registry still calls the note live.
    Spent,
    /// The card is owed change on the slot; the registry sees a free keyed slot.
    Change,
}

impl HeldKind {
    /// The registry's name for it (`strandings.kind`).
    pub fn as_str(self) -> &'static str {
        match self {
            HeldKind::Spent => "spent",
            HeldKind::Change => "change",
        }
    }
}

/// A slot of a 3.0 card that an online tap holds back for the job: the card SPENT its note, or is
/// owed CHANGE on it, for a transaction neither this till nor the registry has (a POS phone's
/// offline sales lost with the phone). The card would refuse to sign the note again, and refuse
/// other change on the slot, so it stays out of the plan, out of [`CardState::live_total_msat`] and
/// out of the free slots. The registry releases it once its grace has run and the federation says
/// the note is unspent (docs/OFFLINE-PROTOCOL.md § 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub slot: u8,
    pub kind: HeldKind,
    /// The transaction the card signed or waits on, hex. `None`: not reported this tap. Either
    /// held on doubt, the card not asked (`GET_SLOT`) this tap, and reported at a later one; or
    /// signed for a charge this job abandoned, which the registry's release for that charge frees.
    pub txid: Option<String>,
    /// The note's amount (a spent slot); 0 for a change slot, which holds no note.
    pub msat: u64,
    /// When the registry may release it (ms, by its clock), once it lists the slot.
    pub release_after_ms: Option<u64>,
    /// The registry lists it as past its grace.
    pub due: bool,
}

/// One write to the ops registry that this till has decided on and not yet delivered.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum OpsWrite {
    /// How a charge ended. `change` is `(nonce, signature)` of every card change note, hex, when
    /// accepted.
    Outcome { txid: String, accepted: bool, change: Vec<(String, String)> },
    /// A slot this till re-keyed (GEN_KEY with P2 = 1).
    Slot { slot: u8, old_pubkey: String, pubkey: String },
    /// Notes this till's wallet issued to the card (`topup`), recorded once they are live.
    Load { txid: String, client_ref: String, notes: Vec<LoadNote> },
}

/// One `POST /v1/cards/issue`, kept so its `client_ref` can be replayed.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssueRec {
    pub client_ref: String,
    /// The transaction that funds the notes. Empty until the wallet has built it.
    #[serde(default)]
    pub txid: String,
    /// `(slot, msat)` created for this ref.
    #[serde(default)]
    pub notes: Vec<(u8, u64)>,
    /// The amounts the caller asked for, so a repeat with a different body can be told apart
    /// from a genuine replay.
    #[serde(default)]
    pub amounts: Vec<u64>,
    #[serde(default)]
    pub ts_unix_ms: u64,
}

/// What is left of an accepted `PendingTx` that carried a `client_ref`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Tombstone {
    pub client_ref: String,
    pub txid: String,
    pub price_msat: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_msat: Option<u64>,
    pub accepted: bool,
    #[serde(default)]
    pub ts_unix_ms: u64,
    #[serde(default)]
    pub overpay_msat: u64,
    #[serde(default)]
    pub fees_msat: u64,
    #[serde(default)]
    pub spent: Vec<(u8, u64)>,
    #[serde(default)]
    pub change: Vec<(u8, u64)>,
}

impl CardState {
    pub fn slot_pubkey(&self, slot: u8) -> Option<&str> {
        self.slots.iter().find(|s| s.slot == slot).map(|s| s.pubkey.as_str())
    }

    /// Record a key found on the card that this state file never produced.
    pub fn set_unknown_slot(&mut self, slot: u8, pubkey: String) {
        self.set_slot_pubkey(slot, pubkey);
        if let Some(s) = self.slots.iter_mut().find(|s| s.slot == slot) {
            s.unknown = true;
        }
    }

    pub fn set_slot_pubkey(&mut self, slot: u8, pubkey: String) {
        match self.slots.iter_mut().find(|s| s.slot == slot) {
            Some(s) => {
                s.pubkey = pubkey;
                s.unknown = false;
            }
            None => {
                self.slots.push(SlotRec { slot, pubkey, unknown: false });
                self.slots.sort_by_key(|s| s.slot);
            }
        }
    }

    /// Note records for the slot's *current* key.
    pub fn notes_on_current_key(&self, slot: u8) -> impl Iterator<Item = &NoteRec> {
        let pk = self.slot_pubkey(slot).map(str::to_owned);
        self.notes.iter().filter(move |n| n.slot == slot && pk.as_deref().is_some_and(|pk| nonce_matches_pubkey(&n.nonce, pk)))
    }

    /// Whether this job holds `slot` back as `kind` ([`Held`]).
    pub fn is_held(&self, slot: u8, kind: HeldKind) -> bool {
        self.held.iter().any(|h| h.slot == slot && h.kind == kind)
    }

    /// Slots below [`CHANGE_SLOTS_FROM`] whose key has never carried a note: usable for a load or
    /// an online charge's change right now. A held CHANGE slot is not: the card is owed another
    /// transaction's change there.
    ///
    /// [`CHANGE_SLOTS_FROM`]: fedimint_card_host_card::CHANGE_SLOTS_FROM
    pub fn free_slots(&self) -> Vec<u8> {
        self.unused_slots().into_iter().filter(|s| !is_change_slot(*s)).collect()
    }

    /// Slots from [`CHANGE_SLOTS_FROM`] up whose key has never carried a note: the only slots an
    /// offline charge puts change into, so no load or online change goes there.
    ///
    /// [`CHANGE_SLOTS_FROM`]: fedimint_card_host_card::CHANGE_SLOTS_FROM
    pub fn free_change_slots(&self) -> Vec<u8> {
        self.unused_slots().into_iter().filter(|s| is_change_slot(*s)).collect()
    }

    fn unused_slots(&self) -> Vec<u8> {
        self.slots
            .iter()
            .filter(|s| !s.unknown)
            .filter(|s| !self.notes_on_current_key(s.slot).any(|_| true))
            .filter(|s| !self.pending_overwrites.iter().any(|p| p.slot == s.slot))
            .filter(|s| !self.is_held(s.slot, HeldKind::Change))
            .map(|s| s.slot)
            .collect()
    }

    /// Slots whose current key carried a note that is now `spent` or `dead` (and nothing live or
    /// pending): the key is burned and the slot can be overwritten.
    pub fn overwritable_slots(&self) -> Vec<u8> {
        self.slots
            .iter()
            .filter(|s| {
                if s.unknown {
                    return true;
                }
                let mut any = false;
                for n in self.notes_on_current_key(s.slot) {
                    any = true;
                    if matches!(n.status, NoteStatus::Live | NoteStatus::Pending) {
                        return false;
                    }
                }
                any
            })
            .filter(|s| !self.pending_overwrites.iter().any(|p| p.slot == s.slot))
            .map(|s| s.slot)
            .collect()
    }

    /// Whether `slot` is a change slot ([`free_change_slots`](Self::free_change_slots)) whose
    /// current key carried notes that are all dead: the change of a sale the federation rejected.
    /// The key is burned; the till releases and re-keys the slot as one unit once a tap has
    /// checked the PIN (`CardWallet::card_dead_change`).
    pub fn dead_change_slot(&self, slot: u8) -> bool {
        let mut any = false;
        for n in self.notes_on_current_key(slot) {
            if n.status != NoteStatus::Dead {
                return false;
            }
            any = true;
        }
        any && is_change_slot(slot)
    }

    /// The live notes the card can pay with: a note on a held SPENT slot is not one.
    pub fn live_notes(&self) -> Vec<&NoteRec> {
        self.notes.iter().filter(|n| n.status == NoteStatus::Live && !self.is_held(n.slot, HeldKind::Spent)).collect()
    }

    pub fn live_total_msat(&self) -> u64 {
        self.live_notes().iter().map(|n| n.amount_msat).sum()
    }

    /// The live notes this job holds back ([`Held`]): the card signed them away for a transaction
    /// nobody here knows, so they are on hold. Most are freed by the registry's release after the
    /// grace; a double spend's still-live inputs stay held.
    pub fn stranded_notes(&self) -> Vec<&NoteRec> {
        self.notes.iter().filter(|n| n.status == NoteStatus::Live && self.is_held(n.slot, HeldKind::Spent)).collect()
    }

    pub fn stranded_total_msat(&self) -> u64 {
        self.stranded_notes().iter().map(|n| n.amount_msat).sum()
    }

    /// When the last of [`stranded_notes`](Self::stranded_notes) may be released (ms, by the
    /// registry's clock). `None` while there is no date to wait for: none is held, one is not
    /// listed by the registry yet (its grace starts when its report lands), or every one is due.
    pub fn stranded_until_ms(&self) -> Option<u64> {
        let mut until = None;
        for h in self.held.iter().filter(|h| h.kind == HeldKind::Spent) {
            if !self.notes.iter().any(|n| n.slot == h.slot && n.status == NoteStatus::Live) {
                continue;
            }
            let at = h.release_after_ms?;
            if !h.due {
                until = until.max(Some(at));
            }
        }
        until
    }
}

/// 33-byte compressed key (hex) against an x-only key (hex).
pub fn nonce_matches_pubkey(nonce_hex: &str, xonly_hex: &str) -> bool {
    nonce_hex.len() == 66 && nonce_hex[2..] == *xonly_hex
}

/// A state file on disk. Every mutation goes through [`StateStore::save`].
pub struct StateStore {
    path: PathBuf,
    pub state: CardState,
}

impl StateStore {
    /// Load `path`, or start empty if it does not exist.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let state = match std::fs::read(&path) {
            Ok(bytes) => {
                let st: CardState = serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
                if st.version > STATE_VERSION {
                    bail!("{} has version {}, this build understands {STATE_VERSION}", path.display(), st.version);
                }
                st
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => CardState { version: STATE_VERSION, ..Default::default() },
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        Ok(Self { path, state })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Save durably ([`write_private_json`]).
    pub fn save(&self) -> Result<()> {
        write_private_json(&self.path, &self.state)
    }

    /// Append `line` to `cashouts.log` next to the state file (mode 0600) and fsync it. Used for
    /// ecash strings that must not be lost; call before deleting the records that produced them.
    pub fn append_cashout_log(&self, line: &str) -> Result<()> {
        let path = self.path.with_file_name("cashouts.log");
        let mut f = private_options().append(true).open(&path).with_context(|| format!("opening {}", path.display()))?;
        writeln!(f, "{line}")?;
        f.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pk(n: u8) -> String {
        format!("{:02x}", n).repeat(32)
    }
    fn note(slot: u8, key: u8, status: NoteStatus) -> NoteRec {
        NoteRec {
            slot,
            amount_msat: 1024,
            nonce: format!("02{}", pk(key)),
            signature: None,
            status,
            blinding_key: None,
            txid: None,
            out_idx: None,
            reg_sig: None,
        }
    }

    #[test]
    fn round_trip_and_atomic_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("card_state.json");
        let mut s = StateStore::open(&path).unwrap();
        assert_eq!(s.state.version, STATE_VERSION);
        s.state.set_slot_pubkey(0, pk(1));
        s.state.notes.push(note(0, 1, NoteStatus::Live));
        s.save().unwrap();
        assert!(!path.with_extension("json.tmp").exists(), "temp file renamed away");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            s.append_cashout_log("ecash-string").unwrap();
            let log = path.with_file_name("cashouts.log");
            assert_eq!(std::fs::metadata(&log).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::read_to_string(&log).unwrap(), "ecash-string\n");
        }
        let s2 = StateStore::open(&path).unwrap();
        assert_eq!(s2.state, s.state);
        // Overwrite again: still parses.
        s.state.notes[0].status = NoteStatus::Spent;
        s.save().unwrap();
        assert_eq!(StateStore::open(&path).unwrap().state.notes[0].status, NoteStatus::Spent);
    }

    #[test]
    fn slot_lifecycle() {
        let mut st = CardState::default();
        for i in 0..4 {
            st.set_slot_pubkey(i, pk(i + 1));
        }
        assert_eq!(st.free_slots(), vec![0, 1, 2, 3]);
        st.notes.push(note(0, 1, NoteStatus::Live));
        st.notes.push(note(1, 2, NoteStatus::Pending));
        st.notes.push(note(2, 3, NoteStatus::Spent));
        st.notes.push(note(3, 4, NoteStatus::Dead));
        assert!(st.free_slots().is_empty());
        assert_eq!(st.overwritable_slots(), vec![2, 3]);
        assert_eq!(st.live_total_msat(), 1024);
        // Overwrite slot 2: new key, old note record is history, slot is free again.
        st.set_slot_pubkey(2, pk(9));
        assert_eq!(st.free_slots(), vec![2]);
        assert_eq!(st.overwritable_slots(), vec![3]);
        // A pending overwrite blocks reuse until resolved.
        st.pending_overwrites.push(PendingOverwrite { slot: 2, old_pubkey: pk(3) });
        assert!(st.free_slots().is_empty());
    }

    #[test]
    fn loads_take_slots_below_24_and_offline_change_slots_24_to_31() {
        let mut st = CardState::default();
        for i in 0..32 {
            st.set_slot_pubkey(i, pk(i + 1));
        }
        assert_eq!(st.free_slots(), (0..24).collect::<Vec<u8>>());
        assert_eq!(st.free_change_slots(), (24..32).collect::<Vec<u8>>());
        st.notes.push(note(1, 2, NoteStatus::Live));
        st.notes.push(note(25, 26, NoteStatus::Pending));
        assert!(!st.free_slots().contains(&1) && st.free_slots().len() == 23);
        assert_eq!(st.free_change_slots(), vec![24, 26, 27, 28, 29, 30, 31]);
    }

    fn held(slot: u8, kind: HeldKind) -> Held {
        Held { slot, kind, txid: Some("ab".repeat(32)), msat: 1024, release_after_ms: None, due: false }
    }

    #[test]
    fn held_slots_leave_the_live_notes_the_total_and_the_free_slots() {
        let mut st = CardState::default();
        for i in 0..5 {
            st.set_slot_pubkey(i, pk(i + 1));
        }
        st.notes.push(note(0, 1, NoteStatus::Live));
        st.notes.push(note(1, 2, NoteStatus::Live));
        assert_eq!((st.live_total_msat(), st.free_slots()), (2048, vec![2, 3, 4]));
        // Slot 1 signed its note away for a transaction nobody here knows; slot 3 waits for change.
        st.held = vec![held(1, HeldKind::Spent), held(3, HeldKind::Change)];
        assert_eq!(st.live_notes().iter().map(|n| n.slot).collect::<Vec<_>>(), vec![0]);
        assert_eq!(st.live_total_msat(), 1024);
        assert_eq!((st.stranded_total_msat(), st.stranded_notes().len()), (1024, 1));
        assert_eq!(st.free_slots(), vec![2, 4]);
        assert!(st.overwritable_slots().is_empty(), "the held note is live; the change slot never carried one");
        // Held as the other kind, neither slot changes anything.
        st.held = vec![held(1, HeldKind::Change), held(3, HeldKind::Spent)];
        assert_eq!((st.live_total_msat(), st.stranded_total_msat(), st.free_slots()), (2048, 0, vec![2, 3, 4]));
        // A held slot whose note is no longer live is no money on hold.
        st.held = vec![held(1, HeldKind::Spent)];
        st.notes[1].status = NoteStatus::Spent;
        assert_eq!((st.live_total_msat(), st.stranded_total_msat()), (1024, 0));
    }

    #[test]
    fn the_held_slots_are_never_saved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("card_state.json");
        let mut s = StateStore::open(&path).unwrap();
        s.state.set_slot_pubkey(0, pk(1));
        s.state.notes.push(note(0, 1, NoteStatus::Live));
        s.state.held.push(held(0, HeldKind::Spent));
        assert_eq!(s.state.live_total_msat(), 0);
        s.save().unwrap();
        let file: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(file.get("held").is_none(), "{file}");
        let back = StateStore::open(&path).unwrap();
        assert!(back.state.held.is_empty());
        assert_eq!(back.state.live_total_msat(), 1024, "the next job reads the card again");
    }

    #[test]
    fn the_stranded_date_is_the_last_one_while_every_held_note_has_one_and_some_wait() {
        let mut st = CardState::default();
        for i in 0..4 {
            st.set_slot_pubkey(i, pk(i + 1));
        }
        for i in 0..3 {
            st.notes.push(note(i, i + 1, NoteStatus::Live));
        }
        let dated = |slot, at, due| Held { release_after_ms: Some(at), due, ..held(slot, HeldKind::Spent) };
        assert_eq!(st.stranded_until_ms(), None, "nothing held");
        st.held = vec![dated(0, 5_000, false), dated(1, 9_000, false)];
        assert_eq!(st.stranded_until_ms(), Some(9_000));
        st.held.push(held(2, HeldKind::Spent));
        assert_eq!(st.stranded_until_ms(), None, "slot 2 is not listed by the registry yet");
        st.held = vec![dated(0, 5_000, true), dated(1, 9_000, false)];
        assert_eq!(st.stranded_until_ms(), Some(9_000), "one due, one to wait for");
        st.held = vec![dated(0, 5_000, true), dated(1, 9_000, true)];
        assert_eq!(st.stranded_until_ms(), None, "all due: released at the next report");
        // A change slot holds no note to wait for, and nor does a note no longer live.
        st.held = vec![Held { release_after_ms: Some(7_000), ..held(3, HeldKind::Change) }, dated(1, 9_000, false)];
        assert_eq!(st.stranded_until_ms(), Some(9_000));
        st.notes[1].status = NoteStatus::Spent;
        assert_eq!(st.stranded_until_ms(), None);
    }

    #[test]
    fn rejects_newer_versions_and_garbage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.json");
        std::fs::write(&path, br#"{"version": 99}"#).unwrap();
        assert!(StateStore::open(&path).is_err());
        std::fs::write(&path, b"not json").unwrap();
        assert!(StateStore::open(&path).is_err());
    }
}

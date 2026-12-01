//! Phone eCash at the till (docs/POS-ECASH.md): a paired POS phone (the Flash app) hands over
//! Fedimint eCash notes of this federation for a sale, and the till reissues them into its own
//! wallet and records the sale under the phone's `client_ref`.
//!
//! - `POST /pos/ecash/receive {client_ref, amount_msat, notes}`
//! - `GET /pos/ecash/status/{client_ref}`
//!
//! Both answer `{client_ref, amount_msat, status: "pending"|"paid"|"failed", sale_id?}`, and both
//! need the POS token as a bearer from every peer, loopback included (the Flash routes' rule); the
//! pay token is refused by the router's own guard (`crate::pos::pay_scope_allows`).
//!
//! **Before anything is consumed** the notes are recognized and checked against this federation's
//! own Bitcoin mint ([`Wallet::check_phone_notes`]), and their face value must be exactly
//! `amount_msat` plus the reissue's fees as the client quotes them now: the sale's price reaches
//! the merchant in full, as a card charge's price does (`debit = price + fees`). A refusal at this
//! stage writes nothing and the phone keeps its notes.
//!
//! **One sale, one credit.** Each `client_ref` has its own receipt file, written (fsync, rename)
//! before the wallet sees the notes, naming the reissue's operation id; the stock client derives
//! that id from the notes, so the same notes can never be reissued twice. Under one lock, from
//! writing the receipt to handing the notes to the client, nothing else decides about any receipt,
//! so a receipt still `submitting` when the lock is free was cut short by a restart: its operation
//! is in the client (the notes were taken: follow it) or is not (they never were, and the receipt
//! is closed `failed`, so this till never takes them under it). A repeat of the same reference
//! and notes, from any register, answers the same receipt; the same notes under another reference
//! are refused (`notes_already_used`). `paid` only once the client has issued the new notes into
//! the wallet, with the sale in `sales.json`.
//!
//! A reference a receipt holds is refused by card charges and quoted card payments (`reserved`),
//! and a reference a card sale holds is refused here, so one `client_ref` is never two sales.
//!
//! The notes are never logged, stored by the till, or echoed in an answer.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use axum::body::Bytes;
use axum::extract::{Path as UrlPath, State};
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use fedimint_core::bitcoin::hashes::{Hash as _, sha256};
use fedimint_core::core::OperationId;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::sales::{SaleRec, SalesStore};
use crate::state::write_private_json;
use crate::till::{MAX_CLIENT_REF, MAX_PRICE_MSAT, Reply, TillHandle};
use crate::wallet::{CheckedNotes, MintVersion, ReceiveOutcome, Wallet};

/// The receipts' directory in the data directory: `<sha256(client_ref)>.json` per receipt, and
/// `notes/<notes key>.json` naming the reference that claimed a set of notes.
pub const DIR: &str = "pos-ecash";
/// Largest `POST /pos/ecash/receive` body.
pub const MAX_BODY: usize = 1 << 20;
/// Longest notes string taken (a few hundred notes with an invite).
pub const MAX_NOTES_LEN: usize = 512 * 1024;
/// How long a receive follows its reissue before it answers `pending`.
pub const RECEIVE_WAIT: Duration = Duration::from_secs(30);
/// How long a status lookup follows a pending reissue before it answers.
pub const STATUS_WAIT: Duration = Duration::from_secs(3);
/// How often the background resolver looks at receipts no phone asked about again.
pub const RESOLVE_EVERY: Duration = Duration::from_secs(30);
const RESOLVE_WAIT: Duration = Duration::from_secs(2);
const RECEIPT_VERSION: u32 = 1;

const INTERRUPTED: &str = "the till stopped before it took the notes, and it never will under this client_ref; the phone still holds them";
const ALREADY_USED: &str = "these notes were already handed to this till under another payment; nothing was taken now";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptState {
    /// Written ahead of the reissue: the notes may or may not have reached the client.
    Submitting,
    /// The client has the reissue; its outcome is not known yet.
    Submitted,
    /// Credited to the wallet; the sale is (or is being) recorded.
    Paid,
    /// Nothing was credited, and nothing will be under this receipt.
    Failed,
}

/// One phone eCash payment, by `client_ref`. Never holds the notes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub version: u32,
    pub client_ref: String,
    /// The sale price agreed at the register.
    pub amount_msat: u64,
    #[serde(default)]
    pub merchant_pays_fee: bool,
    /// The face value delivered by the customer.
    pub notes_msat: u64,
    pub quoted_fee_msat: u64,
    /// [`CheckedNotes::notes_key`].
    pub notes_key: String,
    /// The reissue's operation id (hex).
    pub operation_id: String,
    pub mint: MintVersion,
    pub state: ReceiptState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    /// The fee the client recorded the reissue paid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_msat: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_msat: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sale_id: Option<u64>,
    /// Why it failed (an API code), and in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl Receipt {
    fn op(&self) -> Option<OperationId> {
        let b: [u8; 32] = hex::decode(&self.operation_id).ok()?.try_into().ok()?;
        Some(OperationId(b))
    }

    pub fn status(&self) -> &'static str {
        match self.state {
            ReceiptState::Submitting | ReceiptState::Submitted => "pending",
            ReceiptState::Paid => "paid",
            ReceiptState::Failed => "failed",
        }
    }

    /// The answer the Flash app reads: 202 while pending, else 200.
    pub fn reply(&self) -> Reply {
        let status = self.status();
        let mut body = json!({"client_ref": self.client_ref, "amount_msat": self.amount_msat, "status": status});
        if let Some(id) = self.sale_id {
            body["sale_id"] = json!(id);
        }
        if self.merchant_pays_fee && self.state == ReceiptState::Paid {
            body["mint_fee_msat"] = json!(self.fee_msat);
            body["net_msat"] = json!(self.received_msat);
        }
        if self.state == ReceiptState::Failed {
            body["error"] = json!(self.error.as_deref().unwrap_or("failed"));
            if let Some(d) = &self.detail {
                body["detail"] = json!(d);
            }
        }
        Reply { status: if status == "pending" { 202 } else { 200 }, body }
    }
}

/// The receipt file of `client_ref` in `data_dir`.
pub fn receipt_path(data_dir: &Path, client_ref: &str) -> PathBuf {
    data_dir.join(DIR).join(format!("{}.json", sha256::Hash::hash(client_ref.as_bytes())))
}

fn claim_path(data_dir: &Path, notes_key: &str) -> PathBuf {
    data_dir.join(DIR).join("notes").join(format!("{notes_key}.json"))
}

/// Whether a phone eCash receipt holds `client_ref`. Card charges and quoted card payments refuse
/// such a reference. A directory that cannot be read counts as holding it.
pub(crate) fn reserved(data_dir: &Path, client_ref: &str) -> bool {
    receipt_path(data_dir, client_ref).try_exists().unwrap_or(true)
}

/// The refusal a card charge or quote gets for a reference a phone eCash payment holds.
pub(crate) fn reserved_reply() -> Reply {
    Reply::fail(409, "conflict", "this client_ref belongs to a phone eCash payment; look it up with GET /pos/ecash/status/{client_ref}")
}

fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match std::fs::read(path) {
        Ok(b) => Ok(Some(serde_json::from_slice(&b).with_context(|| format!("parsing {}", path.display()))?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

#[derive(Serialize, Deserialize)]
struct Claim {
    client_ref: String,
}

fn store_error(e: &anyhow::Error) -> Reply {
    tracing::warn!("phone eCash records: {e:#}");
    Reply::fail(500, "internal", format!("the till's phone eCash records could not be read or written: {e:#}"))
}

/// The till's phone eCash receipts. One per till, shared by the handlers and the resolver.
pub struct Receipts {
    data_dir: PathBuf,
    wallet: Wallet,
    sales: Arc<Mutex<SalesStore>>,
    /// Held from reading a receipt to handing its notes to the client, and for every change of a
    /// receipt; never while following an outcome.
    lock: tokio::sync::Mutex<()>,
}

impl Receipts {
    pub fn new(data_dir: &Path, wallet: Wallet, sales: Arc<Mutex<SalesStore>>) -> Arc<Self> {
        Arc::new(Self { data_dir: data_dir.to_owned(), wallet, sales, lock: tokio::sync::Mutex::new(()) })
    }

    pub fn load(&self, client_ref: &str) -> Result<Option<Receipt>> {
        let path = receipt_path(&self.data_dir, client_ref);
        let Some(r) = read::<Receipt>(&path)? else { return Ok(None) };
        ensure!(r.version <= RECEIPT_VERSION, "{} has version {}, this build understands {RECEIPT_VERSION}", path.display(), r.version);
        ensure!(r.client_ref == client_ref, "{} belongs to another client_ref", path.display());
        Ok(Some(r))
    }

    fn save(&self, r: &mut Receipt) -> Result<()> {
        r.updated_at_ms = crate::claim::now_ms();
        write_private_json(&receipt_path(&self.data_dir, &r.client_ref), r)
    }

    fn owner_of(&self, notes_key: &str) -> Result<Option<String>> {
        Ok(read::<Claim>(&claim_path(&self.data_dir, notes_key))?.map(|c| c.client_ref))
    }

    /// Undo an admission refused after its receipt was written (nothing was handed over).
    fn forget(&self, client_ref: &str, notes_key: &str) {
        if self.owner_of(notes_key).ok().flatten().as_deref() == Some(client_ref) {
            let _ = std::fs::remove_file(claim_path(&self.data_dir, notes_key));
        }
        let _ = std::fs::remove_file(receipt_path(&self.data_dir, client_ref));
    }

    fn close(&self, mut rec: Receipt, code: &str, detail: &str) -> Result<Receipt, Reply> {
        rec.state = ReceiptState::Failed;
        rec.error = Some(code.to_owned());
        rec.detail = Some(detail.to_owned());
        self.save(&mut rec).map_err(|e| store_error(&e))?;
        Ok(rec)
    }

    fn mark_submitted(&self, mut rec: Receipt) -> Result<Receipt, Reply> {
        rec.state = ReceiptState::Submitted;
        self.save(&mut rec).map_err(|e| store_error(&e))?;
        Ok(rec)
    }

    async fn known(&self, rec: &Receipt) -> bool {
        match rec.op() {
            Some(op) => self.wallet.operation_known(op).await,
            None => false,
        }
    }

    /// `POST /pos/ecash/receive` once its body is checked.
    pub async fn receive(
        &self,
        h: Option<&TillHandle>,
        client_ref: String,
        amount_msat: u64,
        notes: &str,
        merchant_pays_fee: bool,
    ) -> Reply {
        // Recognized and verified first: notes the till would refuse leave nothing behind.
        let checked = match self.wallet.check_phone_notes(notes) {
            Ok(c) => c,
            Err(r) => {
                let status = match r.code {
                    "wrong_federation" | "wrong_mint" | "wrong_asset" | "uneconomical_notes" => 409,
                    "mint_unavailable" => 503,
                    _ => 400,
                };
                return Reply::fail(status, r.code, r.detail);
            }
        };
        let rec = {
            let _one = self.lock.lock().await;
            let prior = match self.load(&client_ref) {
                Ok(p) => p,
                Err(e) => return store_error(&e),
            };
            let started = match prior {
                Some(p) if p.amount_msat != amount_msat || p.notes_key != checked.notes_key || p.merchant_pays_fee != merchant_pays_fee => {
                    return Reply::fail(
                        409,
                        "conflict",
                        "this client_ref was used for another eCash payment (other notes or another amount); nothing was taken now",
                    );
                }
                Some(p) if p.state == ReceiptState::Submitting => {
                    self.start(None, &client_ref, amount_msat, Some(p), checked, merchant_pays_fee).await
                }
                Some(p) => Ok(p),
                None => self.start(h, &client_ref, amount_msat, None, checked, merchant_pays_fee).await,
            };
            match started {
                Ok(r) => r,
                Err(reply) => return reply,
            }
        };
        self.settle(rec, RECEIVE_WAIT).await
    }

    /// Admit and submit, under the lock. `prior`: a receipt a restart left `submitting`, resumed
    /// with the notes its phone sent again. `Err` is a refusal with nothing taken (and, for a new
    /// reference, nothing written).
    async fn start(
        &self,
        h: Option<&TillHandle>,
        client_ref: &str,
        amount_msat: u64,
        prior: Option<Receipt>,
        n: CheckedNotes,
        merchant_pays_fee: bool,
    ) -> Result<Receipt, Reply> {
        let op_hex = hex::encode(n.operation_id.0);
        // The receipt's own reissue reached the client before the till stopped.
        if let Some(p) = &prior
            && self.known(p).await
        {
            return self.mark_submitted(p.clone());
        }
        let owner = self.owner_of(&n.notes_key).map_err(|e| store_error(&e))?;
        // Notes the wallet already holds an operation for.
        if self.wallet.operation_known(n.operation_id).await {
            return match prior {
                Some(mut p) if owner.as_deref() == Some(client_ref) => {
                    p.operation_id = op_hex;
                    self.mark_submitted(p)
                }
                Some(p) => self.close(p, "notes_already_used", ALREADY_USED),
                None => Err(Reply::fail(409, "notes_already_used", ALREADY_USED)),
            };
        }
        // Notes another reference claimed. A claim that never reached the wallet is closed, so it
        // never will; one that did keeps the notes.
        if let Some(other) = owner.filter(|o| o != client_ref) {
            match self.load(&other).map_err(|e| store_error(&e))? {
                Some(o) if matches!(o.state, ReceiptState::Submitted | ReceiptState::Paid) => {
                    return match prior {
                        Some(p) => self.close(p, "notes_already_used", ALREADY_USED),
                        None => Err(Reply::fail(409, "notes_already_used", ALREADY_USED)),
                    };
                }
                Some(o) if o.state == ReceiptState::Submitting => {
                    if self.known(&o).await {
                        self.mark_submitted(o)?;
                        return match prior {
                            Some(p) => self.close(p, "notes_already_used", ALREADY_USED),
                            None => Err(Reply::fail(409, "notes_already_used", ALREADY_USED)),
                        };
                    }
                    self.close(o, "interrupted", INTERRUPTED)?;
                }
                // Failed (nothing credited under it) or gone: the claim is stale.
                _ => {}
            }
        }
        // The exact amount, the reissue's fees included, on the wallet as it is now. The guard is
        // shared, as every mint transaction's (`crate::wallet::SpendGuard`): a payout's final read
        // never lands between this quote and the submission.
        let guard = self.wallet.spend.debit().await;
        let fee = match self.wallet.phone_receive_fee_msat(&n).await {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!("phone eCash {client_ref}: quoting the reissue: {e:#}");
                return Err(Reply::fail(
                    503,
                    "fee_unknown",
                    "the till could not price the reissue of these notes now; nothing was taken, try again",
                ));
            }
        };
        if merchant_pays_fee && n.face_msat <= fee {
            return Err(Reply::fail(409, "uneconomical_notes", "the mint fee would use the whole payment"));
        }
        let required = if merchant_pays_fee { Some(amount_msat) } else { amount_msat.checked_add(fee) };
        if required != Some(n.face_msat) {
            let detail = if merchant_pays_fee {
                format!("the QR must contain exactly {amount_msat} msat; nothing was taken")
            } else {
                format!(
                    "the notes are worth {} msat; a payment of {amount_msat} msat needs notes worth {} msat (the price and the till's {fee} msat reissue fee); nothing was taken",
                    n.face_msat,
                    required.map_or_else(|| "more than".into(), |r| r.to_string()),
                )
            };
            return match prior {
                Some(p) => self.close(p, "amount_mismatch", &detail),
                None => {
                    let mut r = Reply::fail(409, "amount_mismatch", detail);
                    r.body["notes_msat"] = json!(n.face_msat);
                    r.body["reissue_fee_msat"] = json!(fee);
                    r.body["required_notes_msat"] = json!(required);
                    Err(r)
                }
            };
        }
        // Write ahead: the claim on the notes and the receipt, before the client sees them.
        let fresh = prior.is_none();
        let now = crate::claim::now_ms();
        let mut rec = prior.unwrap_or_else(|| Receipt {
            version: RECEIPT_VERSION,
            client_ref: client_ref.to_owned(),
            amount_msat,
            merchant_pays_fee,
            notes_msat: 0,
            quoted_fee_msat: 0,
            notes_key: String::new(),
            operation_id: String::new(),
            mint: self.wallet.mint_version,
            state: ReceiptState::Submitting,
            txid: None,
            fee_msat: None,
            received_msat: None,
            sale_id: None,
            error: None,
            detail: None,
            created_at_ms: now,
            updated_at_ms: now,
        });
        rec.notes_msat = n.face_msat;
        rec.quoted_fee_msat = fee;
        rec.notes_key = n.notes_key.clone();
        rec.operation_id = op_hex;
        rec.mint = self.wallet.mint_version;
        rec.state = ReceiptState::Submitting;
        let claim = Claim { client_ref: client_ref.to_owned() };
        if let Err(e) = write_private_json(&claim_path(&self.data_dir, &n.notes_key), &claim).and_then(|()| self.save(&mut rec)) {
            if fresh {
                self.forget(client_ref, &n.notes_key);
            }
            return Err(store_error(&e));
        }
        // A card sale under this reference, looked for after the receipt reserves it: a charge
        // admitted from now on is refused (`reserved`), and one admitted before shows here.
        if fresh
            && let Some(h) = h
            && let Some(why) = card_conflict(h, &self.data_dir, client_ref)
        {
            self.forget(client_ref, &n.notes_key);
            return Err(Reply::fail(409, "conflict", why));
        }
        let op = n.operation_id;
        let submitted = self.wallet.submit_phone_receive(n, client_ref).await;
        match submitted {
            Ok(id) => {
                rec.operation_id = hex::encode(id.0);
                rec.state = ReceiptState::Submitted;
            }
            Err(e) => {
                // The client's submission is one database transaction: an error with the
                // operation present means it committed.
                if self.wallet.operation_known(op).await {
                    rec.state = ReceiptState::Submitted;
                } else {
                    tracing::warn!("phone eCash {client_ref}: {e:#}");
                    rec.state = ReceiptState::Failed;
                    rec.error = Some("submit_failed".into());
                    rec.detail = Some("the till's wallet did not take the notes; nothing was taken, the phone still holds them".into());
                }
            }
        }
        drop(guard);
        // The client's record is the truth for a submitted receive; the receipt catches up at the
        // next lookup if this write fails.
        if let Err(e) = self.save(&mut rec) {
            tracing::warn!("phone eCash {client_ref}: saving the receipt after the reissue: {e:#}");
        }
        Ok(rec)
    }

    /// `GET /pos/ecash/status/{client_ref}`: the receipt, followed for up to `wait`.
    pub async fn status_of(&self, client_ref: &str, wait: Duration) -> Reply {
        let rec = {
            let _one = self.lock.lock().await;
            match self.load(client_ref) {
                Err(e) => return store_error(&e),
                Ok(None) => {
                    return Reply::fail(404, "unknown", "no phone eCash payment carries this client_ref; nothing was taken under it");
                }
                Ok(Some(rec)) if rec.state == ReceiptState::Submitting => match self.recover(rec).await {
                    Ok(r) => r,
                    Err(reply) => return reply,
                },
                Ok(Some(rec)) => rec,
            }
        };
        self.settle(rec, wait).await
    }

    /// A receipt `submitting` while the lock is free: no receive is between writing it and handing
    /// its notes over, so they reached the client before the till stopped, or never did.
    async fn recover(&self, rec: Receipt) -> Result<Receipt, Reply> {
        if self.known(&rec).await { self.mark_submitted(rec) } else { self.close(rec, "interrupted", INTERRUPTED) }
    }

    /// Follow a submitted receipt to its end (up to `wait`), and record the sale of a paid one.
    async fn settle(&self, rec: Receipt, wait: Duration) -> Reply {
        let rec = match rec.state {
            ReceiptState::Submitted => match rec.op() {
                Some(op) => match self.wallet.phone_receive_outcome(op, wait).await {
                    Ok(ReceiveOutcome::Credited { txid, fee_msat }) => self.finish(rec, Done::Credited { txid, fee_msat }).await,
                    Ok(ReceiveOutcome::Rejected(why)) => self.finish(rec, Done::Rejected(why)).await,
                    Ok(ReceiveOutcome::Pending) => rec,
                    Err(e) => {
                        tracing::warn!("phone eCash {}: following the reissue: {e:#}", rec.client_ref);
                        rec
                    }
                },
                None => rec,
            },
            ReceiptState::Paid if rec.sale_id.is_none() => self.finish(rec, Done::Record).await,
            _ => rec,
        };
        rec.reply()
    }

    async fn finish(&self, rec: Receipt, done: Done) -> Receipt {
        let _one = self.lock.lock().await;
        let mut rec = match self.load(&rec.client_ref) {
            Ok(Some(r)) => r,
            _ => rec,
        };
        match done {
            Done::Rejected(why) if rec.state == ReceiptState::Submitted => {
                tracing::info!("phone eCash {}: the federation refused the reissue", rec.client_ref);
                rec.state = ReceiptState::Failed;
                rec.error = Some("rejected".into());
                rec.detail = Some(format!("the federation refused the notes ({why}); nothing was credited"));
            }
            Done::Credited { txid, fee_msat } if rec.state == ReceiptState::Submitted => {
                if rec.merchant_pays_fee && fee_msat.is_none() {
                    return rec;
                }
                let fee = fee_msat.unwrap_or(rec.quoted_fee_msat);
                rec.state = ReceiptState::Paid;
                rec.txid = Some(txid);
                rec.fee_msat = Some(fee);
                rec.received_msat = Some(rec.notes_msat.saturating_sub(fee));
            }
            _ => {}
        }
        self.record_sale(&mut rec);
        if let Err(e) = self.save(&mut rec) {
            tracing::warn!("phone eCash {}: saving the receipt: {e:#}", rec.client_ref);
        }
        rec
    }

    /// The sale of a paid receipt, into `sales.json` once (by its reissue's txid).
    fn record_sale(&self, rec: &mut Receipt) {
        let (ReceiptState::Paid, None, Some(txid)) = (rec.state, rec.sale_id, rec.txid.clone()) else { return };
        let fee = rec.fee_msat.unwrap_or(rec.quoted_fee_msat);
        let received = rec.received_msat.unwrap_or_else(|| rec.notes_msat.saturating_sub(fee));
        let mut warnings = vec![];
        if fee > rec.quoted_fee_msat {
            warnings.push(format!(
                "the reissue cost {fee} msat, more than the {} msat quoted: the sale received {received} msat",
                rec.quoted_fee_msat
            ));
        }
        let sale = SaleRec {
            id: 0,
            ts_unix_ms: crate::claim::now_ms(),
            price_msat: rec.amount_msat,
            received_msat: received,
            overpaid_msat: received.saturating_sub(rec.amount_msat),
            fees_msat: fee,
            txid,
            inputs: vec![],
            change: vec![],
            collection_pending: false,
            client_ref: Some(rec.client_ref.clone()),
            duration_ms: crate::claim::now_ms().saturating_sub(rec.created_at_ms),
            warnings,
            offline: false,
            double_spent: false,
            rejected: false,
            short_id: None,
        };
        match self.sales.lock().unwrap().append(sale) {
            Ok(s) => rec.sale_id = Some(s.id),
            Err(e) => tracing::warn!("phone eCash {}: the sale is not in sales.json yet: {e:#}", rec.client_ref),
        }
    }

    /// The references of receipts not over yet (or paid without their sale recorded).
    pub fn unresolved(&self) -> Result<Vec<String>> {
        let dir = self.data_dir.join(DIR);
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e).with_context(|| format!("reading {}", dir.display())),
        };
        let mut refs = vec![];
        for entry in entries {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            match read::<Receipt>(&path) {
                Ok(Some(r)) if r.state != ReceiptState::Failed && (r.state != ReceiptState::Paid || r.sale_id.is_none()) => {
                    refs.push(r.client_ref)
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("phone eCash records: {e:#}"),
            }
        }
        Ok(refs)
    }

    /// Bring every unresolved receipt up to date, as a status lookup would. Answers how many are
    /// still pending.
    pub async fn resolve_all(&self, wait: Duration) -> usize {
        let refs = match self.unresolved() {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("phone eCash records: {e:#}");
                return 0;
            }
        };
        let mut pending = 0;
        for r in refs {
            if self.status_of(&r, wait).await.body["status"] == "pending" {
                pending += 1;
            }
        }
        pending
    }
}

enum Done {
    Credited {
        txid: String,
        fee_msat: Option<u64>,
    },
    Rejected(String),
    /// Only record the sale of a receipt already paid.
    Record,
}

/// Why a card sale holds `client_ref`, if one does.
fn card_conflict(h: &TillHandle, data_dir: &Path, client_ref: &str) -> Option<&'static str> {
    if crate::till::quoted::reserved(data_dir, client_ref) {
        return Some("this client_ref belongs to a quoted card payment; nothing was taken");
    }
    if h.sales().lock().unwrap().find_ref(client_ref).is_some() {
        return Some("a sale is already recorded under this client_ref; nothing was taken");
    }
    if h.inflight_ref().as_deref() == Some(client_ref) || h.has_pending_ref(client_ref) {
        return Some("a card charge under this client_ref is in flight; nothing was taken");
    }
    None
}

/// Finish receipts no phone asked about again: every [`RESOLVE_EVERY`], for as long as the till
/// serves. A sale is recorded even when its phone never comes back.
pub fn spawn_resolver(receipts: Arc<Receipts>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            receipts.resolve_all(RESOLVE_WAIT).await;
            tokio::time::sleep(RESOLVE_EVERY).await;
        }
    })
}

// ------------------------------------------------------------------ HTTP

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiveReq {
    #[serde(default)]
    merchant_pays_fee: bool,
    client_ref: String,
    amount_msat: u64,
    notes: String,
}

/// The POS token as a bearer, from every peer: this route moves value into the till, as the Flash
/// routes do, so the loopback exemption of the sales routes does not apply.
pub(crate) fn pos_bearer(h: &TillHandle, headers: &HeaderMap) -> Option<Reply> {
    let given = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|s| s.strip_prefix("Bearer ")).map(str::trim);
    match (h.pos_auth().token.as_deref(), given) {
        (Some(t), Some(g)) if crate::pos::token_eq(g.as_bytes(), t.as_bytes()) => None,
        _ => Some(Reply {
            status: 401,
            body: json!({"ok": false, "error": "unauthorized", "detail": "phone eCash needs the till's POS token as a bearer (pair with `till pair`)"}),
        }),
    }
}

fn bad_ref(client_ref: &str) -> Option<Reply> {
    (client_ref.is_empty() || client_ref.len() > MAX_CLIENT_REF || client_ref.chars().any(char::is_control))
        .then(|| Reply::fail(400, "bad_request", format!("client_ref must be 1 to {MAX_CLIENT_REF} bytes, without control characters")))
}

fn unavailable() -> Reply {
    Reply::fail(503, "ecash_unavailable", "this till takes no phone eCash")
}

/// `POST /pos/ecash/receive {client_ref, amount_msat, notes}`.
pub async fn receive(State(h): State<TillHandle>, headers: HeaderMap, body: Bytes) -> Reply {
    if let Some(r) = pos_bearer(&h, &headers) {
        return r;
    }
    let Some(receipts) = h.ecash() else { return unavailable() };
    // serde's message can quote the input, the notes among it: it is never echoed.
    let Ok(req) = serde_json::from_slice::<ReceiveReq>(&body) else {
        return Reply::fail(400, "bad_request", r#"body must be JSON like {"client_ref":"…","amount_msat":N,"notes":"…"}"#);
    };
    if let Some(r) = bad_ref(&req.client_ref) {
        return r;
    }
    if req.amount_msat == 0 || req.amount_msat > MAX_PRICE_MSAT {
        return Reply::fail(400, "bad_request", format!("amount_msat must be between 1 and {MAX_PRICE_MSAT}"));
    }
    if req.notes.len() > MAX_NOTES_LEN {
        return Reply::fail(400, "bad_request", format!("notes must be at most {MAX_NOTES_LEN} bytes"));
    }
    receipts.receive(Some(&h), req.client_ref, req.amount_msat, &req.notes, req.merchant_pays_fee).await
}

/// `GET /pos/ecash/status/{client_ref}`.
pub async fn status(State(h): State<TillHandle>, headers: HeaderMap, UrlPath(client_ref): UrlPath<String>) -> Reply {
    if let Some(r) = pos_bearer(&h, &headers) {
        return r;
    }
    let Some(receipts) = h.ecash() else { return unavailable() };
    if let Some(r) = bad_ref(&client_ref) {
        return r;
    }
    receipts.status_of(&client_ref, STATUS_WAIT).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pos::{Access, PosAuth, access};

    fn receipt(state: ReceiptState) -> Receipt {
        Receipt {
            version: RECEIPT_VERSION,
            client_ref: "sale-1".into(),
            amount_msat: 21_000,
            merchant_pays_fee: false,
            notes_msat: 21_400,
            quoted_fee_msat: 400,
            notes_key: "ab".into(),
            operation_id: "00".repeat(32),
            mint: MintVersion::V1,
            state,
            txid: None,
            fee_msat: None,
            received_msat: None,
            sale_id: None,
            error: None,
            detail: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        }
    }

    #[test]
    fn the_flash_app_reads_status_amount_and_sale_id_only_when_paid() {
        for (state, status, code) in
            [(ReceiptState::Submitting, "pending", 202), (ReceiptState::Submitted, "pending", 202), (ReceiptState::Failed, "failed", 200)]
        {
            let r = receipt(state).reply();
            assert_eq!(r.status, code);
            assert_eq!(r.body["client_ref"], "sale-1");
            assert_eq!(r.body["amount_msat"], 21_000);
            assert_eq!(r.body["status"], status);
            assert!(r.body.get("sale_id").is_none());
        }
        let mut paid = receipt(ReceiptState::Paid);
        paid.sale_id = Some(7);
        let r = paid.reply();
        assert_eq!((r.status, r.body["status"].as_str(), r.body["sale_id"].as_u64()), (200, Some("paid"), Some(7)));
        assert!(r.body.get("error").is_none());
        let mut failed = receipt(ReceiptState::Failed);
        failed.error = Some("rejected".into());
        assert_eq!(failed.reply().body["error"], "rejected");
    }

    #[test]
    fn a_receipt_reserves_its_reference_and_names_its_operation() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!reserved(dir.path(), "sale-1"));
        let mut r = receipt(ReceiptState::Submitting);
        write_private_json(&receipt_path(dir.path(), "sale-1"), &r).unwrap();
        assert!(reserved(dir.path(), "sale-1"));
        assert!(!reserved(dir.path(), "sale-2"));
        assert_eq!(r.op(), Some(OperationId([0; 32])));
        r.operation_id = "zz".into();
        assert_eq!(r.op(), None);
        // The file never holds the notes: only the fields above.
        let text = std::fs::read_to_string(receipt_path(dir.path(), "sale-1")).unwrap();
        assert!(!text.contains("notes\""), "{text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(receipt_path(dir.path(), "sale-1")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn the_pay_token_never_reaches_phone_ecash() {
        let lan: std::net::SocketAddr = "192.168.1.20:5000".parse().unwrap();
        let a = PosAuth { token: Some("ab".into()), everywhere: false, pay_token: Some("cd".into()) };
        for p in ["/pos/ecash/receive", "/pos/ecash/status/sale-1"] {
            assert_eq!(access(&a, p, Some(lan), Some("Bearer cd")), Access::Forbidden, "{p}");
            assert_eq!(access(&a, p, Some(lan), Some("Bearer ab")), Access::Allowed, "{p}");
            assert_eq!(access(&a, p, Some(lan), None), Access::Unauthorized, "{p}");
        }
    }

    #[test]
    fn references_are_bounded_and_printable() {
        assert!(bad_ref("").is_some());
        assert!(bad_ref(&"x".repeat(MAX_CLIENT_REF + 1)).is_some());
        assert!(bad_ref("a\nb").is_some());
        assert!(bad_ref(&"x".repeat(MAX_CLIENT_REF)).is_none());
        assert!(bad_ref("register-2/sale-41").is_none());
    }
}

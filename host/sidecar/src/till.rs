//! The till service: a small HTTP API (see `docs/TILL-API.md`) in front of the card wallet.
//!
//! [`CardWallet`] is not `Send` (it holds a `Box<dyn Card>` across awaits), so exactly one actor
//! future owns it and handlers talk to the actor through a channel. The actor is polled by the
//! task that calls [`serve`], on the same runtime as the CLI commands, so the blocking card calls
//! keep using `on_card` unchanged.
//!
//! With ops configured (`serve --ops-url`), a card job (charge, balance, issue) first reads the
//! card's short id and switches the wallet to that card's file, loaded from the registry; the
//! writes it owes the registry go out at the end of the job (`crate::ops`). The sales ledger and
//! the till's own outputs stay local either way.
//!
//! A till may also be on ops without a token yet (`docs/TILL-CLAIM.md`): it then serves
//! `/v1/status` saying so and refuses card jobs with `ops_not_connected`, while a claim poller
//! waits for an operator's approval and puts the till on ops without a restart ([`Conn`]).
//!
//! At most one job (charge or card balance) runs at a time. The busy flag is set by the handler
//! that admits the job and cleared by the actor when the job is finished, so a client that
//! disconnects mid-charge cannot let a second charge start while the first is in flight.

pub mod holder_pin;
pub(crate) mod quoted;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use fedimint_card_host_card::{BridgeTransport, Card, CardClient, PIN_MAX, PIN_MIN, Transport, status_word};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use crate::claim::{Claim, Poll};
use crate::glue::{BalanceReport, CardWallet, PromotedSale, SpendFault, SpendReport, on_card};
use crate::link::{Link, Links};
use crate::ops::{FederationReport, Ops, OpsConfig, OpsError};
use crate::sales::{SaleRec, SalesStore, SlotMsat};
use crate::state::NoteStatus;
use crate::topup::{TopupRec, TopupState, Topups};
use crate::wallet::{Wallet, sales_path};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:9877";
/// Largest price accepted (2^40 msat, about 11 BTC).
pub const MAX_PRICE_MSAT: u64 = 1 << 40;
/// Longest `client_ref` a charge takes.
pub const MAX_CLIENT_REF: usize = 128;
const RELAY_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// A finished API answer: HTTP status plus JSON body.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub body: Value,
}

/// What `charge_with` returns.
pub type ChargeResponse = Reply;

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        (StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), Json(self.body)).into_response()
    }
}

impl Reply {
    pub(crate) fn ok(body: Value) -> Self {
        Reply { status: 200, body }
    }
    pub(crate) fn fail(status: u16, code: &str, detail: impl std::fmt::Display) -> Self {
        Reply { status, body: json!({"ok": false, "error": code, "detail": detail.to_string()}) }
    }
}

// ------------------------------------------------------------------ error classification

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Class {
    pub status: u16,
    pub code: &'static str,
}

/// Map an error to its API code and HTTP status by looking for typed errors in its cause chain.
/// The card's, the planner's and the offline charge's come from the core a phone shares
/// ([`fedimint_card_pos_core::class_of`]): one vocabulary.
pub fn classify(err: &anyhow::Error) -> Class {
    let c = |status, code| Class { status, code };
    // SIGN's `6F00` is a context on the card's error, so it is asked of the whole error first.
    if fedimint_card_host_card::is_sign_check_failed(err) {
        return c(409, "sign_check_failed");
    }
    for cause in err.chain() {
        if let Some((status, code)) = fedimint_card_pos_core::class_of(cause) {
            return c(status, code);
        }
        if let Some(o) = cause.downcast_ref::<OpsError>() {
            return match o {
                OpsError::Changed(_) => c(409, "card_changed"),
                OpsError::UnknownCard(_) => c(404, "unknown_card"),
                OpsError::Unreachable(_) => c(502, "ops_unreachable"),
                OpsError::Refused(409, m) if m == "the card belongs to a different federation or mint" => c(409, "wrong_federation"),
                OpsError::Refused(..) => c(502, "ops_refused"),
            };
        }
        // The sealed PIN (applet 4.x): no key to check the card under, or a card that failed the
        // check. Neither sent a PIN.
        if cause.downcast_ref::<crate::glue::NoCertKey>().is_some() {
            return c(503, "offline_not_ready");
        }
        if cause.downcast_ref::<fedimint_card_host_card::UntrustedCard>().is_some() {
            return c(403, "card_not_genuine");
        }
        if cause.downcast_ref::<crate::holder::WrongRecipient>().is_some() {
            return c(409, "wrong_card");
        }
        if cause.downcast_ref::<holder_pin::Unclaimed>().is_some() {
            return c(409, "holder_pin_required");
        }
        if let Some(f) = cause.downcast_ref::<SpendFault>() {
            return match f {
                SpendFault::Declined(_) => c(402, "declined"),
                SpendFault::Undecided(_) => c(202, "undecided"),
                SpendFault::Unresolved(_) => c(503, "recovering"),
                SpendFault::WrongCard(_) => c(502, "card_error"),
                SpendFault::Held(_) => c(402, "notes_held"),
            };
        }
    }
    c(500, "internal")
}

/// The API answer for `err`. A PIN refusal also carries what docs/TILL-API.md promises an app: `wrong_pin` adds
/// `wrong_tries` (the wrong tries in a row) and `wait_s` (whole seconds the next try first
/// waits); `pin_wait` adds `wait_s` (whole seconds still owed, 0 when not known). Both come from
/// the core a phone shares ([`fedimint_card_pos_core::refusal`]), so till and phone agree.
pub fn error_reply(err: &anyhow::Error) -> Reply {
    let class = classify(err);
    match class.code {
        // Said plainly, for the holder, as a phone says it.
        "wrong_pin" | "pin_wait" | "old_card" | "holder_pin_required" | "sign_check_failed" => {
            let r = fedimint_card_pos_core::refusal(err);
            let mut reply = Reply::fail(class.status, class.code, &r.detail);
            match class.code {
                "wrong_pin" => {
                    reply.body["wrong_tries"] = json!(r.wrong_tries.unwrap_or(0));
                    reply.body["wait_s"] = json!(r.wait_s.unwrap_or(0));
                }
                "pin_wait" => reply.body["wait_s"] = json!(r.wait_s.unwrap_or(0)),
                _ => {}
            }
            reply
        }
        _ => Reply::fail(class.status, class.code, format!("{err:#}")),
    }
}

// ------------------------------------------------------------------ the till and the registry

/// Where the till stands with the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpsState {
    /// No registry configured: card state in `card_state.json`, as before ops.
    Local,
    /// On ops: card jobs load each card from the registry.
    Connected { url: String },
    /// No token yet; a claim is waiting for an operator's approval.
    Waiting { url: String, code: String, expires_at_ms: u64 },
    /// No token, and the claim expired (or the registry no longer knows it).
    ClaimExpired { url: String, code: String },
    /// No token and no claim.
    NotConnected { url: Option<String> },
}

impl OpsState {
    pub fn name(&self) -> &'static str {
        match self {
            OpsState::Local => "local",
            OpsState::Connected { .. } => "connected",
            OpsState::Waiting { .. } => "waiting_for_approval",
            OpsState::ClaimExpired { .. } => "claim_expired",
            OpsState::NotConnected { .. } => "not_connected",
        }
    }

    /// The state a claim file gives a till with no token.
    pub fn of_claim(claim: Option<&Claim>, url: Option<String>, now_ms: u64) -> Self {
        match claim {
            None => OpsState::NotConnected { url },
            Some(c) if c.expired(now_ms) => OpsState::ClaimExpired { url: c.ops_url.clone(), code: c.code.clone() },
            Some(c) => OpsState::Waiting { url: c.ops_url.clone(), code: c.code.clone(), expires_at_ms: c.expires_at },
        }
    }

    fn url(&self) -> Option<&str> {
        match self {
            OpsState::Local => None,
            OpsState::Connected { url } | OpsState::Waiting { url, .. } | OpsState::ClaimExpired { url, .. } => Some(url),
            OpsState::NotConnected { url } => url.as_deref(),
        }
    }
}

/// The till's registry connection, shared by the handlers, the actor and the claim poller.
pub struct Conn {
    pub state: OpsState,
    /// Set exactly when `state` is `Connected`.
    pub ops: Option<Ops>,
    /// A newer claim waiting while the till is already connected (`till claim --replace`).
    pub new_claim: Option<(String, u64)>,
    /// `--ops-url`, for a till with neither token nor claim.
    pub default_url: Option<String>,
}

pub type SharedConn = Arc<Mutex<Conn>>;

impl Conn {
    pub fn new(state: OpsState, ops: Option<Ops>) -> SharedConn {
        let default_url = state.url().map(str::to_owned);
        Arc::new(Mutex::new(Conn { state, ops, new_claim: None, default_url }))
    }

    /// The refusal for a card job while a till that belongs on ops has no token.
    pub(crate) fn refusal(&self) -> Option<Reply> {
        let detail = match &self.state {
            OpsState::Local | OpsState::Connected { .. } => return None,
            OpsState::Waiting { code, .. } => {
                format!("this till is waiting for an operator to approve claim {code} in the provisioner app")
            }
            OpsState::ClaimExpired { code, .. } => format!(
                "claim {code} expired before an operator approved it; start a new one (`till claim`, or Connect to registry on StartOS)"
            ),
            OpsState::NotConnected { .. } => {
                "this till is not connected to a registry; connect it with `till claim` (Connect to registry on StartOS)".into()
            }
        };
        Some(Reply::fail(503, "ops_not_connected", detail))
    }

    fn status_json(&self) -> Value {
        let (code, expires) = match &self.state {
            OpsState::Waiting { code, expires_at_ms, .. } => (Some(code.clone()), Some(*expires_at_ms)),
            OpsState::ClaimExpired { code, .. } => (Some(code.clone()), None),
            _ => match &self.new_claim {
                Some((c, e)) => (Some(c.clone()), Some(*e)),
                None => (None, None),
            },
        };
        json!({
            "connected": matches!(self.state, OpsState::Connected { .. }),
            "ops_state": self.state.name(),
            "ops_url": self.state.url(),
            "claim_code": code,
            "claim_expires_at_ms": expires,
        })
    }
}

/// One look at the claim file, and at the registry about it. On approval: keep the token
/// (`till-ops.json`), report the federation, and put the till on ops. `dead` remembers claims the
/// registry answered 404, so they are not asked about again.
///
/// The registry decides whether a claim is still live, not the claim file's `expires_at`: an
/// approved claim waits for its till for days (registry `APPROVED_CLAIM_TTL_MS`), so a till that
/// was not running when the operator approved still collects its token on its first poll.
pub async fn claim_tick(conn: &SharedConn, dir: &Path, report: Option<&FederationReport>, dead: &mut HashSet<String>) {
    let claim = match crate::claim::read_claim(dir) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("warning: {e:#}");
            return;
        }
    };
    let now = crate::claim::now_ms();
    let set = |state: OpsState, new_claim: Option<(String, u64)>| {
        let mut g = conn.lock().unwrap();
        if g.ops.is_some() {
            g.new_claim = new_claim;
        } else {
            g.state = state;
        }
    };
    let default_url = conn.lock().unwrap().default_url.clone();
    let Some(c) = claim else {
        // A till serving without a registry stays that way until a claim file appears.
        if !matches!(conn.lock().unwrap().state, OpsState::Local) {
            set(OpsState::NotConnected { url: default_url }, None);
        }
        return;
    };
    let expired = OpsState::ClaimExpired { url: c.ops_url.clone(), code: c.code.clone() };
    if dead.contains(&c.claim_id) {
        set(expired, None);
        return;
    }
    let waiting = OpsState::of_claim(Some(&c), None, now);
    match crate::claim::poll(&c).await {
        Ok(Poll::Pending) => set(waiting, Some((c.code.clone(), c.expires_at))),
        Ok(Poll::Gone) => {
            dead.insert(c.claim_id.clone());
            set(expired, None);
        }
        Ok(Poll::Approved { till_id, token }) => {
            // The registry answers the token once: if it cannot be saved, use it anyway.
            let cfg = match crate::claim::adopt(dir, &c, token.clone()) {
                Ok(cfg) => cfg,
                Err(e) => {
                    eprintln!("warning: could not save the till token ({e:#}); the till is on ops until it restarts");
                    OpsConfig { url: c.ops_url.clone(), token }
                }
            };
            let ops = match Ops::new(&cfg, dir) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("warning: {e:#}");
                    return;
                }
            };
            if let Some(r) = report {
                crate::ops::report_federation(&ops.client, r).await;
            }
            let mut g = conn.lock().unwrap();
            g.ops = Some(ops);
            g.state = OpsState::Connected { url: cfg.url.clone() };
            g.new_claim = None;
            eprintln!("claim {} approved: on ops at {} as till {till_id}", c.code, cfg.url);
        }
        Err(e) => {
            // Unreachable for now; the claim is still live.
            eprintln!("warning: polling claim {}: {e:#}", c.code);
            set(waiting, Some((c.code.clone(), c.expires_at)));
        }
    }
}

/// [`claim_tick`] every `every`, for as long as the till serves.
pub async fn claim_poller(conn: SharedConn, dir: PathBuf, report: Option<FederationReport>, every: Duration) {
    let mut dead = HashSet::new();
    loop {
        claim_tick(&conn, &dir, report.as_ref(), &mut dead).await;
        tokio::time::sleep(every).await;
    }
}

// ------------------------------------------------------------------ the card behind the relay

/// Placeholder for the time before the first job: `serve` starts without a card present.
pub struct NoCard;

impl Card for NoCard {
    fn gen_key(&mut self, _: u8) -> Result<fedimint_core::secp256k1::XOnlyPublicKey> {
        Err(anyhow!("no card connected"))
    }
    fn gen_key_overwrite(&mut self, _: u8) -> Result<fedimint_core::secp256k1::XOnlyPublicKey> {
        Err(anyhow!("no card connected"))
    }
    fn get_pub(&mut self, _: u8) -> Result<fedimint_core::secp256k1::XOnlyPublicKey> {
        Err(anyhow!("no card connected"))
    }
    fn sign(&mut self, _: u8, _: &[u8; 32]) -> Result<fedimint_core::secp256k1::schnorr::Signature> {
        Err(anyhow!("no card connected"))
    }
}

/// Open the card behind the phone relay at `relay` and select the applet. Blocking.
///
/// The probe comes first: `GET DATA FF21` distinguishes "no card in the field" (the relay answers
/// 503, a transport error) from "card present, applet absent" (a status word).
///
/// The SELECT is then attempted, and `6A82` is tolerated — a blank card answers it, and that is
/// the normal first state of a card in a batch, not a failure. Skipping the SELECT altogether was
/// a bug: every applet command after it (`GET_PUB`, `SIGN`, `VERIFY_PIN`) went to the **card
/// manager** instead of the applet, which answers `6E00` (CLA not supported) — so a charge from the
/// phone died on its first `GET_PUB` while the same charge from a laptop worked, because the laptop
/// path had selected the applet when it opened.
pub fn open_relay_card(relay: &str) -> Result<Box<dyn Card>> {
    open_card_over(BridgeTransport::new(relay), &format!("card relay at {relay}"))
}

/// The card behind a POS phone's link (`docs/POS-LINK.md`), opened as [`open_relay_card`] opens
/// the relay's. Blocking.
pub fn open_link_card(link: &Link) -> Result<Box<dyn Card>> {
    open_card_over(link.transport(), &format!("card link {}", link.id))
}

/// [`open_relay_card`] over any transport: probe, then SELECT (a `6A82` is tolerated). The SELECT
/// is the rule for every reader: a card whose applet answers older than 4.0 (or newer than this
/// till knows) is refused here with the old-card error, before any command of a job reaches it.
pub fn open_card_over<T: Transport + 'static>(transport: T, what: &str) -> Result<Box<dyn Card>> {
    let mut c = CardClient::new(transport);
    c.get_data_ff21()
        .or_else(|e| match status_word(&e) {
            Some(_) => Ok(vec![]),
            None => Err(e),
        })
        .with_context(|| what.to_owned())?;
    match c.select() {
        Ok(()) => {}
        // A blank card, or one whose applet is absent, answers a status word; that is
        // `precheck`'s subject, not a reason to refuse to hand the card over. Its PIN commands
        // stay refused by the card library until a SELECT passes.
        Err(e) if status_word(&e).is_some() => {}
        Err(e) => return Err(e).with_context(|| what.to_owned()),
    }
    Ok(Box::new(c))
}

/// How the actor gets a card for each job.
pub type CardOpener = Box<dyn Fn() -> Result<Box<dyn Card>>>;

// ------------------------------------------------------------------ jobs and the actor

enum Job {
    Quoted {
        req: quoted::Request,
        link: Link,
        reply: oneshot::Sender<Reply>,
    },
    /// `pin` is the holder's, typed at the till. Never logged, stored or sent to ops.
    /// `link`: the POS phone's card link (`X-Card-Link`), used instead of the opener.
    /// `online_only`: never take it offline (a pay's charge: paying an invoice needs the
    /// federation, `crate::pay`).
    Charge {
        price: u64,
        client_ref: Option<String>,
        pin: Option<Vec<u8>>,
        link: Option<Link>,
        payer: Option<(Arc<crate::pay::Pays>, u64)>,
        reply: oneshot::Sender<Reply>,
    },
    HolderPin {
        req: holder_pin::Request,
        link: Link,
        reply: oneshot::Sender<Reply>,
    },
    Balance {
        link: Option<Link>,
        reply: oneshot::Sender<Reply>,
    },
    /// Send charges taken offline (docs/OFFLINE-PROTOCOL.md § 4.5).
    SendOffline {
        reply: oneshot::Sender<Reply>,
    },
    Precheck {
        reply: oneshot::Sender<Reply>,
    },
    KeySetup {
        pin: Option<Vec<u8>>,
        reply: oneshot::Sender<Reply>,
    },
    /// `topups`, `pays`: what the wallet holds for holders, which an issue never spends.
    Issue {
        amounts: Vec<u64>,
        client_ref: Option<String>,
        topups: Option<Arc<Topups>>,
        pays: Option<Arc<crate::pay::Pays>>,
        reply: oneshot::Sender<Reply>,
    },
    /// Load a paid top-up's eCash onto the card (docs/TOPUP.md).
    TopupLoad {
        topup_id: String,
        amount_msat: u64,
        ops_url: String,
        link: Option<Link>,
        topups: Arc<Topups>,
        reply: oneshot::Sender<Reply>,
    },
    /// Settle the charge carrying `client_ref` from what it left, with no card and no new spend
    /// ([`settle_without_card`]): a pay's charge left undecided, which no POS may ask about again.
    SettleCharge {
        price: u64,
        client_ref: String,
        reply: oneshot::Sender<Reply>,
    },
    /// Load a `pay_failed` pay's value back onto the card that paid (`crate::pay::refund_job`).
    PayRefund {
        pay_id: u64,
        ops_url: String,
        link: Option<Link>,
        pays: Arc<crate::pay::Pays>,
        topups: Option<Arc<Topups>>,
        reply: oneshot::Sender<Reply>,
    },
}

/// What handlers hold. Cheap to clone, `Send + Sync`.
#[derive(Clone)]
pub struct TillHandle {
    tx: mpsc::Sender<Job>,
    data_dir: PathBuf,
    busy: Arc<AtomicBool>,
    /// The `client_ref` of the job that holds the busy flag, if it has one.
    inflight: Arc<Mutex<Option<String>>>,
    /// `client_ref`s of unresolved transactions in card_state.json, refreshed by the actor after
    /// every job (a read-only snapshot, so handlers need not touch the wallet).
    pending_refs: Arc<Mutex<Vec<String>>>,
    wallet: Wallet,
    relay: String,
    sales: Arc<Mutex<SalesStore>>,
    federation_name: Option<String>,
    /// The registry connection. On ops every card has a holder PIN, so a charge without one would
    /// verify `CARD_PIN` instead and spend one of the holder's tries.
    conn: SharedConn,
    /// Open card links from POS phones (`GET /v1/card/link`).
    links: Arc<Links>,
    /// The POS token: with one, `/v1/*` needs it as a bearer (from loopback too, if set so).
    pos_auth: crate::pos::PosAuth,
    pub(crate) sweep_admin: Option<crate::admin::AdminState>,
    /// Top-ups by Lightning ([`Self::with_topups`]); without them the top-up routes answer 503.
    topups: Option<Arc<Topups>>,
    /// Offline charges ([`Self::with_offline`]); shared with the actor.
    offline: SharedOffline,
    /// The newest block header, for the phones' offline kits ([`Self::with_headers`]).
    headers: Option<Arc<crate::clock::Headers>>,
    /// Invoices paid with a card ([`Self::with_pays`]); without them the pay routes answer 503.
    pays: Option<Arc<crate::pay::Pays>>,
    /// Phone eCash payments ([`Self::with_ecash`]); without them `/pos/ecash/*` answers 503.
    ecash: Option<Arc<crate::pos_ecash::Receipts>>,
}

/// The till's offline charges, once [`TillHandle::with_offline`] set them.
pub type SharedOffline = Arc<Mutex<Option<Arc<crate::offline::Offline>>>>;

impl TillHandle {
    /// Take 3.0 cards offline when the registry or the federation does not answer, and send what
    /// was taken once they do (docs/OFFLINE-PROTOCOL.md § 4).
    pub fn with_offline(self, off: Arc<crate::offline::Offline>) -> Self {
        *self.offline.lock().unwrap() = Some(off);
        self
    }

    /// Give the phones' offline kits the newest block header this till keeps.
    pub fn with_headers(mut self, headers: Arc<crate::clock::Headers>) -> Self {
        self.headers = Some(headers);
        self
    }

    pub(crate) fn name(&self) -> Option<&str> {
        self.federation_name.as_deref()
    }
    pub(crate) fn relay_address(&self) -> &str {
        &self.relay
    }
    pub(crate) fn directory(&self) -> &Path {
        &self.data_dir
    }
    pub(crate) fn has_record(&self, group: &str, reference: &str) -> Result<bool, Reply> {
        if group == "pay" {
            return Ok(self.pays().is_some_and(|p| p.store.lock().unwrap().by_ref(reference).is_some()));
        }
        if group == "topup" {
            return Ok(self.topups().is_some_and(|p| p.store.lock().unwrap().by_ref(reference).is_some()));
        }
        if let Some(receipts) = self.ecash()
            && receipts.load(reference).map_err(|_| Reply::fail(503, "wallet_records", "Cannot check the original receipt."))?.is_some()
        {
            return Ok(true);
        }
        Ok(self.sales.lock().unwrap().find_ref(reference).is_some()
            || self.has_pending_ref(reference)
            || self.inflight_ref().as_deref() == Some(reference)
            || quoted::reserved(&self.data_dir, reference))
    }
    pub(crate) fn wallet(&self) -> &Wallet {
        &self.wallet
    }

    /// Pay invoices with a card (`POST /v1/pay`, [`crate::pay`]). Records a crash left open are
    /// picked up by the sweeper ([`crate::pay::spawn_sweeper`]) or by [`crate::pay::sweep`].
    pub fn with_pays(mut self, pays: Arc<crate::pay::Pays>) -> Self {
        self.pays = Some(pays);
        self
    }

    /// The pays, once [`Self::with_pays`] set them.
    pub fn pays(&self) -> Option<Arc<crate::pay::Pays>> {
        self.pays.clone()
    }

    /// Take phone eCash (`/pos/ecash/*`, [`crate::pos_ecash`]) into this till's wallet, its sales
    /// into this till's ledger.
    pub fn with_ecash(mut self) -> Self {
        self.ecash = Some(crate::pos_ecash::Receipts::new(&self.data_dir, self.wallet.clone(), self.sales.clone()));
        self
    }

    /// The phone eCash receipts, once [`Self::with_ecash`] set them.
    pub fn ecash(&self) -> Option<Arc<crate::pos_ecash::Receipts>> {
        self.ecash.clone()
    }

    pub(crate) fn pos_auth(&self) -> &crate::pos::PosAuth {
        &self.pos_auth
    }

    pub(crate) fn topups(&self) -> Option<Arc<Topups>> {
        self.topups.clone()
    }

    /// The `client_ref` of the job admitted and not yet finished, if it has one. Cleared by the
    /// actor after the job's sale and the card state's refs are written.
    pub(crate) fn inflight_ref(&self) -> Option<String> {
        self.inflight.lock().unwrap().clone()
    }

    /// Whether an unresolved charge in the card state carries `client_ref` (as of the last job).
    pub fn has_pending_ref(&self, client_ref: &str) -> bool {
        self.pending_refs.lock().unwrap().iter().any(|r| r == client_ref)
    }

    /// Charge the card in the field (or behind `link`) through the actor, exactly as
    /// `POST /v1/charge` does once its request is checked; `online_only` refuses to take it offline.
    pub(crate) async fn charge_card(
        &self,
        price: u64,
        client_ref: String,
        pin: Option<Vec<u8>>,
        link: Option<Link>,
        payer: (Arc<crate::pay::Pays>, u64),
    ) -> Reply {
        let cref = client_ref.clone();
        run_job(self, Some((&cref, price)), |reply| Job::Charge {
            price,
            client_ref: Some(client_ref),
            pin,
            link,
            payer: Some(payer),
            reply,
        })
        .await
    }

    /// Settle the charge carrying `client_ref` through the actor without opening a card: an
    /// unresolved one is resolved from the federation (accepted: its sale is recorded; never sent
    /// or rejected: it is gone), never spent anew. Answers the charge's reply when it settled to
    /// a sale or is still undecided, 404 `no_charge` when nothing carries the ref (any more).
    pub(crate) async fn settle_charge(&self, price: u64, client_ref: String) -> Reply {
        let cref = client_ref.clone();
        run_job(self, Some((&cref, price)), |reply| Job::SettleCharge { price, client_ref, reply }).await
    }

    /// Refund pay `pay_id` onto the card in the field (or behind `link`) through the actor.
    pub(crate) async fn refund_pay(&self, pay_id: u64, ops_url: String, link: Option<Link>, pays: Arc<crate::pay::Pays>) -> Reply {
        let topups = self.topups.clone();
        run_job(self, None, |reply| Job::PayRefund { pay_id, ops_url, link, pays, topups, reply }).await
    }

    pub(crate) fn sales(&self) -> Arc<Mutex<SalesStore>> {
        self.sales.clone()
    }

    pub(crate) fn offline_now(&self) -> Option<Arc<crate::offline::Offline>> {
        self.offline.lock().unwrap().clone()
    }

    pub(crate) fn header(&self) -> Option<[u8; 80]> {
        self.headers.as_ref().and_then(|h| h.latest())
    }

    /// Send the charges taken offline now, as the background sender does: one job, answered with
    /// what it did.
    pub async fn send_offline(&self) -> Reply {
        run_job(self, None, |reply| Job::SendOffline { reply }).await
    }

    /// Whether a job is in flight.
    pub fn is_busy(&self) -> bool {
        self.busy.load(Ordering::SeqCst)
    }

    /// Require `token` as a bearer on every `/v1/*` request not from loopback.
    pub fn with_pos_token(mut self, token: Option<String>) -> Self {
        self.pos_auth = crate::pos::PosAuth { token: token.map(Arc::from), everywhere: false, pay_token: self.pos_auth.pay_token.take() };
        self
    }

    /// Require `token` as a bearer on every `/v1/*` request, from loopback too
    /// (`till serve --require-pos-token`, for a till behind a proxy).
    pub fn with_pos_token_everywhere(mut self, token: String) -> Self {
        self.pos_auth = crate::pos::PosAuth { token: Some(Arc::from(token)), everywhere: true, pay_token: self.pos_auth.pay_token.take() };
        self
    }

    /// Take `token` as a bearer with the pay scope only (`till pair --scope pay`): `/v1/pay`,
    /// `/v1/pay/{id}…`, `/v1/health` and the card link, from every peer ([`crate::pos::access`]).
    pub fn with_pay_token(mut self, token: Option<String>) -> Self {
        self.pos_auth.pay_token = token.map(Arc::from);
        self
    }

    /// Take top-ups by Lightning (docs/TOPUP.md), and watch the invoices still unpaid.
    pub fn with_topups(mut self, topups: Arc<Topups>) -> Self {
        topups.watch_waiting();
        self.topups = Some(topups);
        self
    }

    /// The open card links.
    pub fn links(&self) -> Arc<Links> {
        self.links.clone()
    }

    /// The registry connection.
    pub fn conn(&self) -> SharedConn {
        self.conn.clone()
    }
}

/// Build the handle and the actor future. The caller must poll the future (it is not `Send`)
/// for as long as the handle's router is serving; it ends when every handle clone is dropped.
pub async fn new(
    cw: CardWallet,
    relay: String,
    sales: SalesStore,
    opener: CardOpener,
) -> (TillHandle, impl std::future::Future<Output = ()>) {
    new_with_ops(cw, relay, sales, opener, None).await
}

/// [`new`] for a till on ops: every card job loads the card's state from the registry.
pub async fn new_with_ops(
    cw: CardWallet,
    relay: String,
    sales: SalesStore,
    opener: CardOpener,
    ops: Option<Ops>,
) -> (TillHandle, impl std::future::Future<Output = ()>) {
    let state = match &ops {
        Some(o) => OpsState::Connected { url: o.client.url().to_owned() },
        None => OpsState::Local,
    };
    new_with_conn(cw, relay, sales, opener, Conn::new(state, ops)).await
}

/// [`new`] with a registry connection that can change while the till runs ([`claim_poller`]).
pub async fn new_with_conn(
    cw: CardWallet,
    relay: String,
    sales: SalesStore,
    opener: CardOpener,
    conn: SharedConn,
) -> (TillHandle, impl std::future::Future<Output = ()>) {
    let ops = conn.lock().unwrap().ops.clone();
    let (tx, rx) = mpsc::channel(1);
    let busy = Arc::new(AtomicBool::new(false));
    let sales = Arc::new(Mutex::new(sales));
    let inflight = Arc::new(Mutex::new(None));
    let pending_refs = Arc::new(Mutex::new(refs_now(&cw, ops.as_ref())));
    let federation_name = cw.wallet.federation_name().await;
    let offline: SharedOffline = Arc::new(Mutex::new(None));
    let handle = TillHandle {
        tx,
        data_dir: cw.store.path().parent().map(Path::to_owned).unwrap_or_default(),
        busy: busy.clone(),
        inflight: inflight.clone(),
        pending_refs: pending_refs.clone(),
        wallet: cw.wallet.clone(),
        relay,
        sales: sales.clone(),
        federation_name,
        conn: conn.clone(),
        links: Arc::new(Links::default()),
        pos_auth: crate::pos::PosAuth::default(),
        sweep_admin: None,
        topups: None,
        offline: offline.clone(),
        headers: None,
        pays: None,
        ecash: None,
    };
    (handle, actor(cw, rx, busy, inflight, pending_refs, sales, opener, conn, offline))
}

/// `client_ref`s of unresolved charges: in the wallet's file, or on ops in every card file.
fn refs_now(cw: &CardWallet, ops: Option<&Ops>) -> Vec<String> {
    match ops {
        Some(o) => o.pending_refs(),
        None => refs_of(cw),
    }
}

#[allow(clippy::too_many_arguments)]
async fn actor(
    mut cw: CardWallet,
    mut rx: mpsc::Receiver<Job>,
    busy: Arc<AtomicBool>,
    inflight: Arc<Mutex<Option<String>>>,
    pending_refs: Arc<Mutex<Vec<String>>>,
    sales: Arc<Mutex<SalesStore>>,
    opener: CardOpener,
    conn: SharedConn,
    offline: SharedOffline,
) {
    ensure_hook(&mut cw, &sales);
    // The data directory: the holder loader journals top-up loads there.
    let dir = cw.store.path().parent().map(Path::to_owned).unwrap_or_default();
    while let Some(job) = rx.recv().await {
        // Read per job: the claim poller may have put the till on ops since the last one.
        let ops = conn.lock().unwrap().ops.clone();
        let off = offline.lock().unwrap().clone();
        // Every job holds the wallet's admission guard shared, once, for the whole job
        // (`crate::wallet::SpendGuard`): an issue, a top-up load and a refund debit the wallet; a
        // charge's or a balance's collection of the till's notes, and an offline send's, reissue
        // them, and any transaction the mint balances may consolidate the wallet's notes and pay
        // their fees. No job acquires it again, and no job waits for anything that waits for it.
        let job_guard = cw.wallet.spend.debit().await;
        let (reply_tx, reply) = match job {
            Job::SendOffline { reply } => {
                let r = match (ops.as_ref(), off.as_ref()) {
                    (Some(o), Some(f)) => send_offline_job(&mut cw, o, f, &sales).await,
                    _ => Reply::ok(json!({"ok": true, "reported": [], "settled": [], "double_spent": [], "refused": [], "errors": []})),
                };
                (reply, r)
            }
            Job::Quoted { req, link, reply } => {
                let r = quoted::run(&mut cw, ops.as_ref(), &opener, &link, &sales, &dir, req).await;
                (reply, r)
            }
            Job::Charge { client_ref: Some(ref c), reply, .. } if quoted::reserved(&dir, c) => {
                (reply, Reply::fail(409, "quote_required", "confirm this reference with the quoted payment endpoint"))
            }
            // Checked here too, after admission set `inflight`: a phone eCash receipt written
            // before this point is seen, and one written after sees this charge in flight.
            Job::Charge { client_ref: Some(ref c), reply, .. } if crate::pos_ecash::reserved(&dir, c) => {
                (reply, crate::pos_ecash::reserved_reply())
            }
            Job::Charge { price, client_ref, pin, link, payer, reply } => {
                let r = match on_card(|| open_for(&opener, link.as_ref())) {
                    Ok(card) => {
                        cw.card = card;
                        cw.pin = pin;
                        // A pay's charge: which card paid, so a refund goes back to it only. A card
                        // that cannot say is not charged: a charge with no known card could never
                        // be refunded.
                        let off = if payer.is_some() { None } else { off.as_deref() };
                        charge_for_payer(&mut cw, ops.as_ref(), off, price, client_ref, &sales, None, payer).await
                    }
                    Err(e) => {
                        // A repeat of an earlier attempt is answered from the till's records without a
                        // card; `undecided` while the registry is out of reach.
                        let settled = match client_ref.as_deref() {
                            Some(c) => {
                                cw.card = Box::new(NoCard);
                                settle_without_card(&mut cw, ops.as_ref(), c, price, &sales).await
                            }
                            None => None,
                        };
                        settled.unwrap_or_else(|| error_reply(&e))
                    }
                };
                (reply, r)
            }
            Job::HolderPin { req, link, reply } => {
                let r = match on_card(|| open_for(&opener, Some(&link))) {
                    Ok(card) => {
                        cw.card = card;
                        holder_pin::run(&mut cw, ops.as_ref(), req).await.unwrap_or_else(|e| error_reply(&e))
                    }
                    Err(e) => error_reply(&e),
                };
                (reply, r)
            }
            Job::Balance { link, reply } => {
                let r = match on_card(|| open_for(&opener, link.as_ref())) {
                    Ok(card) => {
                        cw.card = card;
                        card_balance_job(&mut cw, ops.as_ref(), &sales).await
                    }
                    Err(e) => error_reply(&e),
                };
                (reply, r)
            }
            Job::Precheck { reply } => {
                let r = match on_card(&opener) {
                    Ok(card) => {
                        cw.card = card;
                        match crate::cards::precheck(&mut cw) {
                            Ok(p) => Reply::ok(p.to_json()),
                            Err(e) => error_reply(&e),
                        }
                    }
                    Err(e) => error_reply(&e),
                };
                (reply, r)
            }
            Job::KeySetup { pin, reply } => {
                let r = match on_card(&opener) {
                    Ok(card) => {
                        cw.card = card;
                        match crate::cards::key_setup(&mut cw, pin.as_deref()) {
                            Ok(o) => Reply::ok(o.to_json()),
                            Err(e) => error_reply(&e),
                        }
                    }
                    Err(e) => error_reply(&e),
                };
                (reply, r)
            }
            Job::Issue { amounts, client_ref, topups, pays, reply } => {
                let r = match on_card(&opener) {
                    Ok(card) => {
                        cw.card = card;
                        let room = holder_room(&cw.wallet, &dir, topups.as_deref(), pays.as_deref()).await;
                        match ops.as_ref() {
                            None => issue_job(&mut cw, &amounts, client_ref, room).await,
                            Some(o) => match o.attach(&mut cw).await {
                                Ok(base) => {
                                    let r = issue_job(&mut cw, &amounts, client_ref, room).await;
                                    Ops::finish(&mut cw, base).await;
                                    r
                                }
                                Err(e) => error_reply(&e),
                            },
                        }
                    }
                    Err(e) => error_reply(&e),
                };
                (reply, r)
            }
            Job::TopupLoad { topup_id, amount_msat, ops_url, link, topups, reply } => {
                let keyer = ops.as_ref().map(|o| o.client.clone());
                let r = topup_load_job(&cw.wallet, &dir, &opener, link.as_ref(), &topups, &topup_id, amount_msat, &ops_url, keyer).await;
                (reply, r)
            }
            Job::SettleCharge { price, client_ref, reply } => {
                // Never opens a card: the job is answered from the card state and the federation.
                cw.card = Box::new(NoCard);
                let r = settle_without_card(&mut cw, ops.as_ref(), &client_ref, price, &sales)
                    .await
                    .unwrap_or_else(|| Reply::fail(404, "no_charge", "no charge carries this client_ref; nothing was charged"));
                (reply, r)
            }
            Job::PayRefund { pay_id, ops_url, link, pays, topups, reply } => {
                let till_ops = ops.as_ref().map(|o| o.client.clone());
                let open = || on_card(|| open_for(&opener, link.as_ref()));
                let r = crate::pay::refund_job(&cw.wallet, &dir, open, topups.as_deref(), &pays, pay_id, &ops_url, till_ops).await;
                (reply, r)
            }
        };
        cw.card = Box::new(NoCard);
        // The holder's PIN lives for one job.
        cw.pin = None;
        cw.cert_checked = false;
        *pending_refs.lock().unwrap() = refs_now(&cw, ops.as_ref());
        // Free the service before answering, so a client that retries at once is not told
        // "busy". Both are cleared under the lock admission takes, so no request can see "busy"
        // for a job that is already over.
        {
            let mut g = inflight.lock().unwrap();
            *g = None;
            busy.store(false, Ordering::SeqCst);
        }
        // The job's records (its sale, the card state's refs) are written: let a payout read.
        drop(job_guard);
        let _ = reply_tx.send(reply);
    }
}

/// Load top-up `id` onto the card. First finish any load an earlier run left (a top-up's own load
/// cut short is among them, found by its tag), so a top-up is never loaded twice; then load.
#[allow(clippy::too_many_arguments)]
async fn topup_load_job(
    wallet: &Wallet,
    dir: &Path,
    opener: &CardOpener,
    link: Option<&Link>,
    topups: &Topups,
    id: &str,
    amount_msat: u64,
    ops_url: &str,
    keyer: Option<crate::ops::OpsClient>,
) -> Reply {
    let loader = match crate::holder::Loader::new(wallet, ops_url, dir) {
        // With the till's own client, a split-keyed card's unkeyed slots are keyed at this tap.
        Ok(l) => match keyer {
            Some(k) => l.with_keyer(k),
            None => l,
        }
        .with_tag(id)
        .keep_finished(),
        Err(e) => return error_reply(&e),
    };
    match loader.resume_each().await {
        Ok(done) => {
            for f in done {
                if let (Some(tag), Some(_)) = (&f.load.tag, &f.live)
                    && let Err(e) = mark_loaded(&loader, topups, tag, &f.load.txid, &f.load.short_id, Some(&f.load.operation_id)).await
                {
                    return error_reply(&e);
                }
            }
        }
        Err(e) => return error_reply(&e),
    }
    // If the process stopped between the accepted load and the top-up store write, replay that
    // result before opening a card or building a second transaction.
    match loader.kept(id) {
        Ok(kept) => {
            if let Some(done) = kept.iter().find(|k| k.accepted)
                && let Err(e) = mark_loaded(&loader, topups, id, &done.txid, &done.short_id, done.operation_id.as_deref()).await
            {
                return error_reply(&e);
            }
        }
        Err(e) => return error_reply(&e),
    }
    let (recipient, commitment) = match topups.get(id) {
        Some(t) if t.state == TopupState::Loaded => return Reply::ok(t.to_json()),
        Some(t) if t.state == TopupState::Paid => (t.for_card, t.target_commitment),
        Some(t) => return topup_not_loadable(&t).unwrap_or_else(|| Reply::ok(t.to_json())),
        None => return unknown_topup(),
    };
    if recipient.is_some() && commitment.is_none() {
        return Reply::fail(
            409,
            "topup_review_required",
            "this older top-up names only a short card ID; the payment stays owed until its original recipient is verified",
        );
    }
    let loader = loader.for_recipient(recipient, commitment, None);
    let mut card = match on_card(|| open_for(opener, link)) {
        Ok(c) => c,
        Err(e) => return error_reply(&e),
    };
    match loader.load(card.as_mut(), &[amount_msat]).await {
        Ok(r) => {
            if let Err(e) = mark_loaded(&loader, topups, id, &r.txid, &r.short_id, Some(&r.operation_id)).await {
                return error_reply(&e);
            }
            match topups.get(id) {
                Some(t) => Reply::ok(t.to_json()),
                None => unknown_topup(),
            }
        }
        Err(e) => match e.downcast_ref::<crate::holder::CardFull>() {
            Some(full) => Reply::fail(409, "card_full", format!("{full}: spend on the card, then tap again; the top-up stays paid")),
            None => error_reply(&e),
        },
    }
}

pub(crate) async fn mark_loaded(
    loader: &crate::holder::Loader<'_>,
    topups: &Topups,
    id: &str,
    txid: &str,
    short_id: &str,
    load_op: Option<&str>,
) -> Result<()> {
    let found = topups.store.lock().unwrap().update(id, |t| {
        t.state = TopupState::Loaded;
        t.load_txid = Some(txid.to_owned());
        if let Some(op) = load_op {
            t.load_operation_id = Some(op.to_owned());
        }
        t.short_id = Some(short_id.to_owned());
        t.detail = None;
    })?;
    if found {
        loader.acknowledge(id)?;
        topups.reconcile(id).await;
    }
    Ok(())
}

fn unknown_topup() -> Reply {
    Reply::fail(404, "unknown_topup", "no such top-up on this till")
}

/// Why a top-up in this state cannot be loaded; `None` for `paid` and `loaded`.
fn topup_not_loadable(t: &TopupRec) -> Option<Reply> {
    match t.state {
        TopupState::Paid | TopupState::Loaded => None,
        TopupState::Waiting => Some(Reply::fail(409, "not_paid", "the invoice is not paid yet")),
        TopupState::Expired => Some(Reply::fail(410, "expired", "the invoice expired unpaid; make a new one")),
        TopupState::Failed => {
            Some(Reply::fail(409, "topup_failed", t.detail.clone().unwrap_or_else(|| "the Lightning payment did not complete".into())))
        }
    }
}

/// A job's card: the POS phone's link when the job came with one, else the opener (the relay).
fn open_for(opener: &CardOpener, link: Option<&Link>) -> Result<Box<dyn Card>> {
    match link {
        Some(l) => open_link_card(l),
        None => opener(),
    }
}

/// `POST /v1/cards/issue`: put the batch's amounts on the card, exactly as `card topup` does.
///
/// The card must already be in `cw.card`. A `client_ref` that has finished is answered from
/// state without touching the card; one whose notes are pending is `undecided`, never a second
/// issue. A card already holding live notes on the keys this call would write to is refused —
/// issuing again would double its value with no record of having done so.
/// What a card issue may spend without touching what the wallet holds for holders (top-ups, pays,
/// with the fees of paying them out: `crate::payout::funds`): `Ok(None)` when it holds nothing for
/// anyone, so an issue goes on as it always did. Read under the wallet's admission guard.
async fn holder_room(
    w: &Wallet,
    dir: &Path,
    topups: Option<&Topups>,
    pays: Option<&crate::pay::Pays>,
) -> std::result::Result<Option<u64>, String> {
    // A `not_charged` pay counts in full here: the evidence that releases one needs the handle,
    // which the actor does not hold (and the job in flight is this issue).
    let snap = crate::payout::funds::snapshot(w, dir, topups, pays, None).await.map_err(|e| format!("{e:#}"))?;
    if snap.obligations.total() == 0 {
        return Ok(None);
    }
    // The issue's own transaction: its card outputs are mint outputs, so its fees are bounded as
    // any mint transaction from this balance (`crate::payout::fees`).
    let fee = crate::payout::fees::mint_fee_bound(&snap.schedules, snap.balance_msat, 0);
    Ok(Some(snap.debit_balance_msat.saturating_sub(snap.obligations.total()).saturating_sub(fee)))
}

async fn issue_job(
    cw: &mut CardWallet,
    amounts: &[u64],
    client_ref: Option<String>,
    room: std::result::Result<Option<u64>, String>,
) -> Reply {
    if let Err(e) = cw.finish_issue_submission().await {
        return error_reply(&e);
    }
    if let Some(cref) = client_ref.as_deref()
        && let Some(rec) = cw.store.state.issues.iter().find(|r| r.client_ref == cref).cloned()
    {
        if rec.amounts != amounts {
            return Reply::fail(
                409,
                "ref_mismatch",
                format!("client_ref {cref} was issued for amounts {:?}, not {amounts:?}", rec.amounts),
            );
        }
        if rec.txid.is_empty() {
            return undecided_reply(None);
        }
        let live_msat =
            cw.store.state.notes.iter().filter(|n| n.status == crate::state::NoteStatus::Live).map(|n| n.amount_msat).sum::<u64>() / 1000;
        return Reply::ok(
            crate::cards::IssueOutcome {
                client_ref: Some(cref.to_owned()),
                live_msat,
                txid: rec.txid,
                notes: rec.notes,
                plan: json!({"notes": amounts.iter().flat_map(|a| crate::plan::binary(*a)).collect::<Vec<u64>>()}),
                replayed: true,
            }
            .to_json(),
        );
    }

    let preview = match crate::cards::issue_plan(cw, amounts).await {
        Ok(p) => p,
        Err(e) => return error_reply(&e),
    };
    let held = crate::cards::held_notes(cw);
    if !held.is_empty() {
        return Reply::fail(
            409,
            "card_holds_notes",
            format!(
                "this card already holds {} note(s) worth {} msat (slots {:?}); \
                 issuing again would double its value, and a copied card would hold it twice",
                held.len(),
                held.iter().map(|(_, a)| *a).sum::<u64>(),
                held.iter().map(|(s, _)| *s).collect::<Vec<u8>>()
            ),
        );
    }

    // A new issue never spends what the wallet holds for holders.
    let want = amounts.iter().fold(0u64, |a, x| a.saturating_add(*x));
    match room {
        Err(e) => {
            return Reply::fail(
                503,
                "obligations_unknown",
                format!("what the wallet holds for holders cannot be read, so no card is issued from it: {e}"),
            );
        }
        Ok(Some(free)) if want > free => {
            return Reply::fail(
                409,
                "holder_funds",
                format!(
                    "the wallet has {free} msat beyond what it holds for holders; issuing {want} msat (and its fees) would spend theirs"
                ),
            );
        }
        Ok(_) => {}
    }
    match cw.topup_ref(amounts, client_ref.as_deref()).await {
        Ok(notes) => {
            let txid = client_ref
                .as_deref()
                .and_then(|c| cw.store.state.issues.iter().find(|r| r.client_ref == c))
                .map(|r| r.txid.clone())
                .or_else(|| notes.first().and_then(|(slot, _)| cw.store.state.notes_on_current_key(*slot).find_map(|n| n.txid.clone())))
                .unwrap_or_default();
            let live_msat =
                cw.store.state.notes.iter().filter(|n| n.status == crate::state::NoteStatus::Live).map(|n| n.amount_msat).sum::<u64>()
                    / 1000;
            Reply::ok(crate::cards::IssueOutcome { client_ref, live_msat, txid, notes, plan: preview, replayed: false }.to_json())
        }
        Err(e) => error_reply(&e),
    }
}

/// `POST /v1/card/balance`: check the card, reconcile, and record sales the reconciliation
/// found. The card must already be in `cw.card`.
pub async fn balance_job(cw: &mut CardWallet, sales: &Arc<Mutex<SalesStore>>) -> Reply {
    ensure_hook(cw, sales);
    let r = match cw.verify_card() {
        Ok(()) => {
            if cw.ops.is_none() {
                cw.card_tick();
            }
            match cw.balance().await {
                Ok(rep) => balance_reply(&rep),
                Err(e) => error_reply(&e),
            }
        }
        Err(e) => error_reply(&e),
    };
    sync_sales(cw, sales);
    // Ecash strings are never sent over the API; they are in cashouts.log.
    cw.recovered_cashouts.clear();
    r
}

/// `POST /v1/charge` with the card in `cw.card`: on ops, the card's state is loaded from the
/// registry first and the writes it owes go back after; without ops this is [`charge_with`].
pub async fn charge_job(
    cw: &mut CardWallet,
    ops: Option<&Ops>,
    price: u64,
    client_ref: Option<String>,
    sales: &Arc<Mutex<SalesStore>>,
) -> Reply {
    charge_job_with(cw, ops, None, price, client_ref, sales).await
}

/// [`charge_job`] for a till that takes cards offline (`off`): when the registry or the
/// federation does not answer within 2 s, a 3.0 card is charged offline
/// ([`crate::offline::charge`]); while both answer, charges taken offline for any card are reported
/// first, so the registry knows which notes they spent. A sale whose offline charge a card left
/// signing here goes the offline way even while both answer ([`finish_left_signing`]): that
/// card's tap finishes the charge it began, and another card is `undecided`. A charge the card in
/// the field left signing here under another `client_ref` is settled first, with the holder's PIN
/// ([`crate::offline::settle_left_signing`]).
pub async fn charge_job_with(
    cw: &mut CardWallet,
    ops: Option<&Ops>,
    off: Option<&crate::offline::Offline>,
    price: u64,
    client_ref: Option<String>,
    sales: &Arc<Mutex<SalesStore>>,
) -> Reply {
    charge_job_for(cw, ops, off, price, client_ref, sales, None).await
}

/// [`charge_job_with`] for the card `short_id`, read from the card in the field before the charge:
/// its sale records it in the same append (a pay's refund goes back to that card). On ops, a
/// repeated `client_ref` is answered first, from the ledger or from the card file that holds the
/// earlier attempt, before any card command or offline probe.
pub async fn charge_job_for(
    cw: &mut CardWallet,
    ops: Option<&Ops>,
    off: Option<&crate::offline::Offline>,
    price: u64,
    client_ref: Option<String>,
    sales: &Arc<Mutex<SalesStore>>,
    short_id: Option<String>,
) -> Reply {
    charge_for_payer(cw, ops, off, price, client_ref, sales, short_id, None).await
}

#[allow(clippy::too_many_arguments)]
async fn charge_for_payer(
    cw: &mut CardWallet,
    ops: Option<&Ops>,
    off: Option<&crate::offline::Offline>,
    price: u64,
    client_ref: Option<String>,
    sales: &Arc<Mutex<SalesStore>>,
    short_id: Option<String>,
    payer: Option<(Arc<crate::pay::Pays>, u64)>,
) -> Reply {
    let charge = |cw: &mut CardWallet| -> Result<Option<String>> {
        if let Some((pays, id)) = &payer {
            let trust = cw.trusted_card()?;
            let key = trust.slot0();
            let full_key = key.to_string();
            anyhow::ensure!(cw.store.state.slot_pubkey(0) == Some(full_key.as_str()), "paying card differs from its registered identity");
            let operation = serde_json::to_vec(&("pay", id, price, &client_ref))?;
            on_card(|| trust.prove_presence(cw.card.as_mut(), &operation))?;
            pays.bind_payer(*id, &full_key, &trust.certificate().attest_key)?;
            Ok(Some(crate::ops::short_id_of(&key)))
        } else {
            Ok(short_id.clone())
        }
    };
    let Some(ops) = ops else {
        let payer_id = match charge(cw) {
            Ok(id) => id,
            Err(e) => return error_reply(&e),
        };
        return charge_with_card(cw, price, client_ref, sales, payer_id).await;
    };
    if let Some(bad) = validate_price(price) {
        return bad;
    }
    if let Some(c) = client_ref.as_deref() {
        if let Some(r) = replay(sales, Some(c), price) {
            return r;
        }
        // The record of an earlier attempt may belong to another card than the one in the field:
        // nothing here may reach the card.
        let card = std::mem::replace(&mut cw.card, Box::new(NoCard));
        let settled = settle_without_card(cw, Some(ops), c, price, sales).await;
        cw.card = card;
        if let Some(r) = settled {
            return r;
        }
    }
    if let Some(off) = off {
        let (reg, fed) = off.reach.probe(Some(ops), &cw.wallet, &off.dir).await;
        if reg != Some(true) || !fed {
            return offline_charge(cw, ops, off, price, client_ref, sales).await;
        }
        // Settling a charge the card left signing sends the holder's PIN before the attach that
        // gives the job the registry's certificate key; a 4.x card's PIN is sealed only to a card
        // checked under it, so the job takes the kept key (or fetches it) first.
        // A new tap: the key is checked against this card, and a rotated one fetched.
        cw.cert_checked = false;
        if let Err(e) = cw.require_current_card() {
            return error_reply(&e);
        }
        ops.check_cert_key(cw).await;
        if let Err(e) = cw.trusted_card() {
            return error_reply(&e);
        }
        if let Some(held) = left_signing(off, client_ref.as_deref()) {
            return finish_left_signing(cw, ops, off, price, client_ref, sales, held).await;
        }
        // Before the report, so a charge finished here goes out in this tap, and before the
        // attach, whose hold of stranded slots must not find this card's charge still `signing`.
        let left = crate::offline::settle_left_signing(cw, off);
        record_finished_sales(sales, &left.finished);
        if let Some(e) = left.error {
            // A refused PIN, or one the till would not send (no certificate key: 503; a card that
            // fails the check: 403). The sale must not go on: it would plan from the note the card
            // already signed, and a 500 reads to the app as "may have charged".
            if crate::ops::pin_refused(&e) || crate::ops::pin_unsendable(&e) {
                return error_reply(&e);
            }
            tracing::warn!("a charge a card left signing was not settled at this tap: {e:#}");
        }
        let mut sent = crate::offline::Sent::default();
        crate::offline::report(off, ops, &crate::pool::TillKeys::of(&cw.wallet), None, &mut sent).await;
        mark_offline_losses(off, sales, &mut sent);
    }
    let base = match ops.attach(cw).await {
        Ok(b) => b,
        Err(e) => {
            if let (Some(off), true) = (off, crate::ops::unanswered(&e)) {
                // The probe said up a moment ago; the registry went quiet since.
                off.reach.registry_down();
                return offline_charge(cw, ops, off, price, client_ref, sales).await;
            }
            return error_reply(&e);
        }
    };
    let r = match charge(cw) {
        Ok(id) => charge_with_card(cw, price, client_ref, sales, id).await,
        Err(e) => error_reply(&e),
    };
    Ops::finish(cw, base).await;
    r
}

/// When this till's queue holds a sale's offline charge `signing` (its card was taken away
/// mid-SIGN), the `undecided` answer for any card but that one.
fn left_signing(off: &crate::offline::Offline, client_ref: Option<&str>) -> Option<Reply> {
    let r = client_ref?;
    let q = off.queue.lock().unwrap();
    let c = q.file.charges.iter().find(|c| c.state == crate::offline::ChargeState::Signing && c.client_ref.as_deref() == Some(r))?;
    Some(Reply::fail(
        202,
        "undecided",
        format!(
            "an earlier attempt with this client_ref was taken offline and card {} left while it signed (transaction {}); only that card's next tap here finishes it, and this card was not charged",
            c.short_id, c.txid
        ),
    ))
}

/// A tap, while the registry and the federation answer, for a sale whose offline charge a card
/// left `signing` here. The card may have signed part of that transaction, which its next offline
/// tap would finish; an online charge would take the sale a second time from its other notes, or
/// spend the note that transaction still needs. So the tap goes the offline way: that card
/// finishes the charge it began, answered as the sale (`offline: true`, reported at the sender's
/// next pass, every [`crate::offline::SEND_EVERY`]); another card is `undecided` (`held`) with
/// nothing signed. A charge the card can never finish is abandoned by the core, freeing the sale's
/// `client_ref`, and the tap takes the sale offline anew.
async fn finish_left_signing(
    cw: &mut CardWallet,
    ops: &Ops,
    off: &crate::offline::Offline,
    price: u64,
    client_ref: Option<String>,
    sales: &Arc<Mutex<SalesStore>>,
    held: Reply,
) -> Reply {
    let r = offline_charge(cw, ops, off, price, client_ref, sales).await;
    // A 2.x card never took a charge offline, so it is not the card the sale waits for.
    if r.body["error"] == "offline_unsupported_card" { held } else { r }
}

/// The offline path of a charge: take it, record the sale (`offline`), answer 200 with
/// `"offline": true`.
async fn offline_charge(
    cw: &mut CardWallet,
    ops: &Ops,
    off: &crate::offline::Offline,
    price: u64,
    client_ref: Option<String>,
    sales: &Arc<Mutex<SalesStore>>,
) -> Reply {
    // A repeat of a sale already taken (offline or not) is that sale.
    if let Some(r) = replay(sales, client_ref.as_deref(), price) {
        return r;
    }
    let started = Instant::now();
    let taken = match crate::offline::charge(cw, off, ops, price, client_ref.as_deref()).await {
        Ok(t) => t.charge,
        Err(e) => {
            tracing::warn!("offline charge of {price} msat refused: {e:#}");
            let mut r = error_reply(&e);
            // No room for change offline: the prices the card can pay instead.
            if let Some((suggested, below, above)) =
                e.chain().find_map(|c| c.downcast_ref::<crate::offline::OfflineError>()).and_then(|o| o.suggestions())
            {
                r.body["suggested_msat"] = json!(suggested);
                r.body["suggest_below_msat"] = json!(below);
                r.body["suggest_above_msat"] = json!(above);
            }
            return r;
        }
    };
    // A charge the queue already had (a repeat whose sale was never recorded, or one a pulled card
    // left signing that this tap finished) is recorded now, as a new one would be; `append` answers
    // the sale already there.
    let mut rec = SaleRec {
        id: 0,
        ts_unix_ms: taken.ts_unix_ms,
        price_msat: taken.price_msat,
        received_msat: 0,
        overpaid_msat: taken.overpay_msat,
        fees_msat: taken.fees_msat,
        txid: taken.txid.clone(),
        inputs: taken.inputs.iter().map(|i| SlotMsat { slot: i.slot, msat: i.amount_msat }).collect(),
        change: taken.change.iter().map(|c| SlotMsat { slot: c.slot, msat: c.amount_msat }).collect(),
        collection_pending: true,
        client_ref,
        duration_ms: started.elapsed().as_millis() as u64,
        warnings: vec![],
        offline: true,
        double_spent: false,
        rejected: false,
        short_id: Some(taken.short_id.clone()),
    };
    match sales.lock().unwrap().append(rec.clone()) {
        Ok(saved) => rec = saved,
        Err(e) => rec.warnings.push(format!("sale not recorded in sales.json: {e:#}")),
    }
    let mut body = charge_body(&sales.lock().unwrap(), &rec, &rec.warnings, rec.duration_ms);
    body["fee_margin_msat"] = json!(taken.fee_margin_msat);
    Reply::ok(body)
}

pub(crate) fn offline_sale(c: &crate::offline::OfflineCharge) -> SaleRec {
    SaleRec {
        id: 0,
        ts_unix_ms: c.ts_unix_ms,
        price_msat: c.price_msat,
        received_msat: 0,
        overpaid_msat: c.overpay_msat,
        fees_msat: c.fees_msat,
        txid: c.txid.clone(),
        inputs: c.inputs.iter().map(|i| SlotMsat { slot: i.slot, msat: i.amount_msat }).collect(),
        change: c.change.iter().map(|ch| SlotMsat { slot: ch.slot, msat: ch.amount_msat }).collect(),
        collection_pending: true,
        client_ref: c.client_ref.clone(),
        duration_ms: 0,
        warnings: vec![],
        offline: true,
        double_spent: false,
        rejected: false,
        short_id: Some(c.short_id.clone()),
    }
}

/// Record the sale of each charge a card left `signing` that this online charge finished
/// ([`crate::offline::settle_left_signing`]), as [`offline_charge`] records the sale of a charge it
/// takes (`offline`, its notes still to collect), before the charge is reported or the tap's own
/// sale is planned: a repeat of its `client_ref` is then answered from the ledger ([`replay`]),
/// never charged again, and the charge's resolution only brings the sale up to date. `append`
/// answers a sale already recorded. A failure is logged: the charge is queued either way.
fn record_finished_sales(sales: &Mutex<SalesStore>, finished: &[crate::offline::OfflineCharge]) {
    for c in finished {
        let rec = offline_sale(c);
        if let Err(e) = sales.lock().unwrap().append(rec) {
            tracing::warn!("charge {}, finished at an online charge, not recorded in sales.json: {e:#}", c.txid);
        }
    }
}

/// Reconcile durable queue losses even after a restart between the queue and sale writes.
fn mark_offline_losses(off: &crate::offline::Offline, sales: &Mutex<SalesStore>, sent: &mut crate::offline::Sent) {
    let losses: Vec<_> =
        off.queue.lock().unwrap().file.charges.iter().filter(|c| c.state == crate::offline::ChargeState::DoubleSpent).cloned().collect();
    let mut ledger = sales.lock().unwrap();
    for c in losses {
        if let Some(sale) = ledger.file.sales.iter().find(|sale| sale.txid == c.txid)
            && sale.double_spent
        {
            continue;
        }
        let result = ledger.append(offline_sale(&c)).and_then(|_| ledger.update(&c.txid, |r| r.double_spent = true));
        if let Err(e) = result {
            sent.errors.push(format!("marking offline sale {} double spent: {e:#}", c.txid));
        }
    }
}

/// The sender as one job: report queued charges, then settle reported ones through the
/// federation (docs/OFFLINE-PROTOCOL.md § 4.5).
pub async fn send_offline_job(cw: &mut CardWallet, ops: &Ops, off: &crate::offline::Offline, sales: &Arc<Mutex<SalesStore>>) -> Reply {
    ensure_hook(cw, sales);
    let mut sent = crate::offline::Sent::default();
    crate::offline::report(off, ops, &crate::pool::TillKeys::of(&cw.wallet), None, &mut sent).await;
    crate::offline::settle(cw, off, ops, sales, &mut sent).await;
    sync_sales(cw, sales);
    cw.recovered_cashouts.clear();
    mark_offline_losses(off, sales, &mut sent);
    Reply::ok(json!({
        "ok": true,
        "reported": sent.reported,
        "settled": sent.settled,
        "double_spent": sent.double_spent,
        "refused": sent.refused,
        "rejected": sent.rejected,
        "errors": sent.errors,
    }))
}

/// `POST /v1/card/balance` with the card in `cw.card`, through ops when it is configured.
pub async fn card_balance_job(cw: &mut CardWallet, ops: Option<&Ops>, sales: &Arc<Mutex<SalesStore>>) -> Reply {
    let Some(ops) = ops else { return balance_job(cw, sales).await };
    let base = match ops.attach(cw).await {
        Ok(b) => b,
        Err(e) => return e.downcast_ref::<holder_pin::Unclaimed>().map_or_else(|| error_reply(&e), |u| u.balance()),
    };
    let mut r = balance_job(cw, sales).await;
    // The card's id lets a top-up started from this screen fit the card's free slots.
    if let (Some(link), Some(body)) = (cw.ops.as_ref(), r.body.as_object_mut())
        && r.status == 200
    {
        body.insert("short_id".into(), json!(link.short_id));
        if let Ok(v) = cw.card.applet_version()
            && matches!(v, fedimint_card_host_card::AppletVersion::V4_0 | fedimint_card_host_card::AppletVersion::V4_1)
        {
            body.insert("card_version".into(), json!(v.to_string()));
            body.insert("holder_pin_required".into(), json!(false));
        }
        // Slots with no key yet (split keying): room too, keyed by the tap that needs them.
        body.insert("unkeyed_slots".into(), json!(link.unkeyed));
    }
    Ops::finish(cw, base).await;
    r
}

/// A repeated `client_ref`, answered without the card. On ops, the card is the one whose file
/// holds the ref; its state is loaded from the registry by short id. `None` is no record of the
/// ref (or one [`settle`] proved left nothing behind); a record the registry will not hand over is
/// `undecided`.
async fn settle_without_card(
    cw: &mut CardWallet,
    ops: Option<&Ops>,
    client_ref: &str,
    price: u64,
    sales: &Arc<Mutex<SalesStore>>,
) -> Option<Reply> {
    let Some(ops) = ops else {
        let r = settle(cw, client_ref, price, sales).await;
        sync_sales(cw, sales);
        return r;
    };
    let id = ops.card_for_ref(client_ref)?;
    let base = match ops.attach_id(cw, &id).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!("settling {client_ref} without the card: {e:#}");
            // The ref is on record in this file, so with the file out of reach nothing is proven.
            return Some(undecided_reply(None));
        }
    };
    let r = settle(cw, client_ref, price, sales).await;
    sync_sales(cw, sales);
    Ops::finish(cw, base).await;
    r
}

fn refs_of(cw: &CardWallet) -> Vec<String> {
    cw.store.state.pending_txs.iter().filter_map(|p| p.client_ref.clone()).collect()
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn status_str(s: NoteStatus) -> &'static str {
    match s {
        NoteStatus::Live => "live",
        NoteStatus::Pending => "pending",
        NoteStatus::Spent => "spent",
        NoteStatus::Dead => "dead",
    }
}

/// `live_msat` is what the card can pay. A note held back as stranded (ENG-867) keeps its status
/// and is marked `"stranded": true`; together they are `stranded_msat`, on hold until
/// `stranded_until_ms` (null when there is no date to wait for).
fn balance_reply(r: &BalanceReport) -> Reply {
    let notes: Vec<Value> = r
        .notes
        .iter()
        .map(|n| {
            let mut v = json!({"slot": n.slot, "msat": n.amount_msat, "status": status_str(n.status)});
            if n.held {
                v["stranded"] = json!(true);
            }
            v
        })
        .collect();
    Reply::ok(json!({
        "ok": true,
        "live_msat": r.live_msat,
        "stranded_msat": r.stranded_msat,
        "stranded_until_ms": r.stranded_until_ms,
        "notes": notes,
        "free_slots": r.free_slots,
    }))
}

fn charge_body(sales: &SalesStore, s: &SaleRec, warnings: &[String], duration_ms: u64) -> Value {
    let mut b = charge_body_plain(s, warnings, duration_ms);
    if let Some(credit) = sales.file.wallet_credits.get(&s.txid) {
        b["wallet_credit_msat"] = json!(credit.wallet_credit_msat);
        b["received_msat"] = json!(credit.notes_msat);
    }
    if s.offline {
        b["offline"] = json!(true);
    }
    if s.double_spent {
        b["double_spent"] = json!(true);
    }
    if s.rejected {
        b["rejected"] = json!(true);
    }
    b
}

fn charge_body_plain(s: &SaleRec, warnings: &[String], duration_ms: u64) -> Value {
    json!({
        "ok": true,
        "sale_id": s.id,
        "txid": s.txid,
        "price_msat": s.price_msat,
        "received_msat": s.received_msat,
        "overpaid_msat": s.overpaid_msat,
        "fees_msat": s.fees_msat,
        "inputs": s.inputs,
        "change": s.change,
        "collection_pending": s.collection_pending,
        "warnings": warnings,
        "duration_ms": duration_ms,
    })
}

fn validate_price(price: u64) -> Option<Reply> {
    if price == 0 || price > MAX_PRICE_MSAT {
        return Some(Reply::fail(400, "bad_request", format!("price_msat must be between 1 and {MAX_PRICE_MSAT}")));
    }
    None
}

fn conflict_reply(client_ref: &str, had: u64, now: u64) -> Reply {
    Reply::fail(409, "conflict", format!("client_ref {client_ref:?} was used for a sale of {had} msat, not {now} msat"))
}

/// A completed sale for `client_ref`: the same body again, or `conflict` if the price differs.
fn replay(sales: &Mutex<SalesStore>, client_ref: Option<&str>, price: u64) -> Option<Reply> {
    let rec = sales.lock().unwrap().find_ref(client_ref?)?.clone();
    if rec.price_msat != price {
        return Some(conflict_reply(client_ref?, rec.price_msat, price));
    }
    Some(Reply::ok(charge_body(&sales.lock().unwrap(), &rec, &rec.warnings, rec.duration_ms)))
}

fn undecided_reply(txid: Option<&str>) -> Reply {
    Reply::fail(
        202,
        "undecided",
        format!(
            "an earlier attempt with this client_ref is still being resolved{}; nothing was charged again",
            txid.map(|t| format!(" (transaction {t})")).unwrap_or_default()
        ),
    )
}

fn sale_from(p: &PromotedSale) -> SaleRec {
    SaleRec {
        id: 0,
        ts_unix_ms: p.ts_unix_ms,
        price_msat: p.price_msat,
        received_msat: p.received_msat,
        overpaid_msat: p.overpaid_msat,
        fees_msat: p.fees_msat,
        txid: p.txid.clone(),
        inputs: SlotMsat::list(&p.inputs),
        change: SlotMsat::list(&p.change),
        collection_pending: p.collection_pending,
        client_ref: Some(p.client_ref.clone()),
        duration_ms: 0,
        warnings: vec![],
        offline: false,
        double_spent: false,
        rejected: false,
        short_id: p.short_id.clone(),
    }
}

/// Make every resolution of a transaction that carries a `client_ref` write its sale to
/// `sales.json` before the link in `card_state.json` is removed.
pub fn ensure_hook(cw: &mut CardWallet, sales: &Arc<Mutex<SalesStore>>) {
    let credits = sales.clone();
    cw.on_wallet_credit = Some(Box::new(move |txid, face, net| credits.lock().unwrap().record_wallet_credit(txid, face, net)));
    let sales = sales.clone();
    cw.on_promote = Some(Box::new(move |p| sales.lock().unwrap().append(sale_from(p)).map(|_| ())));
}

/// After a job: sales the federation accepted whose notes are still being collected show up in
/// the ledger too, so an app polling `/v1/sales` sees them; so do sales left in tombstones by
/// a process that had no ledger.
fn sync_sales(cw: &mut CardWallet, sales: &Mutex<SalesStore>) {
    for p in cw.accepted_refs() {
        if let Err(e) = sales.lock().unwrap().append(sale_from(&p)) {
            tracing::warn!("recording accepted sale {}: {e:#}", p.txid);
        }
    }
    for (sale, _) in cw.tombstoned_sales() {
        let done = sales.lock().unwrap().append(sale_from(&sale));
        match done.and_then(|_| cw.clear_tombstone(&sale.txid)) {
            Ok(()) => {}
            Err(e) => tracing::warn!("recording tombstoned sale {}: {e:#}", sale.txid),
        }
    }
}

/// What a repeated `client_ref` means. `Some(reply)` is the final answer; `None` means the
/// earlier attempt is proven to have left nothing behind and a fresh attempt may start.
/// Never needs the card, and never starts a spend.
pub async fn settle(cw: &mut CardWallet, client_ref: &str, price: u64, sales: &Arc<Mutex<SalesStore>>) -> Option<Reply> {
    ensure_hook(cw, sales);
    // A sale recorded while its notes were still being collected is finished first, so the
    // replay shows the final amounts.
    let collecting =
        sales.lock().unwrap().find_ref(client_ref).is_some_and(|r| r.collection_pending) && cw.pending_for_ref(client_ref).is_some();
    if !collecting && let Some(r) = replay(sales, Some(client_ref), price) {
        return Some(r);
    }
    // A sale whose record was removed by a process without a ledger: record it now.
    if let Some((sale, _)) = cw.tombstoned_sales().into_iter().find(|(s, _)| s.client_ref == client_ref) {
        if sale.price_msat != price {
            return Some(conflict_reply(client_ref, sale.price_msat, price));
        }
        let rec = match sales.lock().unwrap().append(sale_from(&sale)) {
            Ok(r) => {
                let _ = cw.clear_tombstone(&sale.txid);
                r
            }
            Err(_) => sale_from(&sale), // held in memory by the store; the tombstone stays
        };
        return Some(Reply::ok(charge_body(&sales.lock().unwrap(), &rec, &rec.warnings, rec.duration_ms)));
    }
    let pending = cw.pending_for_ref(client_ref)?.clone();
    if pending.price_msat != price {
        return Some(conflict_reply(client_ref, pending.price_msat, price));
    }
    // Resolve it now. If the federation accepted it, the hook has recorded the sale.
    match cw.resolve_pending(Duration::from_secs(10)).await {
        Ok(rec) => {
            for e in &rec.errors {
                tracing::warn!("resolving before a repeated client_ref: {e}");
            }
        }
        Err(e) => tracing::warn!("resolving before a repeated client_ref: {e:#}"),
    }
    cw.recovered_cashouts.clear();
    if let Some(r) = replay(sales, Some(client_ref), price) {
        return Some(r);
    }
    match cw.pending_for_ref(client_ref).cloned() {
        // Accepted, the till notes are still being collected: it is a sale.
        Some(p) if p.accepted => {
            let sale = PromotedSale {
                client_ref: client_ref.to_owned(),
                txid: p.txid.clone(),
                ts_unix_ms: p.ts_unix_ms,
                price_msat: p.price_msat,
                received_msat: 0,
                overpaid_msat: p.overpay_msat,
                fees_msat: p.fees_msat,
                inputs: p.spent.clone(),
                change: p.change.clone(),
                collection_pending: true,
                short_id: cw.card_short_id(),
            };
            let rec = match sales.lock().unwrap().append(sale_from(&sale)) {
                Ok(r) => r,
                Err(_) => sale_from(&sale), // held in memory by the store; replays still work
            };
            Some(Reply::ok(charge_body(&sales.lock().unwrap(), &rec, &rec.warnings, rec.duration_ms)))
        }
        // Still unknown: never a fresh spend.
        Some(p) => Some(undecided_reply(Some(&p.txid))),
        // Gone without a sale: proven abandoned.
        None => None,
    }
}

/// The testable core of `POST /v1/charge`: spend `price` from `cw`'s card and record the sale.
///
/// A `client_ref` is stored on the transaction record in `card_state.json` in the save that
/// creates it, before anything is signed or submitted, so a repeat can always find its
/// transaction. A repeat never starts a second spend while the first may still count.
pub async fn charge_with(cw: &mut CardWallet, price: u64, client_ref: Option<String>, sales: &Arc<Mutex<SalesStore>>) -> ChargeResponse {
    charge_with_card(cw, price, client_ref, sales, None).await
}

/// [`charge_with`], recording the sale against card `short_id` (read from the card in the field)
/// in the same append; without one, the card the wallet's state belongs to
/// ([`CardWallet::card_short_id`]).
pub async fn charge_with_card(
    cw: &mut CardWallet,
    price: u64,
    client_ref: Option<String>,
    sales: &Arc<Mutex<SalesStore>>,
    short_id: Option<String>,
) -> ChargeResponse {
    charge_with_approval(cw, price, client_ref, sales, short_id, None).await
}

async fn charge_with_approval(
    cw: &mut CardWallet,
    price: u64,
    client_ref: Option<String>,
    sales: &Arc<Mutex<SalesStore>>,
    short_id: Option<String>,
    approval: Option<&quoted::Approval>,
) -> ChargeResponse {
    if let Some(bad) = validate_price(price) {
        return bad;
    }
    ensure_hook(cw, sales);
    if let Some(c) = client_ref.as_deref() {
        if approval.is_some() {
            // The quoted route handles replay after checking the quote and transaction
            // digest. A newly attached registry record is never evidence of this approval.
            if cw.pending_for_ref(c).is_some()
                || cw.store.state.tombstones.iter().any(|t| t.client_ref == c)
                || sales.lock().unwrap().find_ref(c).is_some()
            {
                return Reply::fail(409, "conflict", "recover the sale already recorded under this reference");
            }
        } else if let Some(r) = settle(cw, c, price, sales).await {
            sync_sales(cw, sales);
            return r;
        }
    }
    if let Err(e) = cw.verify_card() {
        return error_reply(&e);
    }
    // On ops the attach did this already.
    if cw.ops.is_none() {
        cw.card_tick();
    }
    let started = Instant::now();
    let result = cw.spend_authorized(price, client_ref.as_deref(), approval).await;
    // Whatever happened, recovered ecash is never part of an API answer (it is in cashouts.log).
    cw.recovered_cashouts.clear();
    let r: SpendReport = match result {
        Ok(r) => r,
        Err(e) => {
            if let Some(reason) = e.downcast_ref::<quoted::Changed>() {
                return reason.reply();
            }
            tracing::warn!("charge of {price} msat failed: {e:#}");
            sync_sales(cw, sales);
            return error_reply(&e);
        }
    };
    let mut rec = SaleRec {
        id: 0,
        ts_unix_ms: now_ms(),
        price_msat: r.price_msat,
        received_msat: r.received.msats,
        overpaid_msat: r.overpay_msat,
        fees_msat: r.fees_msat,
        txid: r.txid.to_string(),
        inputs: SlotMsat::list(&r.inputs),
        change: SlotMsat::list(&r.change),
        collection_pending: r.collection_pending,
        client_ref,
        duration_ms: started.elapsed().as_millis() as u64,
        warnings: r.warnings.clone(),
        offline: false,
        double_spent: false,
        rejected: false,
        short_id: short_id.or_else(|| cw.card_short_id()),
    };
    // The money has moved: a ledger failure must not turn a paid sale into an error. The store
    // keeps the sale in memory, so a repeat still replays it.
    match sales.lock().unwrap().append(rec.clone()) {
        Ok(saved) => rec = saved,
        Err(e) => rec.warnings.push(format!("sale not recorded in sales.json: {e:#}")),
    }
    sync_sales(cw, sales);
    Reply::ok(charge_body(&sales.lock().unwrap(), &rec, &rec.warnings, rec.duration_ms))
}

// ------------------------------------------------------------------ HTTP

pub fn router(h: TillHandle) -> Router {
    let auth = h.pos_auth.clone();
    Router::new()
        .route("/v1/flash-sweeps", post(crate::payout::flash::pos_control))
        .route("/v1/register-sweeps", post(crate::payout::register::pos_control))
        .route("/v1/health", get(health))
        .route("/v1/status", get(status))
        .route("/v1/charge", post(charge))
        .route("/v1/charge/quote", post(quoted::quote))
        .route("/v1/charge/confirm", post(quoted::confirm))
        .route("/v1/sales", get(sales_list))
        .route("/v1/card/balance", post(card_balance))
        .route("/v1/card/first-pin", post(holder_pin::first))
        .route("/v1/card/change-pin", post(holder_pin::change))
        .route("/v1/cards/precheck", post(cards_precheck))
        .route("/v1/cards/keySetup", post(cards_key_setup))
        .route("/v1/cards/issue", post(cards_issue))
        .route("/v1/card/link", get(card_link))
        .route("/v1/topup", post(topup_legacy))
        .route("/v1/topup/fee-inclusive", post(topup_fee_inclusive))
        .route("/v1/topup/{topup_id}", get(topup_get))
        .route("/v1/topups/waiting", get(topups_waiting))
        .route("/v1/topup/{topup_id}/load", post(topup_load))
        .route("/v1/pay", post(crate::pay::pay))
        .route("/v1/pay/{pay_id}", get(crate::pay::pay_get))
        .route("/v1/pay/{pay_id}/refund", post(crate::pay::pay_refund))
        .route("/v1/pays", get(crate::pay::pays_list))
        .route("/v1/offline/kit", get(crate::pos::offline_kit))
        .route(
            "/v1/offline/charges",
            post(crate::pos::offline_charges).layer(axum::extract::DefaultBodyLimit::max(crate::pos::MAX_CHARGES_BODY)),
        )
        // Phone eCash (docs/POS-ECASH.md): the POS bearer is checked by the handlers themselves.
        .route(
            "/pos/ecash/receive",
            post(crate::pos_ecash::receive).layer(axum::extract::DefaultBodyLimit::max(crate::pos_ecash::MAX_BODY)),
        )
        .route("/pos/ecash/status/{client_ref}", get(crate::pos_ecash::status))
        .with_state(h)
        .layer(axum::middleware::from_fn_with_state(auth, crate::pos::auth))
}

/// `GET /v1/card/link`: a POS phone's card link (docs/POS-LINK.md).
async fn card_link(State(h): State<TillHandle>, ws: WebSocketUpgrade) -> Response {
    let links = h.links.clone();
    ws.on_upgrade(move |socket| crate::link::run(socket, links))
}

pub(crate) const LINK_HEADER: &str = "x-card-link";

/// The link a job names in `X-Card-Link`: `Ok(None)` without the header, `Err(409)` for an id
/// that is unknown or closed.
pub(crate) fn link_of(h: &TillHandle, headers: &HeaderMap) -> Result<Option<Link>, Reply> {
    let Some(v) = headers.get(LINK_HEADER) else { return Ok(None) };
    let id = v.to_str().unwrap_or_default().trim();
    match h.links.get(id) {
        Some(l) => Ok(Some(l)),
        None => Err(Reply::fail(409, "card_link_gone", "the card link is closed or unknown; tap the card again")),
    }
}

async fn health() -> Reply {
    Reply::ok(json!({"ok": true}))
}

pub(crate) async fn status(State(h): State<TillHandle>) -> Reply {
    let balance = match h.wallet.balance_msat().await {
        Ok(b) => b,
        Err(e) => return error_reply(&e),
    };
    let relay = h.relay.clone();
    let probe = tokio::task::spawn_blocking(move || BridgeTransport::new(&relay).health());
    let relay_ok = matches!(tokio::time::timeout(RELAY_PROBE_TIMEOUT, probe).await, Ok(Ok(Ok(()))));
    let mut body = json!({
        "federation_id": h.wallet.federation_id().to_string(),
        "federation_name": h.federation_name,
        "wallet_balance_msat": balance,
        "card_relay_ok": relay_ok,
        "busy": h.busy.load(Ordering::SeqCst),
    });
    if let (Some(b), Value::Object(c)) = (body.as_object_mut(), h.conn.lock().unwrap().status_json()) {
        b.extend(c);
    }
    // Reachability (probed with 2 s timeouts, kept 10 s) and the offline queue.
    let ops = h.conn.lock().unwrap().ops.clone();
    let off = h.offline.lock().unwrap().clone();
    let (reg, fed) = match &off {
        Some(o) => o.reach.probe(ops.as_ref(), &h.wallet, &o.dir).await,
        None => crate::offline::Reach::default().probe(ops.as_ref(), &h.wallet, Path::new("")).await,
    };
    body["registry_reachable"] = json!(reg);
    body["federation_reachable"] = json!(fed);
    body["offline"] = match &off {
        Some(o) => o.status_json(h.wallet.surplus_allowed()),
        None => Value::Null,
    };
    Reply::ok(body)
}

#[derive(Deserialize)]
struct ChargeReq {
    price_msat: Option<u64>,
    client_ref: Option<String>,
    /// The holder's PIN, typed at the till. Replaces `CARD_PIN` for this charge.
    pin: Option<String>,
}

/// Admit a job (or say busy) and wait for the actor's answer. A repeat of the `client_ref` that
/// is in flight right now is answered `undecided`, never `busy`, and is not queued; one that
/// finished in the meantime gets its sale.
async fn run_job(h: &TillHandle, charge: Option<(&str, u64)>, make: impl FnOnce(oneshot::Sender<Reply>) -> Job) -> Reply {
    {
        let mut inflight = h.inflight.lock().unwrap();
        if h.busy.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            if let Some((c, price)) = charge {
                if let Some(r) = replay(&h.sales, Some(c), price) {
                    return r;
                }
                if inflight.as_deref() == Some(c) || h.pending_refs.lock().unwrap().iter().any(|r| r == c) {
                    return undecided_reply(None);
                }
            }
            return Reply::fail(409, "busy", "another charge or balance call is in flight");
        }
        *inflight = charge.map(|(c, _)| c.to_owned());
    }
    let (tx, rx) = oneshot::channel();
    if h.tx.try_send(make(tx)).is_err() {
        let mut g = h.inflight.lock().unwrap();
        *g = None;
        h.busy.store(false, Ordering::SeqCst);
        return Reply::fail(500, "internal", "the till service is shutting down");
    }
    rx.await.unwrap_or_else(|_| Reply::fail(500, "internal", "the till service stopped before answering"))
}

async fn charge(State(h): State<TillHandle>, headers: HeaderMap, body: Bytes) -> Reply {
    let link = match link_of(&h, &headers) {
        Ok(l) => l,
        Err(r) => return r,
    };
    let r = charge_on(&h, link.clone(), body).await;
    // The link lives for one job: it ends once the job's reply exists.
    if let Some(l) = link {
        l.close();
    }
    r
}

async fn charge_on(h: &TillHandle, link: Option<Link>, body: Bytes) -> Reply {
    let req: ChargeReq = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return Reply::fail(400, "bad_request", format!("body must be JSON like {{\"price_msat\":N}}: {e}")),
    };
    let Some(price) = req.price_msat else {
        return Reply::fail(400, "bad_request", "price_msat is required");
    };
    if let Some(bad) = validate_price(price) {
        return bad;
    }
    if req.client_ref.as_deref().is_some_and(|c| c.is_empty() || c.len() > MAX_CLIENT_REF) {
        return Reply::fail(400, "bad_request", format!("client_ref must be 1 to {MAX_CLIENT_REF} bytes"));
    }
    // Checked here, so a malformed PIN never reaches the card and costs no try. Never echoed.
    if req.pin.as_deref().is_some_and(|p| !(PIN_MIN..=PIN_MAX).contains(&p.len()) || !p.bytes().all(|b| b.is_ascii_digit())) {
        return Reply::fail(400, "bad_request", format!("pin must be {PIN_MIN} to {PIN_MAX} digits"));
    }
    if req.client_ref.as_deref().is_some_and(|c| quoted::reserved(&h.data_dir, c)) {
        return Reply::fail(409, "quote_required", "confirm this reference with the quoted payment endpoint");
    }
    // A phone eCash sale's reference is never charged to a card, not even replayed as one.
    if req.client_ref.as_deref().is_some_and(|c| crate::pos_ecash::reserved(&h.data_dir, c)) {
        return crate::pos_ecash::reserved_reply();
    }
    // A repeat of a finished sale needs neither the card nor the busy flag.
    if let Some(r) = replay(&h.sales, req.client_ref.as_deref(), price) {
        return r;
    }
    let (refused, pin_required) = {
        let c = h.conn.lock().unwrap();
        (c.refusal(), c.ops.is_some())
    };
    if let Some(r) = refused {
        return r;
    }
    if pin_required && req.pin.is_none() {
        return Reply::fail(400, "pin_required", "this till charges only with the holder's PIN");
    }
    let cref = req.client_ref.clone();
    let pin = req.pin.map(String::into_bytes);
    run_job(h, cref.as_deref().map(|c| (c, price)), |reply| Job::Charge {
        price,
        client_ref: req.client_ref,
        pin,
        link,
        payer: None,
        reply,
    })
    .await
}

async fn card_balance(State(h): State<TillHandle>, headers: HeaderMap) -> Reply {
    let link = match link_of(&h, &headers) {
        Ok(l) => l,
        Err(r) => return r,
    };
    if let Some(r) = h.conn.lock().unwrap().refusal() {
        if let Some(l) = link {
            l.close();
        }
        return r;
    }
    let r = run_job(&h, None, |reply| Job::Balance { link: link.clone(), reply }).await;
    if let Some(l) = link {
        l.close();
    }
    r
}

#[derive(Deserialize)]
struct KeySetupReq {
    /// 4 to 8 ASCII digits, per the applet's `PIN_MIN`/`PIN_MAX`. Omitted means "leave the PIN
    /// alone" — a card can be keyed and issued before it is pinned.
    pin: Option<String>,
}

#[derive(Deserialize)]
struct PrecheckReq {
    /// Accepted and ignored: precheck asks the card, not the caller. Present so the app can post
    /// the batch it is about if it later wants the reply annotated.
    #[serde(default)]
    #[allow(dead_code)]
    batch_id: Option<String>,
}

/// `POST /v1/cards/precheck` — read-only. What is on this card, is the ISD open, does the applet
/// answer. Nothing is written, so the app can call it on every tap.
async fn cards_precheck(State(h): State<TillHandle>, body: Bytes) -> Reply {
    if !body.is_empty()
        && let Err(e) = serde_json::from_slice::<PrecheckReq>(&body)
    {
        return Reply::fail(400, "bad_request", format!("body must be JSON or empty: {e}"));
    }
    run_job(&h, None, |reply| Job::Precheck { reply }).await
}

/// `POST /v1/cards/keySetup` — `card setup`, then `SET_PIN`. Idempotent: keys already present are
/// kept and an existing PIN is reported, not reset.
async fn cards_key_setup(State(h): State<TillHandle>, body: Bytes) -> Reply {
    let req: KeySetupReq = if body.is_empty() {
        KeySetupReq { pin: None }
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => return Reply::fail(400, "bad_request", format!("body must be JSON like {{\"pin\":\"1234\"}}: {e}")),
        }
    };
    let pin = match req.pin {
        None => None,
        Some(p) => {
            if !(4..=8).contains(&p.len()) || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Reply::fail(400, "bad_request", "pin must be 4 to 8 digits");
            }
            Some(p.into_bytes())
        }
    };
    run_job(&h, None, |reply| Job::KeySetup { pin, reply }).await
}

/// `POST /v1/cards/issue` — the batch's amounts onto the card, replayable by `client_ref`.
async fn cards_issue(State(h): State<TillHandle>, body: Bytes) -> Reply {
    let req: crate::cards::IssueReq = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return Reply::fail(400, "bad_request", format!("body must be JSON like {{\"amount_msat\":[N]}}: {e}")),
    };
    if req.amounts_msat.is_empty() {
        return Reply::fail(400, "bad_request", "amount_msat must name at least one amount");
    }
    if req.client_ref.as_deref().is_some_and(|c| c.is_empty() || c.len() > MAX_CLIENT_REF) {
        return Reply::fail(400, "bad_request", format!("client_ref must be 1 to {MAX_CLIENT_REF} bytes"));
    }
    if let Some(r) = h.conn.lock().unwrap().refusal() {
        return r;
    }
    let cref = req.client_ref.clone();
    run_job(&h, cref.as_deref().map(|c| (c, 0)), |reply| Job::Issue {
        amounts: req.amounts_msat,
        client_ref: req.client_ref,
        topups: h.topups.clone(),
        pays: h.pays.clone(),
        reply,
    })
    .await
}

// ------------------------------------------------------------------ top-ups (docs/TOPUP.md)

const TOPUP_MAX_CLIENT_REF: usize = 64;

#[derive(Deserialize)]
struct TopupReq {
    fee_quote_version: Option<u32>,
    amount_msat: Option<u64>,
    client_ref: Option<String>,
    /// The card the top-up is for (`short_id` from `/v1/card/balance`): the amount is then rounded
    /// to fit that card's free slots, and a card with none is refused before any invoice exists.
    short_id: Option<String>,
}

fn topups_unavailable() -> Reply {
    Reply::fail(503, "lightning_unavailable", "this federation has no Lightning module available for top-ups")
}

/// The registry's URL, or the refusal: a top-up is a holder load, recorded in ops.
fn topup_ops_url(h: &TillHandle) -> Result<String, Reply> {
    let c = h.conn.lock().unwrap();
    if let Some(r) = c.refusal() {
        return Err(r);
    }
    match &c.ops {
        Some(o) => Ok(o.client.url().to_owned()),
        None => Err(Reply::fail(503, "ops_not_connected", "top-ups are recorded in the registry, and this till is not on one")),
    }
}

#[derive(Deserialize)]
struct WaitingQuery {
    short_id: Option<String>,
}

/// `GET /v1/topups/waiting?short_id=<id>`: paid top-ups not yet on a card that this card may take
/// (docs/TOPUP.md § Waiting top-ups), oldest first.
async fn topups_waiting(State(h): State<TillHandle>, Query(q): Query<WaitingQuery>) -> Reply {
    let Some(t) = h.topups.clone() else { return topups_unavailable() };
    if let Some(id) = q.short_id.as_deref()
        && (id.len() != 8 || !id.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Reply::fail(400, "bad_request", "short_id must be 8 hex characters");
    }
    let store = t.store.lock().unwrap();
    let list: Vec<Value> = store
        .waiting_for(q.short_id.as_deref())
        .into_iter()
        .map(|r| json!({"topup_id": r.topup_id, "amount_msat": r.amount_msat, "for_card": r.for_card, "created_at_ms": r.created_at_ms}))
        .collect();
    Reply::ok(json!({"ok": true, "topups": list}))
}

async fn topup_legacy(State(h): State<TillHandle>, body: Bytes) -> Reply {
    topup_create(&h, body, false).await
}

async fn topup_fee_inclusive(State(h): State<TillHandle>, body: Bytes) -> Reply {
    topup_create(&h, body, true).await
}

fn quote_reply(rec: &TopupRec) -> Reply {
    if rec.payment_window_closed() {
        // Payment may already be in flight. Keep watching the original receipt and its hold.
        return Reply::fail(409, "topup_settlement_pending", "The payment window has closed. Check this top-up again for its outcome.");
    }
    Reply::ok(rec.to_json())
}

fn topup_quote_version() -> Reply {
    Reply::fail(409, "topup_quote_version", "Update POS to see the top-up fee and invoice total before payment.")
}

async fn topup_create(h: &TillHandle, body: Bytes, fee_endpoint: bool) -> Reply {
    let Some(t) = h.topups.clone() else { return topups_unavailable() };
    let req: TopupReq = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return Reply::fail(400, "bad_request", format!("body must be JSON like {{\"amount_msat\":N,\"client_ref\":\"…\"}}: {e}"));
        }
    };
    if req.client_ref.as_deref().is_some_and(|c| c.is_empty() || c.len() > TOPUP_MAX_CLIENT_REF) {
        return Reply::fail(400, "bad_request", format!("client_ref must be 1 to {TOPUP_MAX_CLIENT_REF} bytes"));
    }
    let Some(requested) = req.amount_msat.filter(|a| *a > 0) else {
        return Reply::fail(400, "bad_amount", "amount_msat must be a positive number of msat");
    };
    if requested > crate::topup::MAX_TOPUP_MSAT {
        return Reply::fail(400, "bad_amount", format!("a top-up is at most {} msat", crate::topup::MAX_TOPUP_MSAT));
    }
    let supports_quote = fee_endpoint && req.fee_quote_version == Some(crate::topup::FEE_QUOTE_VERSION);
    let for_card = req.short_id.as_ref().map(|s| s.to_ascii_lowercase());
    let _one = t.create.lock().await;
    if let Some(cref) = req.client_ref.as_deref()
        && let Some(had) = t.store.lock().unwrap().by_ref(cref).cloned()
    {
        if had.requested_msat != requested {
            return Reply::fail(
                409,
                "client_ref_conflict",
                format!("client_ref {cref} was a top-up of {} msat, not {requested}", had.requested_msat),
            );
        }
        if had.for_card != for_card {
            return Reply::fail(409, "client_ref_conflict", "this top-up reference was used for a different card");
        }
        if had.state == TopupState::Waiting && had.quote.is_some() && !supports_quote {
            return topup_quote_version();
        }
        return quote_reply(&had);
    }
    if !supports_quote {
        return topup_quote_version();
    }
    if let Err(r) = topup_ops_url(h) {
        return r;
    }
    let ops = h.conn.lock().unwrap().ops.clone();
    let Some(ops) = ops else { return Reply::fail(503, "ops_not_connected", "this till is not connected to a registry") };
    match ops.client.registry_identity(crate::offline::PROBE_TIMEOUT).await {
        Ok((Some(_), true)) => {}
        Ok(_) => {
            return Reply::fail(
                503,
                "registry_update_required",
                "the registry must support certified card matching before issuing a top-up",
            );
        }
        Err(e) => return Reply::fail(503, "ops_unreachable", format!("checking the registry before the invoice: {e}")),
    }
    let topup_id = crate::topup::new_id();
    let mut commitment = None;
    let mut max_notes = crate::topup::MAX_TOPUP_NOTES;
    if let Some(id) = for_card.as_deref() {
        if id.len() != 8 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Reply::fail(400, "bad_request", "short_id must be 8 hex characters");
        }
        // A phone may load only keys already registered through a trusted reader.
        let free = match ops.client.slots_for(id, Some(("X-Topup-Id", &topup_id))).await {
            Ok(f) if f.federation_id != h.wallet.federation_id().to_string() || f.mint_version != h.wallet.mint_version => {
                return Reply::fail(409, "wrong_federation", "the card belongs to a different federation or mint");
            }
            Ok(f) if f.holder_pin_required == Some(true) => {
                return Reply::fail(409, "holder_pin_required", "choose the holder PIN before requesting an invoice");
            }
            Ok(f) => {
                let Some(digest) = f.target_commitment.filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())) else {
                    return Reply::fail(
                        503,
                        "registry_update_required",
                        "the registry must confirm the target card before an invoice can be issued",
                    );
                };
                commitment = Some(digest);
                f.free.len() as u32
            }
            Err(e) => return Reply::fail(503, "ops_unreachable", format!("the card's free slots: {e}")),
        };
        if free == 0 {
            return Reply::fail(409, "card_full", "this card has no free slot: spend from it, then top up");
        }
        max_notes = max_notes.min(free);
    }
    let cfg = &h.wallet.mint_cfg;
    let amount = match crate::plan::nearest_card_amount(requested, max_notes, h.wallet.min_denom(), |n| {
        cfg.tbs_pks.get(fedimint_core::Amount::from_msats(n)).is_some()
    }) {
        Some(a) if a <= crate::topup::MAX_TOPUP_MSAT => a,
        _ => return Reply::fail(400, "bad_amount", format!("{requested} msat rounds to no amount a card can hold")),
    };
    // The solver's fee bound holds across wallet inventory changes. Gateway negotiation can
    // run independently of existing card loads; the wallet guard covers durable publication.
    let invoice = match t.ln.fee_invoice(amount, crate::topup::INVOICE_EXPIRY_SECS).await {
        Ok(x) => x,
        Err(e) => return Reply::fail(503, "topup_quote_unavailable", format!("A funded top-up quote is unavailable: {e:#}")),
    };
    let quote = crate::topup::TopupQuote {
        version: crate::topup::FEE_QUOTE_VERSION,
        invoice_amount_msat: invoice.invoice_amount_msat,
        topup_fee_msat: invoice.topup_fee_msat,
        load_fee_bound_msat: invoice.load_fee_bound_msat,
    };
    if let Err(e) = quote.validate(amount) {
        return Reply::fail(503, "topup_quote_unavailable", format!("The invoice quote could not be verified: {e:#}"));
    }
    let admission = h.wallet.spend.exclusive().await;
    let now = crate::topup::now_ms();
    if now >= invoice.expires_at_ms {
        return Reply::fail(503, "topup_quote_unavailable", "The payment window closed before the quote was ready. Request a fresh quote.");
    }
    let rec = TopupRec {
        topup_id,
        client_ref: req.client_ref,
        requested_msat: requested,
        amount_msat: amount,
        quote: Some(quote),
        invoice: invoice.invoice,
        operation_id: invoice.operation_id,
        created_at_ms: now,
        expires_at_ms: invoice.expires_at_ms,
        state: TopupState::Waiting,
        load_txid: None,
        load_operation_id: None,
        realized_costs: None,
        short_id: None,
        detail: None,
        for_card,
        target_commitment: commitment,
    };
    if let Err(e) = t.store.lock().unwrap().insert(rec.clone()) {
        return error_reply(&e);
    }
    drop(admission);
    t.watch(&rec);
    quote_reply(&rec)
}

async fn topup_get(State(h): State<TillHandle>, UrlPath(id): UrlPath<String>) -> Reply {
    let Some(t) = h.topups.clone() else { return topups_unavailable() };
    t.reconcile(&id).await;
    match t.get(&id) {
        Some(rec) => Reply::ok(rec.to_json()),
        None => unknown_topup(),
    }
}

async fn topup_load(State(h): State<TillHandle>, UrlPath(id): UrlPath<String>, headers: HeaderMap) -> Reply {
    let link = match link_of(&h, &headers) {
        Ok(l) => l,
        Err(r) => return r,
    };
    let r = topup_load_on(&h, &id, link.clone()).await;
    if let Some(l) = link {
        l.close();
    }
    r
}

async fn topup_load_on(h: &TillHandle, id: &str, link: Option<Link>) -> Reply {
    let Some(t) = h.topups.clone() else { return topups_unavailable() };
    let Some(rec) = t.get(id) else { return unknown_topup() };
    if rec.state == TopupState::Loaded {
        return Reply::ok(rec.to_json());
    }
    if let Some(r) = topup_not_loadable(&rec) {
        return r;
    }
    let ops_url = match topup_ops_url(h) {
        Ok(u) => u,
        Err(r) => return r,
    };
    run_job(h, None, |reply| Job::TopupLoad {
        topup_id: rec.topup_id.clone(),
        amount_msat: rec.amount_msat,
        ops_url,
        link,
        topups: t.clone(),
        reply,
    })
    .await
}

pub(crate) async fn sales_list(State(h): State<TillHandle>) -> Reply {
    let s = h.sales.lock().unwrap();
    let list: Vec<Value> = s
        .file
        .sales
        .iter()
        .map(|r| {
            let settled = s.file.wallet_credits.get(&r.txid);
            json!({
                "federation_id":h.wallet.federation_id().to_string(), "id": r.id, "ts_unix_ms": r.ts_unix_ms, "price_msat": r.price_msat,
                "received_msat": settled.map_or(r.received_msat, |c| c.notes_msat), "overpaid_msat": r.overpaid_msat,
                "wallet_credit_msat": settled.map(|c| c.wallet_credit_msat), "rejected": r.rejected,
                "fees_msat": r.fees_msat, "txid": r.txid, "inputs": r.inputs,
                "change": r.change, "client_ref": r.client_ref,
                "offline": r.offline, "double_spent": r.double_spent,
                "collection_pending": r.collection_pending,
            })
        })
        .collect();
    let mut price = 0u64;
    let mut received = 0u64;
    // Historical collected receipts may lack a measured net wallet credit.
    let mut credit = Some(0u64);
    for row in &s.file.sales {
        let measurement = s.file.wallet_credits.get(&row.txid);
        let gross = measurement.map_or(row.received_msat, |c| c.notes_msat);
        let (Some(p), Some(r)) = (price.checked_add(row.price_msat), received.checked_add(gross)) else {
            return Reply::fail(500, "sales_total_overflow", "The sales totals exceed the supported amount range.");
        };
        price = p;
        received = r;
        if let Some(c) = credit {
            if let Some(m) = measurement {
                let Some(total) = c.checked_add(m.wallet_credit_msat) else {
                    return Reply::fail(500, "sales_total_overflow", "The measured wallet credits exceed the supported amount range.");
                };
                credit = Some(total);
            } else if gross > 0 {
                credit = None;
            }
        }
    }
    Reply::ok(json!({
        "count": list.len(), "total_price_msat": price, "total_received_msat": received,
        "total_wallet_credit_msat": credit, "sales": list,
    }))
}

// ------------------------------------------------------------------ serve

/// Run the till service until Ctrl-C. Owns the data directory (the sales file is stored next to
/// the state file). Starts without a card: each job opens the card behind `relay` afresh.
///
/// With `ops`, each card job loads that card's state from the registry (see the module docs), and
/// the federation's name and mint keys are reported to it once at startup. Without it, see
/// [`serve_with`].
///
/// With `require_pos_token`, every `/v1/*` request needs the POS token, loopback included, and
/// the token is made now if there is none (`till pair` shows it). This is for a till behind a
/// proxy, where a phone's request can arrive from a local address.
pub async fn serve(cw: CardWallet, listen: SocketAddr, relay: String, ops: Option<OpsConfig>, require_pos_token: bool) -> Result<()> {
    let (url, token) = match ops {
        Some(c) => (Some(c.url), Some(c.token)),
        None => (None, None),
    };
    serve_with(cw, listen, relay, url, token, require_pos_token).await
}

/// [`serve`], with the registry settings as `till serve` takes them (docs/TILL-CLAIM.md):
///
/// - `ops_token` (with `ops_url`): on ops with that token.
/// - else `<data_dir>/till-ops.json`, the token an approved claim left: on ops with it, at the
///   URL it was issued by; a claim file next to it (`till claim --replace`) is polled too.
/// - else, with `ops_url` or a claim file: on ops but not connected. `/v1/status` says so, card
///   jobs answer `ops_not_connected`, and the claim is polled every few seconds; on approval the
///   till goes on ops without a restart.
/// - else local: card state in `card_state.json`, as before ops.
pub async fn serve_with(
    cw: CardWallet,
    listen: SocketAddr,
    relay: String,
    ops_url: Option<String>,
    ops_token: Option<String>,
    require_pos_token: bool,
) -> Result<()> {
    serve_opts(cw, listen, relay, ops_url, ops_token, require_pos_token, ServeOptions::default()).await
}

/// What `till serve` adds for offline payments (docs/OFFLINE-PROTOCOL.md § 4).
#[derive(Debug, Clone, Default)]
pub struct ServeOptions {
    /// The Esplora API block headers come from (`--esplora-url`); `None`: the card's clock only
    /// moves with a header already kept in the data directory.
    pub esplora_url: Option<String>,
    /// The till's caps on unsettled offline charges.
    pub offline: crate::offline::OfflineConfig,
    /// The spare reserve an online tap keeps a 3.0 card at.
    pub spares: crate::ops::SpareConfig,
    /// How long the phones' offline kits last, and their grace for redeeming.
    pub kits: crate::pool::KitConfig,
    /// Paying invoices with a card (`POST /v1/pay`, [`crate::pay`]); off by default.
    pub pay: crate::pay::PayConfig,
}

/// [`serve_with`], with the offline options.
pub async fn serve_opts(
    cw: CardWallet,
    listen: SocketAddr,
    relay: String,
    ops_url: Option<String>,
    ops_token: Option<String>,
    require_pos_token: bool,
    opts: ServeOptions,
) -> Result<()> {
    serve_managed(cw, listen, relay, ops_url, ops_token, require_pos_token, opts, None).await
}

/// Run the POS listener and expose the initialized handle to the admin listener when configured.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_managed(
    cw: CardWallet,
    listen: SocketAddr,
    relay: String,
    ops_url: Option<String>,
    ops_token: Option<String>,
    require_pos_token: bool,
    opts: ServeOptions,
    admin: Option<crate::admin::AdminState>,
) -> Result<()> {
    let dir = cw.store.path().parent().map(|p| p.to_owned()).unwrap_or_default();
    // Off loopback the API needs the POS token (docs/POS-LINK.md); `till pair` makes it.
    let pos_token = if require_pos_token {
        let (t, made) = crate::pos::ensure_token(&dir)?;
        if made {
            eprintln!("made a POS token in {}: pair phones with `till pair`", crate::pos::token_path(&dir).display());
        }
        Some(t)
    } else {
        crate::pos::read_token(&dir)?
    };
    if !listen.ip().is_loopback() && pos_token.is_none() {
        anyhow::bail!(
            "refusing to listen on {listen} without a POS token: run `card-sidecar till pair` first ({} is missing)",
            crate::pos::token_path(&dir).display()
        );
    }
    let auth = crate::pos::PosAuth {
        token: pos_token.map(Arc::from),
        pay_token: crate::pos::read_pay_token(&dir)?.map(Arc::from),
        everywhere: require_pos_token,
    };
    let listener = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("binding {listen}"))?;
    use futures::StreamExt as _;
    let (actors, actors_rx) = futures::channel::mpsc::unbounded::<futures::future::LocalBoxFuture<'static, ()>>();
    let run_actors = actors_rx.for_each_concurrent(None, |actor| actor);
    let links = Arc::new(Links::default());
    let mut tasks = WalletWorkers::default();
    let root = start_wallet(cw, &relay, ops_url, ops_token, &opts, &auth, links.clone(), admin.clone(), None, &mut tasks, &actors).await?;
    let portfolio = crate::portfolio::Portfolio::new(root.clone());
    let active = admin.as_ref().map(|s| s.attach(&root));
    let (joins, mut requests) = mpsc::channel(1);
    if let Some(s) = &admin {
        s.portfolio(&portfolio, joins.clone());
    }
    let slots = crate::portfolio::saved_wallets(&dir, &root.wallet.federation_id().to_string())?;
    for id in slots {
        portfolio.expect(&id);
        let joins = joins.clone();
        tasks.spawn(async move {
            let _ = joins.send(crate::portfolio::OpenWallet::restore(id)).await;
        });
    }
    let result = async {
        let stop_state = admin.clone();
        let stop = async move {
            match stop_state {
                Some(admin) => admin.stopping().await,
                None => crate::admin::shutdown().await,
            }
        };
        let app = portfolio.router();
        let server = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(stop);
        let server = std::future::IntoFuture::into_future(server);
        tokio::pin!(server);
        let manager = async {
            while let Some(req) = requests.recv().await {
                let crate::portfolio::OpenWallet { id, invite, answer } = req;
                let open = async {
                    if id == root.wallet.federation_id().to_string() || portfolio.get(&id).is_some() {
                        anyhow::bail!("This wallet is already connected.");
                    }
                    let path = dir.join("wallets").join(&id);
                    let primary = root.wallet.federation_id().to_string();
                    let wallet = if Wallet::joined(&path).await? {
                        Wallet::open(&path).await?
                    } else {
                        anyhow::ensure!(!crate::portfolio::committed(&dir, &primary, &id)?, "Restore this wallet from backup.");
                        let invite = invite.as_deref().context("wallet needs its original invite")?;
                        Wallet::join(&path, invite).await?
                    };
                    anyhow::ensure!(wallet.federation_id().to_string() == id, "The saved wallet belongs to a different federation.");
                    crate::portfolio::record_wallet(&dir, &primary, &id)?;
                    portfolio.expect(&id);
                    let state = admin.as_ref().map(|s| s.for_wallet(path.clone()));
                    let store = crate::state::StateStore::open(crate::wallet::state_path(&path))?;
                    let child = CardWallet::new(wallet, store, Box::new(NoCard));
                    let h = start_wallet(
                        child,
                        &relay,
                        None,
                        None,
                        &opts,
                        &auth,
                        links.clone(),
                        state.clone(),
                        Some(root.conn()),
                        &mut tasks,
                        &actors,
                    )
                    .await?;
                    if let Some(s) = &state {
                        tasks.spawn(crate::payout::sweeper(s.clone()));
                    }
                    portfolio.add(h, state);
                    Ok::<_, anyhow::Error>(())
                }
                .await;
                if open.is_err() {
                    tracing::warn!("Could not open additional federation wallet {id}.");
                    if answer.is_none() && portfolio.get(&id).is_none() {
                        // A restored federation can be offline when the till boots. Keep the wallet
                        // listed and retry its existing database without blocking other wallets.
                        let jobs = joins.clone();
                        let retry_id = id.clone();
                        tasks.spawn(async move {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            let _ = jobs.send(crate::portfolio::OpenWallet::restore(retry_id)).await;
                        });
                    }
                }
                if let Some(answer) = answer {
                    let reply = match open {
                        Ok(_) => Reply::ok(json!({"joined":true, "federation_id":id})),
                        Err(_) => Reply::fail(409, "wallet_unavailable", "Check the federation invite and connectivity, then try again."),
                    };
                    let _ = answer.send(reply);
                }
            }
        };
        tokio::pin!(manager);
        tokio::select! {
            result = &mut server => result.context("serving POS"),
            () = run_actors => Err(anyhow!("wallet actors stopped")),
            () = &mut manager => Err(anyhow!("wallet manager stopped")),
        }
    }
    .await;
    // Retain one SDK handle until all the tasks that use it have stopped. Its
    // destructor needs a working Tokio runtime and can deadlock during runtime teardown.
    let mut clients = Vec::new();
    for wallet in portfolio.handles() {
        clients.push(wallet.wallet.client.clone());
        if let Some(topups) = wallet.topups() {
            topups.stop_watchers().await;
        }
    }
    tasks.shutdown().await;
    drop((active, root, portfolio));
    for client in clients {
        match Arc::try_unwrap(client) {
            Ok(client) => client.shutdown().await,
            Err(client) => {
                // A detached operation can still hold the wallet after its HTTP request ends.
                // Its journal is resumed at boot. Stop the SDK while its runtime is available.
                client.executor().stop_executor();
                if let Err(error) = client.task_group().clone().shutdown_join_all(Some(std::time::Duration::from_secs(30))).await {
                    tracing::warn!(%error, "Fedimint client tasks did not finish during shutdown");
                }
            }
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn start_wallet(
    cw: CardWallet,
    relay: &str,
    ops_url: Option<String>,
    ops_token: Option<String>,
    opts: &ServeOptions,
    auth: &crate::pos::PosAuth,
    links: Arc<Links>,
    admin: Option<crate::admin::AdminState>,
    parent: Option<SharedConn>,
    supervisors: &mut WalletWorkers,
    actors: &futures::channel::mpsc::UnboundedSender<futures::future::LocalBoxFuture<'static, ()>>,
) -> Result<TillHandle> {
    let dir = cw.store.path().parent().context("wallet data directory")?.to_owned();
    let mut tasks = WalletWorkers::default();
    let sales = SalesStore::open(sales_path(&dir))?;
    let conn = if let Some(parent) = parent {
        let report = FederationReport::of(&cw.wallet).await;
        let child = Conn::new(OpsState::NotConnected { url: None }, None);
        let mut last = None;
        refresh_child(&parent, &child, &dir, &report, &mut last).await?;
        let (parent, updated, dir) = (parent.clone(), child.clone(), dir.clone());
        tasks.spawn(async move {
            loop {
                tokio::time::sleep(crate::claim::POLL_EVERY).await;
                if refresh_child(&parent, &updated, &dir, &report, &mut last).await.is_err() {
                    tracing::warn!("Additional wallet could not synchronize registry credentials.");
                }
            }
        });
        child
    } else {
        let claim = crate::claim::read_claim(&dir)?;
        let (cfg, poll) = match (ops_url.clone(), ops_token) {
            (Some(url), Some(token)) => (Some(OpsConfig { url, token }), false),
            (None, Some(_)) => anyhow::bail!("--ops-token needs --ops-url"),
            (_, None) => match crate::claim::read_ops(&dir)? {
                Some(cfg) => {
                    if let Some(u) = ops_url.as_deref()
                        && crate::claim::origin(u).ok() != crate::claim::origin(&cfg.url).ok()
                    {
                        eprintln!(
                            "note: using {} from {}, the registry that issued this till's token, not {u}",
                            cfg.url,
                            crate::claim::OPS_FILE
                        );
                    }
                    (Some(cfg), true)
                }
                // No registry yet: watch for a claim anyway, so `till claim` works against a till
                // that is already serving.
                None => (None, true),
            },
        };
        let report = if cfg.is_some() || poll { Some(crate::ops::FederationReport::of(&cw.wallet).await) } else { None };
        let conn = match cfg {
            Some(cfg) => {
                let o = Ops::new(&cfg, &dir)?;
                crate::ops::report_federation(&o.client, report.as_ref().expect("made above")).await;
                eprintln!("card state from ops at {}", cfg.url);
                Conn::new(OpsState::Connected { url: cfg.url.clone() }, Some(o))
            }
            None if ops_url.is_some() || claim.is_some() => {
                let state = OpsState::of_claim(claim.as_ref(), ops_url.clone(), crate::claim::now_ms());
                eprintln!("not connected to a registry yet ({}): card jobs are refused until a claim is approved", state.name());
                let c = Conn::new(state, None);
                c.lock().unwrap().default_url = ops_url.clone();
                c
            }
            None => Conn::new(OpsState::Local, None),
        };
        if poll {
            tasks.spawn(claim_poller(conn.clone(), dir.clone(), report, crate::claim::POLL_EVERY));
        }
        conn
    };
    let relay_for_jobs = relay.to_owned();
    let opener: CardOpener = Box::new(move || open_relay_card(&relay_for_jobs));
    let mut cw = cw;
    cw.card = Box::new(NoCard);
    // The card's clock: the newest block header, refreshed in the background.
    let headers = crate::clock::Headers::new(opts.esplora_url.clone(), &dir);
    if let Some(task) = headers.spawn(crate::clock::REFRESH_EVERY) {
        tasks.add(task);
    }
    cw.headers = Some(headers.clone());
    cw.spares = opts.spares;
    let wallet = cw.wallet.clone();
    let offline = crate::offline::Offline::open_with(&dir, opts.offline, opts.kits)?;
    {
        let h = opts.offline.fee_headroom;
        let v = wallet.consensus_version;
        if !wallet.surplus_allowed() {
            eprintln!("federation core consensus {v}: no surplus allowed, offline charges balance exactly (no fee margin)");
        } else if h.is_off() {
            eprintln!("federation core consensus {v}: fee margin on offline charges turned off");
        } else {
            eprintln!(
                "federation core consensus {v}: offline charges keep a fee margin for {} msat + {} ppm per input and output",
                h.base_msat, h.ppm
            );
        }
    }
    let (handle, actor) = new_with_conn(cw, relay.to_owned(), sales, opener, conn.clone()).await;
    let handle = handle.with_offline(offline.clone()).with_headers(headers);
    // The sender: while on ops, every so often, send what was taken offline (one job, never
    // while another is in flight).
    {
        let h = handle.clone();
        let conn = conn.clone();
        tasks.spawn(async move {
            loop {
                tokio::time::sleep(crate::offline::SEND_EVERY).await;
                let on_ops = conn.lock().unwrap().ops.is_some();
                let waiting = offline
                    .queue
                    .lock()
                    .unwrap()
                    .file
                    .charges
                    .iter()
                    .any(|c| matches!(c.state, crate::offline::ChargeState::Queued | crate::offline::ChargeState::Reported));
                if on_ops && waiting && !h.is_busy() {
                    let r = h.send_offline().await;
                    if r.status != 200 && r.body["error"] != "busy" {
                        tracing::warn!("offline sender: {}", r.body);
                    }
                }
            }
        })
    };
    let handle = if wallet.lightning().is_ok() || wallet.lightning_v2().is_ok() {
        let store = crate::topup::TopupStore::open(crate::topup::TopupStore::path_in(&dir))?;
        handle.with_topups(Topups::new(store, Arc::new(crate::topup::WalletLightning { wallet: wallet.clone() })))
    } else {
        handle
    };
    // Invoices paid with a card, when the wallet can pay invoices. The records are resolved even
    // with paying turned off, so a pay a restart left open is still settled.
    let handle = match crate::pay::Pays::for_wallet(&dir, &wallet, opts.pay).await? {
        Some(p) => {
            if opts.pay.enabled {
                eprintln!("paying invoices with a card: on (POST /v1/pay)");
            }
            handle.with_pays(p)
        }
        None => handle,
    };
    if handle.pays().is_some() {
        tasks.add(crate::pay::spawn_sweeper(handle.clone()));
    }
    // Phone eCash (`/pos/ecash/*`): receipts a restart or a silent phone left open are finished in
    // the background, so their sales are recorded.
    let handle = handle.with_ecash();
    if let Some(e) = handle.ecash() {
        tasks.add(crate::pos_ecash::spawn_resolver(e));
    }
    let mut handle = handle;
    handle.links = links;
    handle.pos_auth = auth.clone();
    handle.sweep_admin = admin;
    actors.unbounded_send(Box::pin(actor)).map_err(|_| anyhow!("wallet actors stopped"))?;
    // Transfer ownership of the real task handles so shutdown can await their cancellation.
    supervisors.0.append(&mut tasks.0);
    Ok(handle)
}

async fn refresh_child(
    parent: &SharedConn,
    child: &SharedConn,
    dir: &Path,
    report: &FederationReport,
    last: &mut Option<OpsConfig>,
) -> Result<()> {
    let (config, state) = {
        let g = parent.lock().unwrap();
        (g.ops.as_ref().map(|o| o.client.config()), g.state.clone())
    };
    if config != *last {
        let ops = config.as_ref().map(|cfg| Ops::new(cfg, dir)).transpose()?;
        if let Some(o) = &ops {
            crate::ops::report_federation(&o.client, report).await;
        }
        child.lock().unwrap().ops = ops;
        *last = config;
    }
    child.lock().unwrap().state = state;
    Ok(())
}

#[derive(Default)]
struct WalletWorkers(Vec<tokio::task::JoinHandle<()>>);

impl WalletWorkers {
    fn add(&mut self, task: tokio::task::JoinHandle<()>) {
        self.0.retain(|worker| !worker.is_finished());
        self.0.push(task);
    }

    fn spawn(&mut self, worker: impl std::future::Future<Output = ()> + Send + 'static) {
        self.add(tokio::spawn(worker));
    }

    async fn shutdown(&mut self) {
        for task in &self.0 {
            task.abort();
        }
        for task in self.0.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for WalletWorkers {
    fn drop(&mut self) {
        // Also covers workers started before a wallet failed to open.
        for task in &self.0 {
            task.abort();
        }
    }
}

//! A verified Fedi recipient for this wallet. The wallet creates one tagged eCash export;
//! the loopback companion retries the same encrypted transfer until Fedi confirms reissue.
use std::path::Path;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use futures::future::BoxFuture;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::engine::{Engine, now_ms};
use super::store::{MAX_INTERVAL_MINUTES, MAX_SAT, MIN_INTERVAL_MINUTES, PayoutFile, PayoutStore, State as PayoutState};
use super::{SWEEP_WAIT, locked};
use crate::admin::AdminState;
use crate::till::Reply;

const CONFIG: &str = "fedi-companion.json";
const PREFIX: &str = "!fedi:";

pub(super) fn owns(request: Option<&str>) -> bool {
    request.is_some_and(|id| id.starts_with(PREFIX))
}

fn fail(code: &str) -> Reply {
    match code {
        "recipient_changed" => Reply::fail(409, code, "The Fedi recipient or its verified device changed. Review the recipient again."),
        "receipt_invalid" => Reply::fail(502, code, "The companion did not confirm a matching Fedi transfer."),
        "wallet_changed" => Reply::fail(409, code, "The Fedi payout belongs to another federation wallet."),
        "transfer_pending" => Reply::fail(409, code, "A Fedi transfer is still awaiting confirmation."),
        "store" => Reply::fail(503, code, "Could not save the Fedi payout."),
        _ => Reply::fail(503, "fedi_unavailable", "The verified Fedi companion is unavailable for this wallet."),
    }
}

fn hex_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Recipient {
    pub recipient_id: String,
    pub room_id: String,
    pub recipient_fingerprint: String,
}

impl Recipient {
    fn valid(&self) -> bool {
        fn matrix_id(s: &str, prefix: char) -> bool {
            s.starts_with(prefix)
                && (4..=255).contains(&s.len())
                && (prefix == '!' || s[1..].split_once(':').is_some_and(|(user, server)| !user.is_empty() && !server.is_empty()))
                && !s.chars().any(|c| c.is_control() || c.is_whitespace())
        }
        matrix_id(&self.recipient_id, '@') && matrix_id(&self.room_id, '!') && hex_id(&self.recipient_fingerprint)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    Threshold,
    Interval,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    pub federation_id: String,
    pub recipient: Recipient,
    pub trigger: Trigger,
    pub threshold_sat: u64,
    pub interval_minutes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Transfer {
    request: String,
    federation_id: String,
    recipient: Recipient,
    amount_sat: u64,
    delivered: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Sweeps {
    #[serde(default)]
    pub revision: u64,
    pub schedule: Option<Schedule>,
    pub next_at_ms: u64,
    pub pending: Option<Transfer>,
    /// Persist only stable local status codes. Companion messages may carry private data.
    pub problem: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub federation_id: String,
    pub recipient: Recipient,
    pub sender_operation_id: String,
    pub receiver_operation_id: String,
}

#[derive(Deserialize)]
struct Config {
    endpoint: String,
    bearer_token: String,
}

pub(super) struct Companion {
    client: Client,
    base: Url,
    bearer: String,
}

impl Companion {
    fn open(dir: &Path) -> Result<Self, Reply> {
        let path = dir.join(CONFIG);
        let f = std::fs::File::open(&path).map_err(|_| fail("unavailable"))?;
        let meta = f.metadata().map_err(|_| fail("unavailable"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(fail("unavailable"));
            }
        }
        if !meta.is_file() || meta.len() > 16_384 {
            return Err(fail("unavailable"));
        }
        let cfg: Config = serde_json::from_reader(f).map_err(|_| fail("unavailable"))?;
        let base = Url::parse(&cfg.endpoint).map_err(|_| fail("unavailable"))?;
        let local =
            base.host_str().and_then(|h| h.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok()).is_some_and(|ip| ip.is_loopback());
        if !local
            || base.scheme() != "http"
            || base.port().is_none()
            || base.path() != "/"
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || !(16..=4096).contains(&cfg.bearer_token.len())
            || !cfg.bearer_token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(fail("unavailable"));
        }
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build()
            .map_err(|_| fail("unavailable"))?;
        Ok(Self { client, base, bearer: cfg.bearer_token })
    }

    async fn call(&self, path: &str, payload: Option<Value>) -> Result<Value, Reply> {
        let url = self.base.join(path).map_err(|_| fail("unavailable"))?;
        let req = match payload {
            Some(body) => self.client.put(url).json(&body),
            None => self.client.get(url),
        };
        let mut r = req.bearer_auth(&self.bearer).send().await.map_err(|_| fail("unavailable"))?;
        if r.status().as_u16() == 409 {
            return Err(fail("recipient_changed"));
        }
        if !r.status().is_success() {
            return Err(fail("unavailable"));
        }
        let mut bytes = Vec::new();
        while let Some(part) = r.chunk().await.map_err(|_| fail("unavailable"))? {
            if bytes.len() + part.len() > 8192 {
                return Err(fail("receipt_invalid"));
            }
            bytes.extend_from_slice(&part);
        }
        serde_json::from_slice(&bytes).map_err(|_| fail("receipt_invalid"))
    }
}

pub(super) trait Delivery: Send + Sync {
    fn recipient(&self) -> BoxFuture<'_, Result<Recipient, Reply>>;
    fn send<'a>(&'a self, id: &'a str, transfer: &'a Transfer, sender: &'a str, notes: &'a str) -> BoxFuture<'a, Result<Value, Reply>>;
}

impl Delivery for Companion {
    fn recipient(&self) -> BoxFuture<'_, Result<Recipient, Reply>> {
        Box::pin(async move {
            let v = self.call("/v1/recipient", None).await?;
            if v["verified"] != true {
                return Err(fail("recipient_changed"));
            }
            let recipient: Recipient = serde_json::from_value(v).map_err(|_| fail("receipt_invalid"))?;
            if !recipient.valid() {
                return Err(fail("receipt_invalid"));
            }
            Ok(recipient)
        })
    }
    fn send<'a>(&'a self, id: &'a str, t: &'a Transfer, sender: &'a str, notes: &'a str) -> BoxFuture<'a, Result<Value, Reply>> {
        Box::pin(async move {
            let body = json!({"recipient_id":t.recipient.recipient_id,"room_id":t.recipient.room_id,"recipient_fingerprint":t.recipient.recipient_fingerprint,"federation_id":t.federation_id,"amount_msat":t.amount_sat*1000,"sender_operation_id":sender,"ecash":notes});
            self.call(&format!("/v1/transfers/{id}"), Some(body)).await
        })
    }
}

fn state(file: &PayoutFile) -> Value {
    json!({"revision":file.fedi.revision,"schedule":file.fedi.schedule,"next_at_ms":file.fedi.next_at_ms,"problem":file.fedi.problem,"pending":file.fedi.pending.as_ref().map(|p|json!({"recipient":p.recipient,"federation_id":p.federation_id,"amount_sat":p.amount_sat,"state":if p.delivered{"delivered"}else{"pending"}}))})
}

pub(super) fn view(file: &PayoutFile, dir: &Path) -> Option<Value> {
    (dir.join(CONFIG).is_file() || file.fedi.schedule.is_some() || file.fedi.pending.is_some() || file.fedi.problem.is_some())
        .then(|| state(file))
}

pub(super) async fn candidate(State(s): State<AdminState>) -> Reply {
    locked(s, |s, b| async move {
        let c = match Companion::open(s.dir()) {
            Ok(c) => c,
            Err(r) => return r,
        };
        let st = match PayoutStore::open(s.dir()) {
            Ok(st) => st,
            Err(_) => return fail("store"),
        };
        match c.recipient().await {
            Ok(r) => Reply::ok(
                json!({"ok":true,"federation_id":b.wallet.federation_id().to_string(),"recipient":r,"revision":st.file().fedi.revision}),
            ),
            Err(r) => r,
        }
    })
    .await
}

#[derive(Deserialize)]
pub(super) struct Review {
    revision: u64,
    #[serde(flatten)]
    schedule: Schedule,
}

pub(super) async fn enable(State(s): State<AdminState>, Json(req): Json<Review>) -> Reply {
    locked(s, move |s, b| async move {
        let c = match Companion::open(s.dir()) {
            Ok(c) => c,
            Err(r) => return r,
        };
        let mut store = match PayoutStore::open(s.dir()) {
            Ok(st) => st,
            Err(_) => return fail("store"),
        };
        match confirm(&mut store, &c, &b.wallet.federation_id().to_string(), req.schedule, req.revision, now_ms()).await {
            Ok(()) => Reply::ok(state(store.file())),
            Err(r) => r,
        }
    })
    .await
}

pub(super) async fn confirm(
    st: &mut PayoutStore,
    c: &dyn Delivery,
    federation: &str,
    sched: Schedule,
    revision: u64,
    now: u64,
) -> Result<(), Reply> {
    if sched.federation_id != federation || !hex_id(federation) {
        return Err(fail("wallet_changed"));
    }
    if !(1..=MAX_SAT).contains(&sched.threshold_sat) || !(MIN_INTERVAL_MINUTES..=MAX_INTERVAL_MINUTES).contains(&sched.interval_minutes) {
        return Err(Reply::fail(400, "invalid_schedule", "Choose a positive threshold and an interval of 15 minutes to 7 days."));
    }
    if !sched.recipient.valid() || c.recipient().await? != sched.recipient {
        return Err(fail("recipient_changed"));
    }
    if st.file().fedi.schedule.as_ref() == Some(&sched) {
        return Ok(());
    }
    if revision != st.file().fedi.revision {
        return Err(Reply::fail(409, "schedule_changed", "The schedule changed. Review it again."));
    }
    if st.file().fedi.pending.is_some() {
        return Err(fail("transfer_pending"));
    }
    if st.file().settings.mode.auto() && st.file().destination.is_some() {
        return Err(Reply::fail(409, "lightning_sweep_enabled", "Turn off automatic Lightning payouts before enabling Fedi payouts."));
    }
    let next = if sched.trigger == Trigger::Interval { now.saturating_add(sched.interval_minutes * 60_000) } else { now };
    st.commit(|f| {
        f.fedi.revision = f.fedi.revision.saturating_add(1);
        f.fedi.schedule = Some(sched);
        f.fedi.next_at_ms = next;
        f.fedi.problem = None;
    })
    .map_err(|_| fail("store"))
}

pub(super) async fn disable(State(s): State<AdminState>) -> Reply {
    locked(s, |s, _| async move {
        let mut st = match PayoutStore::open(s.dir()) {
            Ok(st) => st,
            Err(_) => return fail("store"),
        };
        match st.commit(|f| {
            f.fedi.revision = f.fedi.revision.saturating_add(1);
            f.fedi.schedule = None;
            if f.fedi.pending.as_ref().is_some_and(|p| !f.records.iter().any(|r| r.request_id.as_deref() == Some(&p.request))) {
                f.fedi.pending = None;
            }
            if f.fedi.pending.is_none() {
                f.fedi.problem = None;
            }
        }) {
            Ok(()) => Reply::ok(state(st.file())),
            Err(_) => fail("store"),
        }
    })
    .await
}

/// A worker pass runs under the wallet's existing payout lock. Save the request before export and
/// reuse the payout record after export. Only the companion's authenticated reissue receipt retires it.
pub(super) async fn tick(e: &Engine<'_>, federation: &str, now: u64, companion: &dyn Delivery) -> Result<(), Reply> {
    let mut st = e.store()?;
    let pending = match st.file().fedi.pending.clone() {
        Some(p) => {
            if p.federation_id != federation {
                return Err(fail("wallet_changed"));
            }
            if companion.recipient().await? != p.recipient {
                return Err(fail("recipient_changed"));
            }
            p
        }
        None => {
            let Some(schedule) = st.file().fedi.schedule.clone() else { return Ok(()) };
            if schedule.federation_id != federation {
                return Err(fail("wallet_changed"));
            }
            if st.file().halted.is_some() || now < st.file().fedi.next_at_ms || st.open_records().next().is_some() {
                return Ok(());
            }
            let funds = e.funds(&st).await?;
            let bound = super::fees::mint_fee_bound(&funds.schedules, funds.balance_msat, 0);
            let step = super::engine::ecash_step_sat(e.backend.min_note_msat());
            let after_fee = |fee| funds.spendable_msat.saturating_sub(fee) / 1000 / step * step;
            let candidate = after_fee(bound);
            if candidate == 0 || (schedule.trigger == Trigger::Threshold && candidate < schedule.threshold_sat) {
                return Ok(());
            }
            let quoted = e
                .backend
                .export_fee_quote(candidate * 1000)
                .await
                .map_err(|_| Reply::fail(503, "fee_unknown", "The mint could not quote the export fee."))?;
            let amount_sat = after_fee(bound.max(quoted));
            if amount_sat == 0 || (schedule.trigger == Trigger::Threshold && amount_sat < schedule.threshold_sat) {
                return Ok(());
            }

            if companion.recipient().await? != schedule.recipient {
                return Err(fail("recipient_changed"));
            }
            let p = Transfer {
                request: format!("{PREFIX}{}", hex::encode(rand::random::<[u8; 16]>())),
                federation_id: federation.into(),
                recipient: schedule.recipient,
                amount_sat,
                delivered: false,
            };
            st.commit(|f| {
                f.fedi.pending = Some(p.clone());
                f.fedi.problem = None;
            })
            .map_err(|_| fail("store"))?;
            p
        }
    };
    let rec = e.ecash(pending.request.clone(), pending.amount_sat, SWEEP_WAIT).await?;
    if rec.state == PayoutState::Exporting {
        return Ok(());
    }
    let journal = e.store()?;
    let rec = journal
        .get(&rec.id)
        .filter(|r| r.state == PayoutState::Exported && r.request_id.as_deref() == Some(&pending.request))
        .ok_or_else(|| fail("store"))?;
    let sender = rec.operation_id.as_deref().filter(|s| hex_id(s)).ok_or_else(|| fail("receipt_invalid"))?;
    let notes = rec.notes.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| fail("receipt_invalid"))?;
    if pending.amount_sat.checked_mul(1000) != Some(rec.amount_msat) {
        return Err(fail("receipt_invalid"));
    }
    let response = companion.send(&rec.id, &pending, sender, notes).await?;
    // ecash may have modified the file. Always reopen before acknowledging the transfer.
    let mut st = e.store()?;
    match response["state"].as_str() {
        Some("pending" | "delivered") => {
            let delivered = response["state"] == "delivered";
            if (delivered && !pending.delivered) || st.file().fedi.problem.is_some() {
                st.commit(|f| {
                    if let Some(p) = &mut f.fedi.pending {
                        p.delivered |= delivered;
                    }
                    f.fedi.problem = None;
                })
                .map_err(|_| fail("store"))?;
            }
        }
        Some("received") => {
            let operation = response["receiver_operation_id"].as_str().filter(|s| hex_id(s)).ok_or_else(|| fail("receipt_invalid"))?;
            let idx = st
                .file()
                .records
                .iter()
                .position(|r| r.id == rec.id && r.request_id.as_deref() == Some(&pending.request))
                .ok_or_else(|| fail("store"))?;
            st.commit(|f| {
                let r = &mut f.records[idx];
                r.fedi_receipt = Some(Receipt {
                    federation_id: pending.federation_id,
                    recipient: pending.recipient,
                    sender_operation_id: sender.to_owned(),
                    receiver_operation_id: operation.to_owned(),
                });
                r.delivered_at_ms = Some(now);
                r.updated_at_ms = now;
                f.fedi.pending = None;
                f.fedi.problem = None;
                f.fedi.next_at_ms = match f.fedi.schedule.as_ref() {
                    Some(s) if s.trigger == Trigger::Interval => now.saturating_add(s.interval_minutes * 60_000),
                    _ => now,
                };
            })
            .map_err(|_| fail("store"))?;
        }
        _ => return Err(fail("receipt_invalid")),
    }
    Ok(())
}

pub(super) async fn worker(e: &Engine<'_>, federation: &str) {
    let Ok(st) = e.store() else { return };
    if st.file().fedi.schedule.is_none() && st.file().fedi.pending.is_none() {
        return;
    }
    let outcome = match Companion::open(e.dir) {
        Ok(c) => tick(e, federation, now_ms(), &c).await,
        Err(r) => Err(r),
    };
    if let Err(r) = outcome
        && let Ok(mut st) = e.store()
    {
        let problem = r.body["error"].as_str().unwrap_or("unavailable");
        if st.file().fedi.problem.as_deref() != Some(problem) {
            let _ = st.commit(|f| f.fedi.problem = Some(problem.into()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Path as ApiPath;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, put};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn companion_uses_private_loopback_and_retries_the_identical_transfer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let count = Arc::new(AtomicUsize::new(0));
        let sends = count.clone();
        let http=axum::Router::new().route("/v1/recipient",get(|h:HeaderMap|async move{
            assert_eq!(h["authorization"],"Bearer local-transport-fixture");
            Json(json!({"verified":true,"recipient_id":"@recipient:local.test","room_id":"!room:local.test","recipient_fingerprint":"aa".repeat(32)}))
        })).route("/v1/transfers/{id}",put(move |ApiPath(id):ApiPath<String>,h:HeaderMap,Json(body):Json<Value>|async move{
            assert_eq!(h["authorization"],"Bearer local-transport-fixture");assert_eq!(id,"po_deadbeefdeadbeef");
            assert_eq!(body,json!({"recipient_id":"@recipient:local.test","room_id":"!room:local.test","recipient_fingerprint":"aa".repeat(32),"federation_id":"bc".repeat(32),"amount_msat":8000,"sender_operation_id":"af".repeat(32),"ecash":"test-only-notes"}));
            let attempt=sends.fetch_add(1,Ordering::SeqCst);
            if attempt==0 { (StatusCode::SERVICE_UNAVAILABLE,Json(json!({"internal":"private fixture"}))) } else { (StatusCode::OK,Json(json!({"state":"received","receiver_operation_id":"bb".repeat(32)}))) }
        }));
        let task = tokio::spawn(async move { axum::serve(listener, http).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONFIG);
        let config =
            |ep: &str| crate::state::write_private_json(&path, &json!({"endpoint":ep,"bearer_token":"local-transport-fixture"})).unwrap();
        for invalid in [
            "https://127.0.0.1:88",
            "http://example.test:99",
            "http://127.0.0.1:88/private",
            "http://a:b@127.0.0.1:88",
            "http://127.0.0.1:88/?a=1",
        ] {
            config(invalid);
            assert!(Companion::open(dir.path()).is_err());
        }
        config(&endpoint);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(Companion::open(dir.path()).is_err());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let c = Companion::open(dir.path()).unwrap();
        let recipient = c.recipient().await.unwrap();
        let pending =
            Transfer { request: "!fedi:fixture".into(), federation_id: "bc".repeat(32), recipient, amount_sat: 8, delivered: false };
        let first = c.send("po_deadbeefdeadbeef", &pending, &"af".repeat(32), "test-only-notes").await.unwrap_err();
        assert_eq!(first.status, 503);
        assert!(!first.body.to_string().contains("private fixture"));
        let again = c.send("po_deadbeefdeadbeef", &pending, &"af".repeat(32), "test-only-notes").await.unwrap();
        assert_eq!(again["receiver_operation_id"], "bb".repeat(32));
        assert_eq!(count.load(Ordering::SeqCst), 2);
        task.abort();
    }

    #[test]
    fn review_round_trips_with_the_checked_schedule_revision() {
        let r:Review=serde_json::from_value(json!({"federation_id":"dc".repeat(32),"revision":4,"recipient":{"recipient_id":"@merchant:test","room_id":"!room:test","recipient_fingerprint":"cd".repeat(32)},"trigger":"interval","threshold_sat":1000,"interval_minutes":15})).unwrap();
        assert_eq!(r.revision, 4);
        assert_eq!(r.schedule.trigger, Trigger::Interval);
    }
}

//! One paired till with independently accounted federation wallets. Directory names are full
//! federation IDs. Four-byte card or federation prefixes are never used to select a wallet.
use crate::{
    admin::AdminState,
    till::{self, Reply, TillHandle},
};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method},
    middleware,
    response::{IntoResponse, Response},
};
use fedimint_core::bitcoin::hashes::{Hash as _, sha256};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex, RwLock},
};
use tokio::sync::oneshot;
use tower::ServiceExt as _;

pub const HEADER: &str = "x-fedimint-wallet";

pub(crate) struct OpenWallet {
    pub id: String,
    pub invite: Option<String>,
    pub answer: Option<oneshot::Sender<Reply>>,
}
impl OpenWallet {
    pub fn restore(id: String) -> Self {
        Self { id, invite: None, answer: None }
    }
}

pub(crate) fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) const CATALOG: &str = "federation-wallets.json";

#[derive(Serialize, Deserialize)]
struct Catalog {
    version: u8,
    primary: String,
    additional: std::collections::BTreeSet<String>,
}
impl Catalog {
    fn read(root: &Path, primary: &str) -> Result<Self> {
        match std::fs::read(root.join(CATALOG)) {
            Ok(bytes) => {
                let c: Self = serde_json::from_slice(&bytes)?;
                ensure!(c.version == 1 && c.primary == primary, "wallet catalog differs from primary wallet");
                ensure!(c.additional.iter().all(|id| valid_id(id) && id != primary), "invalid wallet catalog");
                Ok(c)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(Self { version: 1, primary: primary.into(), additional: Default::default() })
            }
            Err(e) => Err(e.into()),
        }
    }
}

pub(crate) fn record_wallet(root: &Path, primary: &str, id: &str) -> Result<()> {
    ensure!(valid_id(id) && id != primary, "invalid additional federation");
    let mut catalog = Catalog::read(root, primary)?;
    if catalog.additional.insert(id.to_owned()) {
        crate::state::write_private_json(&root.join(CATALOG), &catalog)?;
    }
    Ok(())
}
pub(crate) fn committed(root: &Path, primary: &str, id: &str) -> Result<bool> {
    Ok(Catalog::read(root, primary)?.additional.contains(id))
}

pub(crate) fn saved_wallets(root: &Path, primary: &str) -> Result<Vec<String>> {
    let mut ids = Catalog::read(root, primary)?.additional;
    let path = root.join("wallets");
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ids.into_iter().collect()),
        entry => ensure!(entry?.is_dir(), "wallets must be a directory"),
    }
    for entry in path.read_dir()? {
        let entry = entry?;
        let id = entry.file_name().into_string().map_err(|_| anyhow::anyhow!("invalid wallet directory name"))?;
        ensure!(valid_id(&id) && id != primary && entry.file_type()?.is_dir(), "unexpected entry in wallets directory");
        ids.insert(id);
    }
    Ok(ids.into_iter().collect())
}

pub struct Portfolio {
    root: TillHandle,
    wallets: RwLock<BTreeMap<String, Option<Arc<TillHandle>>>>,
    refs: Mutex<()>,
    card_job: Arc<tokio::sync::Mutex<()>>,
}

impl Portfolio {
    pub fn new(root: TillHandle) -> Arc<Self> {
        let id = root.wallet().federation_id().to_string();
        let wallets = RwLock::new([(id, Some(Arc::new(root.clone())))].into());
        Arc::new(Self { root, wallets, refs: Mutex::new(()), card_job: Default::default() })
    }
    pub(crate) fn expect(&self, id: &str) {
        self.wallets.write().unwrap().entry(id.to_owned()).or_insert(None);
    }
    pub(crate) fn add(&self, h: TillHandle, admin: Option<AdminState>) {
        let id = h.wallet().federation_id().to_string();
        let active = admin.map_or_else(|| Arc::new(h.clone()), |s| s.attach(&h));
        self.wallets.write().unwrap().insert(id, Some(active));
    }
    pub(crate) fn get(&self, id: &str) -> Option<Arc<TillHandle>> {
        self.wallets.read().unwrap().get(id).cloned().flatten()
    }
    pub(crate) fn multi(&self) -> bool {
        self.wallets.read().unwrap().len() > 1
    }
    pub(crate) fn selected(&self, id: &str) -> Result<Arc<TillHandle>, Reply> {
        match self.wallets.read().unwrap().get(id) {
            Some(Some(h)) => Ok(h.clone()),
            Some(None) => Err(Reply::fail(503, "wallet_unavailable", "This federation wallet is temporarily unavailable.")),
            None => Err(Reply::fail(409, "wrong_federation", "Different federation or mint")),
        }
    }
    pub(crate) fn list(&self) -> Value {
        let root = self.root.wallet().federation_id().to_string();
        let wallets: Vec<_> = self
            .wallets
            .read()
            .unwrap()
            .iter()
            .map(|(id, h)| {
                json!({
                    "federation_id":id, "primary":id == &root, "available":h.is_some(),
                    "name":h.as_ref().and_then(|h|h.name()), "mint_version":h.as_ref().map(|h|h.wallet().mint_version)
                })
            })
            .collect();
        json!({"wallets":wallets, "primary":root})
    }
    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .fallback(dispatch)
            .with_state(self.clone())
            .layer(middleware::from_fn_with_state(self.root.pos_auth().clone(), crate::pos::auth))
    }
    pub(crate) fn handles(&self) -> Vec<Arc<TillHandle>> {
        self.wallets.read().unwrap().values().flatten().cloned().collect()
    }
    fn route_ref(&self, group: &str, reference: &str, selected: Option<&str>) -> Result<Option<String>, Reply> {
        let path =
            self.root.directory().join("wallet-references").join(group).join(format!("{}.json", sha256::Hash::hash(reference.as_bytes())));
        let _guard = self.refs.lock().unwrap();
        let prior = match std::fs::read(&path) {
            Ok(bytes) => Some(serde_json::from_slice::<String>(&bytes).map_err(|_| ledger_failure())?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(ledger_failure()),
        };
        // Offline reconciliation and entries created before adding a second wallet can
        // predate the reference index. Never admit that reference to a different wallet.
        let prior = match prior {
            Some(id) => Some(id),
            None => {
                let mut found = None;
                for h in self.handles() {
                    if h.has_record(group, reference)? {
                        if found.is_some() {
                            return Err(required());
                        }
                        found = Some(h.wallet().federation_id().to_string());
                    }
                }
                found
            }
        };
        if let Some(id) = prior {
            if selected.is_some_and(|s| s != id) {
                return Err(Reply::fail(409, "wallet_conflict", "This payment reference belongs to another wallet."));
            }
            return Ok(Some(id));
        }
        if let Some(id) = selected {
            let dir = path.parent().unwrap();
            crate::state::create_private_dir(dir)
                .and_then(|_| crate::state::write_private_json(&path, &id))
                .map_err(|_| ledger_failure())?;
        }
        Ok(selected.map(str::to_owned))
    }
    async fn card_wallet(&self, headers: &HeaderMap, short: Option<&str>) -> Result<Arc<TillHandle>, Reply> {
        let conn = self.root.conn();
        let registry = conn
            .lock()
            .unwrap()
            .ops
            .as_ref()
            .map(|o| o.client.clone())
            .ok_or_else(|| Reply::fail(503, "ops_not_connected", "Connect the paired till to the card registry."))?;
        let id = match short {
            Some(id) if id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit()) => id.to_ascii_lowercase(),
            Some(_) => return Err(Reply::fail(400, "bad_request", "Invalid card ID.")),
            None => {
                let link = till::link_of(&self.root, headers)?;
                let relay = self.root.relay_address().to_owned();
                tokio::task::spawn_blocking(move || {
                    let mut c = match &link {
                        Some(l) => till::open_link_card(l),
                        None => till::open_relay_card(&relay),
                    }?;
                    Ok::<_, anyhow::Error>(crate::ops::short_id_of(&c.get_pub(0)?))
                })
                .await
                .map_err(|_| Reply::fail(502, "card_error", "The card reader stopped."))?
                .map_err(|e| till::error_reply(&e))?
            }
        };
        let record = registry.state(&id).await.map_err(|e| till::error_reply(&e.into()))?;
        let id = record
            .federation_id
            .as_deref()
            .ok_or_else(|| Reply::fail(409, "wallet_required", "The registry must identify the card’s federation."))?;
        let h = self.selected(id)?;
        if record.mint_version != h.wallet().mint_version {
            return Err(wrong());
        }
        Ok(h)
    }
}

fn wrong() -> Reply {
    Reply::fail(409, "wrong_federation", "Different federation or mint")
}
fn ledger_failure() -> Reply {
    Reply::fail(503, "wallet_records", "The wallet payment record could not be checked.")
}
pub(crate) fn required() -> Reply {
    Reply::fail(409, "wallet_required", "Select the federation wallet for this operation.")
}

pub(crate) fn hint(headers: &HeaderMap) -> Result<Option<&str>, Reply> {
    let mut values = headers.get_all(HEADER).iter();
    match values.next() {
        None => Ok(None),
        Some(value) => value
            .to_str()
            .ok()
            .filter(|id| valid_id(id) && values.next().is_none())
            .map(Some)
            .ok_or_else(|| Reply::fail(400, "invalid_wallet", "Use the wallet’s full federation ID.")),
    }
}

pub(crate) fn card_guard(p: &Portfolio, req: &Request) -> Result<Option<tokio::sync::OwnedMutexGuard<()>>, Reply> {
    let path = req.uri().path();
    let handles_card = matches!(
        path,
        "/v1/charge"
            | "/v1/charge/quote"
            | "/v1/charge/confirm"
            | "/v1/card/balance"
            | "/v1/card/first-pin"
            | "/v1/card/change-pin"
            | "/v1/cards/issue"
            | "/v1/cards/precheck"
            | "/v1/cards/keySetup"
            | "/v1/pay"
    ) || path.ends_with("/load")
        || path.ends_with("/refund");
    if !handles_card || req.method() != Method::POST {
        return Ok(None);
    }
    let lock = match till::link_of(&p.root, req.headers())? {
        Some(link) => link.jobs,
        None => p.card_job.clone(),
    };
    lock.try_lock_owned().map(Some).map_err(|_| Reply::fail(409, "busy", "The card reader is in use."))
}

async fn dispatch(State(p): State<Arc<Portfolio>>, req: Request) -> Response {
    let response = match card_guard(&p, &req) {
        Ok(Some(guard)) => {
            // Keep the physical link locked through completion even if the caller disconnects.
            tokio::spawn(async move {
                let _guard = guard;
                dispatch_inner(&p, req).await
            })
            .await
            .unwrap_or_else(|_| Err(Reply::fail(503, "undecided", "Check the original request before retrying.")))
        }
        Ok(None) => dispatch_inner(&p, req).await,
        Err(reply) => Err(reply),
    };
    match response {
        Ok(response) => response,
        Err(reply) => reply.into_response(),
    }
}
async fn dispatch_inner(p: &Portfolio, req: Request) -> Result<Response, Reply> {
    let path = req.uri().path().to_owned();
    if path.starts_with("/pos/ecash/")
        && let Some(reply) = crate::pos_ecash::pos_bearer(&p.root, req.headers())
    {
        return Err(reply);
    }
    let explicit = hint(req.headers())?.map(str::to_owned);
    let initial = match &explicit {
        Some(id) => p.selected(id)?,
        None => Arc::new(p.root.clone()),
    };
    if path == "/v1/wallets" && req.method() == Method::GET {
        return Ok(Json(p.list()).into_response());
    }
    let pay_scoped = req.extensions().get::<crate::pos::PayScope>().is_some();
    if pay_scoped && req.method() == Method::POST && !req.headers().contains_key(till::LINK_HEADER) {
        return Err(crate::pay::card_link_required());
    }
    if (!p.multi()
        && !matches!(
            path.as_str(),
            "/pos/ecash/receive"
                | "/v1/charge"
                | "/v1/charge/quote"
                | "/v1/charge/confirm"
                | "/v1/pay"
                | "/v1/topup"
                | "/v1/topup/fee-inclusive"
        ))
        || matches!(path.as_str(), "/v1/card/link" | "/v1/health" | "/v1/status" | "/v1/offline/kit")
    {
        return forward(initial, req).await;
    }
    if path == "/v1/sales" && explicit.is_none() && req.method() == Method::GET {
        let mut rows = vec![];
        let mut total_price = 0u64;
        let mut total_received = 0u64;
        let mut total_credit = Some(0u64);
        let overflow = || Reply::fail(500, "sales_total_overflow", "The portfolio sales totals exceed the supported amount range.");
        for h in p.handles() {
            let reply = till::sales_list(State((*h).clone())).await;
            if reply.status != 200 {
                return Err(reply);
            }
            let list = reply.body;
            rows.extend(list["sales"].as_array().into_iter().flatten().cloned());
            total_price = total_price.checked_add(list["total_price_msat"].as_u64().ok_or_else(overflow)?).ok_or_else(overflow)?;
            total_received = total_received.checked_add(list["total_received_msat"].as_u64().ok_or_else(overflow)?).ok_or_else(overflow)?;
            total_credit = match (total_credit, list["total_wallet_credit_msat"].as_u64()) {
                (Some(a), Some(b)) => Some(a.checked_add(b).ok_or_else(overflow)?),
                _ => None,
            };
        }
        rows.sort_by_key(|v| v["ts_unix_ms"].as_u64().unwrap_or(0));
        return Ok(Json(json!({"count":rows.len(),"sales":rows,"total_price_msat":total_price,"total_received_msat":total_received,"total_wallet_credit_msat":total_credit,"wallets":p.list()["wallets"]})).into_response());
    }
    let body_route = matches!(
        path.as_str(),
        "/v1/card/balance"
            | "/v1/charge"
            | "/v1/charge/quote"
            | "/v1/charge/confirm"
            | "/v1/topup"
            | "/v1/topup/fee-inclusive"
            | "/pos/ecash/receive"
            | "/v1/card/first-pin"
            | "/v1/card/change-pin"
            | "/v1/pay"
    );
    if !body_route || req.method() != Method::POST {
        if path == "/v1/offline/charges" && req.method() == Method::POST {
            // This batch may contain charges from more than one kit even when the POS
            // currently shows only one wallet. Use the proofs on each signed charge.
            return route_offline(p, req).await;
        }
        if let Some(id) = explicit {
            return forward(p.selected(&id)?, req).await;
        }
        if matches!(path.as_str(), "/v1/flash-sweeps" | "/v1/register-sweeps") {
            let flash = path == "/v1/flash-sweeps";
            let header = if flash { "x-flash-sweep" } else { crate::payout::register::SECRET_HEADER };
            if let Some(secret) = req.headers().get(header).and_then(|v| v.to_str().ok()).filter(|s| s.len() == 64) {
                let digest = sha256::Hash::hash(secret.as_bytes()).to_string();
                let mut matching = None;
                for h in p.handles() {
                    let st = crate::payout::store::PayoutStore::open(h.directory()).map_err(|_| ledger_failure())?;
                    let stored = if flash {
                        st.file().flash_grant.as_ref().map(|g| &g.token_hash)
                    } else {
                        st.file().register_grant.as_ref().map(|g| &g.token_hash)
                    };
                    if stored.is_some_and(|value| crate::pos::token_eq(value.as_bytes(), digest.as_bytes())) {
                        if matching.is_some() {
                            return Err(required());
                        }
                        matching = Some(h);
                    }
                }
                if let Some(h) = matching {
                    return forward(h, req).await;
                }
            }
            return Err(Reply::fail(403, "sweep_binding", "Use the wallet’s merchant-issued sweep pairing."));
        }
        if path == "/v1/topups/waiting" {
            let query =
                axum::extract::Query::<std::collections::HashMap<String, String>>::try_from_uri(req.uri()).map_err(|_| required())?;
            let id = query.get("short_id").ok_or_else(required)?;
            let h = p.card_wallet(req.headers(), Some(id)).await?;
            return forward(h, req).await;
        }
        if let Some(path) = path.strip_prefix("/v1/topup/") {
            let id = path.strip_suffix("/load").unwrap_or(path);
            let mut matches = p.handles().into_iter().filter(|h| h.topups().is_some_and(|t| t.get(id).is_some()));
            let h = matches.next().ok_or_else(|| Reply::fail(404, "unknown_topup", "No top-up with that ID."))?;
            if matches.next().is_some() {
                return Err(required());
            }
            return forward(h, req).await;
        }
        if let Some(suffix) = path.strip_prefix("/v1/pay/") {
            let id = suffix.strip_suffix("/refund").unwrap_or(suffix).parse::<u64>().map_err(|_| crate::pay::unknown_pay())?;
            let origin = crate::pay::origin_hash(req.headers())?;
            let legacy_read = !pay_scoped && req.method() == Method::GET;
            let mut matches = p.handles().into_iter().filter(|h| {
                h.pays().and_then(|v| v.get(id)).is_some_and(|r| match &origin {
                    None => legacy_read,
                    Some(hash) => r.origin_hash.as_deref().is_some_and(|expected| crate::pay::same_origin(expected, Some(hash))),
                })
            });
            let h = matches.next().ok_or_else(crate::pay::unknown_pay)?;
            if matches.next().is_some() {
                return Err(required());
            }
            return forward(h, req).await;
        }
        if let Some(reference) = path.strip_prefix("/pos/ecash/status/") {
            // Client references may contain escaped slashes or spaces. Decode once, as the
            // selected wallet's Axum path extractor does, before looking up the durable binding.
            let reference = percent_encoding::percent_decode_str(reference)
                .decode_utf8()
                .map_err(|_| Reply::fail(400, "bad_request", "Invalid receipt reference."))?;
            if let Some(id) = p.route_ref("sale", &reference, None)? {
                return forward(p.selected(&id)?, req).await;
            }
            return Err(Reply::fail(404, "unknown_receipt", "No phone eCash receipt for this reference."));
        }
        return Err(required());
    }
    let (parts, body) = req.into_parts();
    let bytes = to_bytes(body, crate::pos_ecash::MAX_BODY).await.map_err(|_| Reply::fail(413, "too_large", "Request too large."))?;
    let data: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).map_err(|_| Reply::fail(400, "bad_request", "Invalid payment request."))?
    };
    let group = match path.as_str() {
        "/pos/ecash/receive" => Some("sale"),
        "/v1/charge" | "/v1/charge/quote" | "/v1/charge/confirm" => Some("sale"),
        "/v1/pay" => Some("pay"),
        "/v1/topup" | "/v1/topup/fee-inclusive" => Some("topup"),
        _ => None,
    };
    let reference =
        data["client_ref"].as_str().filter(|r| !r.is_empty() && r.len() <= till::MAX_CLIENT_REF && !r.chars().any(char::is_control));
    let binding = group.zip(reference);
    let mut prior = None;
    if let Some((group, r)) = binding {
        prior = p.route_ref(group, r, None)?;
    }
    let selected = if let Some(id) = prior {
        p.selected(&id)?
    } else if !p.multi() {
        initial
    } else if path == "/pos/ecash/receive" {
        let notes = data["notes"].as_str().ok_or_else(|| Reply::fail(400, "bad_request", "Supply the payment notes."))?;
        let mut matches = p.handles().into_iter().filter(|h| h.wallet().check_phone_notes(notes).is_ok());
        let h = matches.next().ok_or_else(wrong)?;
        if matches.next().is_some() {
            return Err(required());
        }
        h
    } else if matches!(path.as_str(), "/v1/topup" | "/v1/topup/fee-inclusive") && data["short_id"].is_null() {
        if explicit.is_some() {
            initial
        } else {
            return Err(required());
        }
    } else {
        // The actual wallet verifies the card certificate, identity and federation again before writing or signing.
        p.card_wallet(&parts.headers, data["short_id"].as_str()).await?
    };
    let id = selected.wallet().federation_id().to_string();
    if explicit.as_ref().is_some_and(|e| e != &id) {
        return Err(wrong());
    }
    if let Some((g, r)) = binding {
        p.route_ref(g, r, Some(&id))?;
    }
    forward(selected, Request::from_parts(parts, Body::from(bytes))).await
}

async fn forward(h: Arc<TillHandle>, req: Request) -> Result<Response, Reply> {
    let id = h.wallet().federation_id().to_string();
    let mut response = till::router((*h).clone()).oneshot(req).await.expect("infallible router");
    response.headers_mut().insert(HEADER, HeaderValue::from_str(&id).expect("wallet ID is hex"));
    Ok(response)
}

/// A phone can send charges from successive kits in one batch. Route each one by the
/// blinded outputs this till issued, then run the normal signed-transaction and phone checks.
async fn route_offline(p: &Portfolio, req: Request) -> Result<Response, Reply> {
    #[derive(Deserialize)]
    struct Batch {
        phone_id: String,
        charges: Vec<Value>,
    }
    let body =
        to_bytes(req.into_body(), crate::pos::MAX_CHARGES_BODY).await.map_err(|_| Reply::fail(413, "too_large", "Batch too large."))?;
    let batch: Batch = serde_json::from_slice(&body).map_err(|_| Reply::fail(400, "bad_request", "Invalid offline batch."))?;
    if batch.phone_id.len() != 32 || !batch.phone_id.bytes().all(|v| v.is_ascii_hexdigit()) || batch.charges.len() > crate::pool::MAX_INGEST
    {
        return Err(Reply::fail(400, "bad_request", "Invalid phone ID or offline batch size."));
    }
    let handles = p.handles();
    let mut groups = BTreeMap::<String, (Arc<TillHandle>, Vec<(usize, Value)>)>::new();
    let mut results = vec![Value::Null; batch.charges.len()];
    for (i, charge) in batch.charges.into_iter().enumerate() {
        let pool = charge["pool"].as_array();
        let mut matches = handles.iter().filter(|h| {
            let Some(off) = h.offline_now() else { return false };
            let records = off.pool.lock().unwrap();
            pool.is_some_and(|pool| {
                !pool.is_empty()
                    && pool
                        .iter()
                        .all(|piece| piece["blinded"].as_str().is_some_and(|b| records.file.entries.iter().any(|e| e.blinded == b)))
            })
        });
        let first = matches.next().cloned();
        if let Some(h) = first
            && matches.next().is_none()
        {
            groups.entry(h.wallet().federation_id().to_string()).or_insert_with(|| (h, Vec::new())).1.push((i, charge));
        } else {
            results[i] = json!({"txid":charge["txid"].as_str().unwrap_or(""),"status":"refused","retry":true,"code":"wallet_unavailable","detail":"The issuing wallet could not be identified. Keep this charge for reconciliation."});
        }
    }
    for (id, (h, items)) in groups {
        let (indices, charges): (Vec<_>, Vec<_>) = items.into_iter().unzip();
        let payload = json!({"phone_id":batch.phone_id,"charges":charges});
        let bytes = serde_json::to_vec(&payload).map_err(|_| ledger_failure())?;
        let reply = crate::pos::offline_charges(State((*h).clone()), bytes.into()).await;
        let Some(rows) = reply.body["results"].as_array() else { return Err(reply) };
        for (i, row) in indices.into_iter().zip(rows) {
            results[i] = row.clone();
            results[i]["federation_id"] = json!(id);
        }
    }
    Ok(Json(json!({"ok":true,"results":results})).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_wallet_remains_bound_to_its_original_database() -> Result<()> {
        let d = tempfile::tempdir()?;
        let root = "aa".repeat(32);
        let child = "bb".repeat(32);
        assert!(saved_wallets(d.path(), &root)?.is_empty());
        record_wallet(d.path(), &root, &child)?;
        assert_eq!(saved_wallets(d.path(), &root)?, vec![child.clone()]);
        assert!(committed(d.path(), &root, &child)?);
        assert!(saved_wallets(d.path(), &child).is_err());
        assert!(record_wallet(d.path(), &root, &root).is_err());
        assert!(record_wallet(d.path(), &root, "../secret").is_err());
        Ok(())
    }
    #[test]
    fn reject_ambiguous_wallet_headers() {
        let mut h = HeaderMap::new();
        h.insert(HEADER, "abcd".parse().unwrap());
        assert!(hint(&h).is_err());
        let full = "ab".repeat(32);
        h.insert(HEADER, full.parse().unwrap());
        assert_eq!(hint(&h).unwrap(), Some(full.as_str()));
        h.append(HEADER, full.parse().unwrap());
        assert!(hint(&h).is_err());
    }
}

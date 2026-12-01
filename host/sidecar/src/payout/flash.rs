//! The owner can delegate one switch for one confirmed Flash wallet. A normal
//! POS pairing never carries that authority. All changes use the admin payout
//! lock and the same durable record as the scheduler.
use axum::{Json, extract::State, http::HeaderMap};
use fedimint_core::bitcoin::hashes::{Hash as _, sha256};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    lnurl::{LnAddress, LnurlError, PayParams},
    net::Fetch,
    store::{Destination, Mode, PayoutFile, PayoutStore},
};
use crate::{
    admin::AdminState,
    till::{Reply, TillHandle},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    pub wallet_id: String,
    // Some Flash accounts present an older wallet ID to the handset. Only wallet_id
    // is ever sent to the invoice provider as the approved settlement destination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    presented_wallet_id: Option<String>,
    pub address: String,
    pub confirmed_at_ms: u64,
    // Only the hash reaches persistent storage. The QR carries the bearer secret.
    pub(crate) token_hash: String,
}

pub fn callback(a: &LnAddress) -> Option<Url> {
    if !matches!(a.domain.as_str(), "flashapp.me" | "test.flashapp.me") || a.user.contains('+') {
        return None;
    }
    Url::parse(&format!("https://ibex.{}/pay/lnurl/{}", a.domain, a.user)).ok()
}

pub(super) fn mode(manual: bool, auto: bool) -> Mode {
    match (manual, auto) {
        (true, true) => Mode::Both,
        (false, true) => Mode::Auto,
        (true, false) => Mode::Manual,
        (false, false) => Mode::Off,
    }
}

pub fn remove_grant(file: &mut PayoutFile) {
    if file.flash_grant.take().is_some() {
        file.settings.mode = mode(file.settings.mode.manual(), false);
    }
}

fn store(dir: &std::path::Path) -> Result<PayoutStore, Reply> {
    PayoutStore::open(dir).map_err(|_| Reply::fail(503, "sweeps_unavailable", "Payout settings are unavailable."))
}

fn failure() -> Reply {
    Reply::fail(403, "sweep_binding", "Use an owner-issued pairing for this Flash wallet.")
}
fn changed() -> Reply {
    Reply::fail(409, "sweep_changed", "The sweep setting changed. Refresh and review it.")
}
fn blocked() -> Reply {
    Reply::fail(409, "sweep_blocked", "Review this till's payout settings before enabling sweeps.")
}
fn save_failed() -> Reply {
    Reply::fail(503, "sweeps_unavailable", "Could not save payout settings. Refresh the till status.")
}
fn valid_id(id: &str) -> bool {
    (1..=96).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Grant {
    fn presented(&self) -> &str {
        self.presented_wallet_id.as_deref().unwrap_or(&self.wallet_id)
    }
}

fn wallet_ids(data: &Value) -> Option<(&str, &str)> {
    let active = data.get("recipientWalletId")?.as_str().filter(|v| valid_id(v))?;
    let presented = match data.get("presentedWalletId") {
        None => active,
        Some(value) => value.as_str().filter(|v| valid_id(v))?,
    };
    Some((active, presented))
}

pub(super) async fn lookup_recipient(fetch: &dyn Fetch, mut url: Url, expected: Option<&Grant>) -> Result<(String, String), Reply> {
    url.query_pairs_mut().append_pair("checkRecipient", "1");
    if let Some(g) = expected {
        url.query_pairs_mut().append_pair("expectedWalletId", &g.wallet_id);
    }
    let data = fetch.get_json(url).await.map_err(|_| blocked())?;
    let (active, presented) =
        wallet_ids(&data).filter(|(a, p)| expected.is_none_or(|g| g.wallet_id == *a && g.presented() == *p)).ok_or_else(blocked)?;
    Ok((active.to_owned(), presented.to_owned()))
}

pub async fn invoice(
    fetch: &dyn Fetch,
    grant: &Grant,
    dest: &Destination,
    params: &mut PayParams,
    amount: u64,
) -> Result<String, LnurlError> {
    let address = LnAddress::parse(&dest.address).map_err(LnurlError::Identity)?;
    if grant.address != dest.address
        || grant.confirmed_at_ms != dest.confirmed_at_ms
        || callback(&address).as_ref() != Some(&params.callback)
    {
        return Err(LnurlError::Identity("Flash wallet binding changed".into()));
    }
    let mut url = super::lnurl::callback_url(params, amount);
    url.query_pairs_mut().append_pair("expectedWalletId", &grant.wallet_id);
    let v = fetch.get_json(url).await.map_err(LnurlError::Fetch)?;
    if v["status"] == "ERROR" || wallet_ids(&v) != Some((grant.wallet_id.as_str(), grant.presented())) {
        return Err(LnurlError::Identity("Flash did not confirm the receiving wallet for this invoice".into()));
    }
    if let Some(metadata) = v.get("receiveMetadata").and_then(Value::as_str) {
        *params = super::lnurl::parse_params(
            &address,
            &json!({
                "tag":"payRequest", "metadata":metadata, "callback":params.callback.as_str(),
                "minSendable":params.min_msat, "maxSendable":params.max_msat,
            }),
        )?;
    } else if grant.presented() != grant.wallet_id {
        return Err(LnurlError::Identity("Flash did not identify the settlement invoice metadata".into()));
    }
    v["pr"].as_str().map(str::to_owned).ok_or_else(|| LnurlError::Refused("Flash did not issue an invoice".into()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    expected_destination: String,
    expected_confirmed_at_ms: u64,
    url: Option<String>,
}

pub async fn grant(State(admin): State<AdminState>, Json(req): Json<Enrollment>) -> Result<Reply, Reply> {
    let _handle = admin.till().await?;
    let _guard = admin.payout_lock().lock().await;
    let url = req
        .url
        .as_deref()
        .or(admin.pos_url())
        .and_then(|s| crate::pos::check_till_url(s).ok())
        .filter(|s| s.starts_with("https://"))
        .ok_or_else(|| Reply::fail(400, "bad_pos_url", "Supply the secure POS address for this till."))?;
    let token = crate::pos::read_token(admin.pairing_dir()).ok().flatten().ok_or_else(failure)?;
    issue(admin.dir(), &url, &token, req, &super::net::SafeFetch).await
}

async fn issue(dir: &std::path::Path, url: &str, token: &str, req: Enrollment, fetch: &dyn Fetch) -> Result<Reply, Reply> {
    let mut st = store(dir)?;
    let dest = st
        .file()
        .destination
        .as_ref()
        .filter(|d| {
            d.problem.is_none()
                && d.confirmed_at_ms > 0
                && d.address == req.expected_destination
                && d.confirmed_at_ms == req.expected_confirmed_at_ms
        })
        .ok_or_else(changed)?;
    let recipient = LnAddress::parse(&dest.address)
        .ok()
        .and_then(|a| callback(&a))
        .filter(|url| url.host_str() == Some(&dest.callback_host))
        .ok_or_else(blocked)?;
    let (wallet_id, presented) = lookup_recipient(fetch, recipient, None).await?;
    let secret = hex::encode(rand::random::<[u8; 32]>());
    let text = format!("{}&s={secret}&w={presented}", crate::pos::pair_text(url, token));
    let qr_svg = crate::admin::qr_svg(&text)?;
    let grant = Grant {
        presented_wallet_id: (wallet_id != presented).then_some(presented),
        wallet_id,
        address: dest.address.clone(),
        confirmed_at_ms: dest.confirmed_at_ms,
        token_hash: sha256::Hash::hash(secret.as_bytes()).to_string(),
    };
    st.commit(|f| {
        f.settings.mode = mode(f.settings.mode.manual(), false);
        f.flash_grant = Some(grant);
    })
    .map_err(|_| save_failed())?;
    Ok(Reply::ok(json!({"ok":true, "text": text, "qr_svg":qr_svg})))
}

pub async fn revoke(State(admin): State<AdminState>) -> Result<Reply, Reply> {
    let _guard = admin.payout_lock().lock().await;
    store(admin.dir())?.commit(remove_grant).map_err(|_| save_failed())?;
    Ok(Reply::ok(json!({"ok":true})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Control {
    wallet_id: String,
    address: String,
    enabled: Option<bool>,
    expected_enabled: Option<bool>,
    /// Optional for existing Flash POS builds: the `revision` last read. When sent, a change made
    /// since by another client (the admin page, a standalone register) is `sweep_changed`.
    #[serde(default)]
    expected_revision: Option<u64>,
}

async fn control(st: &mut PayoutStore, fetch: &dyn Fetch, secret: &str, req: Control) -> Result<Value, Reply> {
    let f = st.file();
    let grant = f.flash_grant.as_ref().ok_or_else(failure)?;
    let dest = f.destination.as_ref().ok_or_else(failure)?;
    let presented = sha256::Hash::hash(secret.as_bytes()).to_string();
    if secret.len() != 64
        || !crate::pos::token_eq(presented.as_bytes(), grant.token_hash.as_bytes())
        || grant.presented() != req.wallet_id
        || grant.address != req.address
        || dest.address != grant.address
        || dest.confirmed_at_ms == 0
        || dest.confirmed_at_ms != grant.confirmed_at_ms
    {
        return Err(failure());
    }
    let auto = f.settings.mode.auto();
    let unhealthy = f.halted.is_some() || dest.problem.is_some();
    match (req.enabled, req.expected_enabled) {
        (None, None) => {}
        (Some(next), Some(previous)) => {
            if next != auto {
                if previous != auto || req.expected_revision.is_some_and(|r| r != f.auto_revision) {
                    return Err(changed());
                }
                if next {
                    if unhealthy || f.pending.is_some() {
                        return Err(blocked());
                    }
                    let url = LnAddress::parse(&dest.address)
                        .ok()
                        .and_then(|a| callback(&a))
                        .filter(|url| url.host_str() == Some(&dest.callback_host))
                        .ok_or_else(blocked)?;
                    lookup_recipient(fetch, url, Some(grant)).await?;
                }
                st.commit(|f| f.settings.mode = mode(f.settings.mode.manual(), next)).map_err(|_| save_failed())?;
            }
        }
        _ => return Err(Reply::fail(400, "bad_request", "Supply the previous and requested setting together.")),
    }
    Ok(
        json!({"ok": true, "wallet_id": req.wallet_id, "address": req.address, "enabled":st.file().settings.mode.auto(), "revision": st.file().auto_revision, "blocked":unhealthy}),
    )
}

pub async fn pos_control(State(h): State<TillHandle>, headers: HeaderMap, Json(req): Json<Control>) -> Result<Reply, Reply> {
    let admin =
        h.sweep_admin.as_ref().ok_or_else(|| Reply::fail(501, "sweeps_unavailable", "This service does not run automatic sweeps."))?;
    let _guard = admin.payout_lock().lock().await;
    dispatch(admin.dir(), admin.pairing_dir(), &super::net::SafeFetch, &headers, req).await
}

async fn dispatch(
    dir: &std::path::Path,
    pairing_dir: &std::path::Path,
    fetch: &dyn Fetch,
    headers: &HeaderMap,
    req: Control,
) -> Result<Reply, Reply> {
    // Require the POS bearer explicitly, even on installations exempting loopback for sales.
    let pos = headers.get("authorization").and_then(|h| h.to_str().ok()).and_then(|s| s.strip_prefix("Bearer ")).ok_or_else(failure)?;
    if !crate::pos::read_token(pairing_dir).ok().flatten().is_some_and(|t| crate::pos::token_eq(t.as_bytes(), pos.as_bytes())) {
        return Err(failure());
    }
    let secret = headers.get("x-flash-sweep").and_then(|v| v.to_str().ok()).ok_or_else(failure)?;
    let mut st = store(dir)?;
    control(&mut st, fetch, secret, req).await.map(Reply::ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payout::{lnurl, net::FetchError};
    use futures::future::BoxFuture;

    const ADDRESS: &str = "shop@test.flashapp.me";
    const WALLET: &str = "demo-wallet";
    struct Provider {
        wallet: Option<&'static str>,
    }
    impl Fetch for Provider {
        fn get_json(&self, url: Url) -> BoxFuture<'_, Result<Value, FetchError>> {
            let pairs: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
            assert_eq!(url.host_str(), Some("ibex.test.flashapp.me"));
            assert_eq!(url.path(), "/pay/lnurl/shop");
            if let Some(id) = pairs.get("expectedWalletId") {
                assert_eq!(id, WALLET);
            }
            let mut response = json!({});
            if let Some(id) = self.wallet {
                response["recipientWalletId"] = json!(id);
            }
            if pairs.contains_key("amount") {
                assert_eq!(pairs.get("expectedWalletId").map(String::as_str), Some(WALLET));
                response["pr"] = json!("fixture-invoice");
            } else {
                assert_eq!(pairs.get("checkRecipient").map(String::as_str), Some("1"));
            }
            Box::pin(async move { Ok(response) })
        }
    }

    fn request(enabled: Option<bool>) -> Control {
        Control {
            wallet_id: WALLET.into(),
            address: ADDRESS.into(),
            enabled,
            expected_enabled: enabled.map(|b| !b),
            expected_revision: None,
        }
    }
    fn enrollment() -> Enrollment {
        Enrollment { expected_destination: ADDRESS.into(), expected_confirmed_at_ms: 42, url: None }
    }
    fn destination() -> Destination {
        Destination {
            address: ADDRESS.into(),
            callback_host: "ibex.test.flashapp.me".into(),
            min_sendable_msat: 1_000,
            max_sendable_msat: 10_000_000,
            description: "shop".into(),
            confirmed_at_ms: 42,
            problem: None,
        }
    }

    #[tokio::test]
    async fn scoped_flash_pairing_enable_duplicate_pause_rotate_revoke_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let provider = Provider { wallet: Some(WALLET) };
        let mut st = store(dir.path()).unwrap();
        st.commit(|f| {
            f.settings.mode = Mode::Both;
            f.destination = Some(destination());
        })
        .unwrap();
        let limits = st.file().settings;
        let next_due = st.file().next_auto_at_ms;
        let issue_one = || issue(dir.path(), "https://register.example.com", "fixturepos", enrollment(), &provider);
        let reply = issue_one().await.unwrap();
        let qr = reply.body["text"].as_str().unwrap();
        let secret = qr.split_once("&s=").unwrap().1.split('&').next().unwrap().to_string();
        assert!(qr.ends_with("&w=demo-wallet"));
        assert!(!std::fs::read_to_string(PayoutStore::path_in(dir.path())).unwrap().contains(&secret));
        let mut st = store(dir.path()).unwrap();
        assert_eq!(st.file().settings.mode, Mode::Manual);
        assert_eq!(st.file().version, 2, "older tills must refuse a delegated wallet");
        assert_eq!(control(&mut st, &provider, &secret, request(None)).await.unwrap()["enabled"], false);
        assert!(control(&mut st, &provider, "fixturepos", request(Some(true))).await.is_err());
        let mut other = request(Some(true));
        other.wallet_id = "other".into();
        assert!(control(&mut st, &provider, &secret, other).await.is_err());
        let mut other = request(Some(true));
        other.address = "other@test.flashapp.me".into();
        assert!(control(&mut st, &provider, &secret, other).await.is_err());
        for answer in [None, Some("reassigned-wallet")] {
            assert!(control(&mut st, &Provider { wallet: answer }, &secret, request(Some(true))).await.is_err());
            assert!(!st.file().settings.mode.auto());
        }
        st.commit(|f| f.halted = Some("review required".into())).unwrap();
        assert!(control(&mut st, &provider, &secret, request(Some(true))).await.is_err());
        st.commit(|f| f.halted = None).unwrap();
        for _ in 0..2 {
            let mut st = store(dir.path()).unwrap();
            assert_eq!(control(&mut st, &provider, &secret, request(Some(true))).await.unwrap()["enabled"], true);
            assert_eq!(st.file().settings, limits);
            assert_eq!(st.file().next_auto_at_ms, next_due);
            assert!(st.file().records.is_empty());
        }
        let mut st = store(dir.path()).unwrap();
        assert_eq!(control(&mut st, &provider, &secret, request(Some(false))).await.unwrap()["enabled"], false);
        issue_one().await.unwrap();
        let mut st = store(dir.path()).unwrap();
        assert!(control(&mut st, &provider, &secret, request(Some(true))).await.is_err());
        st.commit(remove_grant).unwrap();
        assert!(store(dir.path()).unwrap().file().flash_grant.is_none());
        assert!(st.file().settings.mode.manual());
    }

    #[tokio::test]
    async fn flash_and_standalone_switches_share_one_setting_across_restarts() {
        use crate::payout::register::{self, tests as reg};
        let dir = tempfile::tempdir().unwrap();
        let provider = Provider { wallet: Some(WALLET) };
        store(dir.path())
            .unwrap()
            .commit(|f| {
                f.settings.mode = Mode::Both;
                f.destination = Some(destination());
            })
            .unwrap();
        let text = issue(dir.path(), "https://register.example.com", "fixturepos", enrollment(), &provider).await.unwrap().body["text"]
            .as_str()
            .unwrap()
            .to_owned();
        let flash = text.split_once("&s=").unwrap().1.split('&').next().unwrap().to_owned();
        // The standalone grant needs no Flash wallet lookup: no fetcher is involved at all.
        let reply = register::issue(dir.path(), "https://register.example.com", "fixturepos", reg::enrollment(ADDRESS, 42)).unwrap();
        let standalone = reg::secret_of(reply.body["text"].as_str().unwrap());
        assert_ne!(flash, standalone);
        assert!(control(&mut store(dir.path()).unwrap(), &provider, &standalone, request(None)).await.is_err());
        assert!(register::control(&mut store(dir.path()).unwrap(), &flash, reg::read()).is_err());

        let mut st = store(dir.path()).unwrap();
        let r = register::control(&mut st, &standalone, reg::read()).unwrap();
        assert_eq!(r["enabled"], false, "the Flash pairing paused sweeps");
        let rev = r["revision"].as_u64().unwrap();
        register::control(&mut st, &standalone, reg::write(ADDRESS, 42, true, rev)).unwrap();

        // Restart: Flash POS sees the standalone register's change, with the same revision.
        let mut st = store(dir.path()).unwrap();
        let seen = control(&mut st, &provider, &flash, request(None)).await.unwrap();
        assert_eq!((seen["enabled"].as_bool(), seen["revision"].as_u64()), (Some(true), Some(rev + 1)));
        // An existing Flash POS build (no revision) pauses; the standalone's stale enable is refused.
        assert_eq!(control(&mut st, &provider, &flash, request(Some(false))).await.unwrap()["enabled"], false);
        assert_eq!(register::control(&mut st, &standalone, reg::write(ADDRESS, 42, true, rev)).unwrap_err().body["error"], "sweep_changed");
        let r = register::control(&mut st, &standalone, reg::read()).unwrap();
        assert_eq!((r["enabled"].as_bool(), r["revision"].as_u64()), (Some(false), Some(rev + 2)));
        // A newer Flash POS build sending a stale revision is refused too; the current one works.
        let mut stale = request(Some(true));
        stale.expected_revision = Some(rev + 1);
        assert_eq!(control(&mut st, &provider, &flash, stale).await.unwrap_err().body["error"], "sweep_changed");
        let mut fresh = request(Some(true));
        fresh.expected_revision = Some(rev + 2);
        assert_eq!(control(&mut st, &provider, &flash, fresh).await.unwrap()["enabled"], true);
        // The same change from both clients is one write.
        let both = register::control(&mut st, &standalone, reg::write(ADDRESS, 42, true, rev + 2)).unwrap();
        assert_eq!(both["revision"].as_u64(), Some(rev + 3));

        // Revoking the standalone grant leaves Flash's wallet pin and the setting alone.
        st.commit(register::remove_grant).unwrap();
        let mut st = store(dir.path()).unwrap();
        assert!(register::control(&mut st, &standalone, reg::read()).is_err());
        assert_eq!(st.file().flash_grant.as_ref().map(|g| g.wallet_id.as_str()), Some(WALLET));
        assert!(st.file().settings.mode.auto());
        // Revoking Flash pauses sweeps, which a re-issued standalone grant reads.
        let again = reg::secret_of(
            register::issue(dir.path(), "https://register.example.com", "fixturepos", reg::enrollment(ADDRESS, 42)).unwrap().body["text"]
                .as_str()
                .unwrap(),
        );
        let mut st = store(dir.path()).unwrap();
        st.commit(remove_grant).unwrap();
        let r = register::control(&mut st, &again, reg::read()).unwrap();
        assert_eq!((r["enabled"].as_bool(), r["revision"].as_u64()), (Some(false), Some(rev + 4)));
        assert!(st.file().records.is_empty());
    }

    #[tokio::test]
    async fn scoped_flash_invoices_require_attestation_from_the_exact_callback() {
        let a = LnAddress::parse(ADDRESS).unwrap();
        let d = destination();
        let g = Grant {
            presented_wallet_id: None,
            address: ADDRESS.into(),
            wallet_id: WALLET.into(),
            confirmed_at_ms: 42,
            token_hash: String::new(),
        };
        let mut descriptor = lnurl::tests::well_known("https://ibex.test.flashapp.me/pay/lnurl/shop");
        descriptor["metadata"] = json!(r#"[["text/plain","direct"]]"#);
        let mut params = lnurl::parse_params(&a, &descriptor).unwrap();
        assert_eq!(params.flash_plain_description.as_deref(), Some("direct"));
        assert_eq!(invoice(&Provider { wallet: Some(WALLET) }, &g, &d, &mut params, 1_000).await.unwrap(), "fixture-invoice");
        for wallet in [Some("replacement"), None] {
            assert!(invoice(&Provider { wallet }, &g, &d, &mut params, 1_000).await.is_err());
        }
        let mut modified = params.clone();
        modified.callback.set_path("/pay/lnurl/someoneelse");
        assert!(invoice(&Provider { wallet: Some(WALLET) }, &g, &d, &mut modified, 1_000).await.is_err());
        descriptor["metadata"] = json!(r#"[["text/plain","direct"],["text/identifier","other@test.flashapp.me"]]"#);
        assert!(lnurl::parse_params(&a, &descriptor).is_err());
        descriptor["metadata"] = json!(r#"[["text/plain","direct"]]"#);
        descriptor["callback"] = json!("https://ibex.test.flashapp.me/pay/lnurl/other");
        assert!(lnurl::parse_params(&a, &descriptor).is_err());
    }

    #[tokio::test]
    async fn scoped_flash_enrollment_cannot_replace_an_existing_destination() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = store(dir.path()).unwrap();
        let mut original = destination();
        original.address = "unrelated@merchant.example".into();
        st.commit(|f| {
            f.destination = Some(original.clone());
            f.settings.mode = Mode::Both;
        })
        .unwrap();
        assert!(issue(dir.path(), "https://pos.example", "pos", enrollment(), &Provider { wallet: Some(WALLET) }).await.is_err());
        let st = store(dir.path()).unwrap();
        assert_eq!(st.file().destination.as_ref(), Some(&original));
        assert_eq!(st.file().settings.mode, Mode::Both);
        assert!(st.file().flash_grant.is_none());
        assert!(serde_json::from_value::<Control>(json!({"wallet_id":WALLET,"address":ADDRESS,"mode":"both","threshold_sat":1})).is_err());
    }
}

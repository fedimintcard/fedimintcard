//! The owner's standalone register grant: one paired Fedimint Card POS register (iOS or Android)
//! may switch automatic sweeps on or off, and nothing else, for the one Lightning address the
//! owner confirmed under Payouts. There is no Flash dependency: no wallet pin, no network call.
//!
//! - Only the owner issues it (`POST /admin/payout/register-pair`, admin bearer), naming the
//!   destination and confirmation stamp they reviewed. It is bound to exactly that pair; a new
//!   confirmation or removal of the destination drops it ([`remove_grant`]), as does the owner's
//!   `DELETE` or issuing a new one (rotation).
//! - The register presents the POS bearer *and* the grant's secret (`X-Register-Sweep`). Only the
//!   secret's SHA-256 is stored; the QR carries the secret.
//! - The register cannot name, change or redirect a destination: its body has no such field, and
//!   the scheduler pays only `destination` as the owner confirmed it ([`super::engine`]).
//! - The switch is the one canonical `settings.mode.auto()` shared with the admin page and the
//!   Flash grant. Writes compare against `auto_revision` ([`super::store::PayoutFile`]), so a stale
//!   or replayed request cannot undo a newer change from another client; repeating a request
//!   whose result already holds is answered as done (no write).
//! - Every change is made under the admin payout lock, the same one the sweeper holds, so the
//!   scheduler stays the only payer and every reserve and recovery rule is untouched.
use axum::{Json, extract::State, http::HeaderMap};
use fedimint_core::bitcoin::hashes::{Hash as _, sha256};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::store::{PayoutFile, PayoutStore};
use crate::{
    admin::AdminState,
    till::{Reply, TillHandle},
};

/// The pairing text: `fedimintcard-till-sweep:<url>?t=<pos token>&r=<grant secret>`. A distinct
/// scheme, so neither an older POS build nor Flash POS mistakes it for an ordinary pairing.
pub const SWEEP_PAIR_SCHEME: &str = "fedimintcard-till-sweep:";
/// The request header carrying the grant secret.
pub const SECRET_HEADER: &str = "x-register-sweep";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    pub address: String,
    pub confirmed_at_ms: u64,
    pub issued_at_ms: u64,
    // Only the hash reaches persistent storage.
    pub(crate) token_hash: String,
}

/// Drop the grant. The automatic setting is left as it is: the grant never changed how a payout
/// is paid, only who may flip the switch.
pub fn remove_grant(file: &mut PayoutFile) {
    file.register_grant = None;
}

pub fn pair_text(url: &str, token: &str, secret: &str) -> String {
    format!("{SWEEP_PAIR_SCHEME}{}?t={token}&r={secret}", url.trim_end_matches('/'))
}

fn store(dir: &std::path::Path) -> Result<PayoutStore, Reply> {
    PayoutStore::open(dir).map_err(|_| Reply::fail(503, "sweeps_unavailable", "Payout settings are unavailable."))
}
fn failure() -> Reply {
    Reply::fail(403, "sweep_binding", "This register has no sweep access. Ask the owner for a new sweep code.")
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub(super) expected_destination: String,
    pub(super) expected_confirmed_at_ms: u64,
    pub(super) url: Option<String>,
}

/// `POST /admin/payout/register-pair`: the owner's action (admin bearer).
pub async fn grant(State(admin): State<AdminState>, Json(req): Json<Enrollment>) -> Result<Reply, Reply> {
    let _handle = admin.till().await?;
    let _guard = admin.payout_lock().lock().await;
    let url = req
        .url
        .as_deref()
        .or(admin.pos_url())
        .and_then(|s| crate::pos::check_till_url(s).ok())
        .ok_or_else(|| Reply::fail(400, "bad_pos_url", "Supply the address the POS phone uses to reach this till."))?;
    let token = crate::pos::read_token(admin.pairing_dir())
        .ok()
        .flatten()
        .ok_or_else(|| Reply::fail(503, "pos_unavailable", "The POS token is unavailable."))?;
    issue(admin.dir(), &url, &token, req)
}

pub(super) fn issue(dir: &std::path::Path, url: &str, token: &str, req: Enrollment) -> Result<Reply, Reply> {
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
        .ok_or_else(changed)?
        .clone();
    let secret = hex::encode(rand::random::<[u8; 32]>());
    let text = pair_text(url, token, &secret);
    let qr_svg = crate::admin::qr_svg(&text)?;
    let grant = Grant {
        address: dest.address.clone(),
        confirmed_at_ms: dest.confirmed_at_ms,
        issued_at_ms: super::engine::now_ms(),
        token_hash: sha256::Hash::hash(secret.as_bytes()).to_string(),
    };
    // Replaces any earlier grant: its code stops working.
    st.commit(|f| f.register_grant = Some(grant)).map_err(|_| save_failed())?;
    Ok(Reply::ok(json!({
        "ok": true, "text": text, "qr_svg": qr_svg,
        "address": dest.address, "confirmed_at_ms": dest.confirmed_at_ms,
    })))
}

/// `DELETE /admin/payout/register-pair`.
pub async fn revoke(State(admin): State<AdminState>) -> Result<Reply, Reply> {
    let _guard = admin.payout_lock().lock().await;
    store(admin.dir())?.commit(remove_grant).map_err(|_| save_failed())?;
    Ok(Reply::ok(json!({"ok": true})))
}

/// A register's request. `enabled: null` (or absent) only reads. A write names the destination it
/// showed (`address`, `confirmed_at_ms`) and the `revision` it read (`expected_revision`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Control {
    #[serde(default)]
    pub(super) address: Option<String>,
    #[serde(default)]
    pub(super) confirmed_at_ms: Option<u64>,
    #[serde(default)]
    pub(super) enabled: Option<bool>,
    #[serde(default)]
    pub(super) expected_revision: Option<u64>,
}

pub(super) fn control(st: &mut PayoutStore, secret: &str, req: Control) -> Result<Value, Reply> {
    let f = st.file();
    let grant = f.register_grant.as_ref().ok_or_else(failure)?;
    let presented = sha256::Hash::hash(secret.as_bytes()).to_string();
    if secret.len() != 64 || !crate::pos::token_eq(presented.as_bytes(), grant.token_hash.as_bytes()) {
        return Err(failure());
    }
    // A grant whose destination is no longer the one the owner confirmed is no grant.
    let dest = f
        .destination
        .as_ref()
        .filter(|d| d.confirmed_at_ms > 0 && d.address == grant.address && d.confirmed_at_ms == grant.confirmed_at_ms)
        .ok_or_else(failure)?;
    let (address, stamp) = (grant.address.clone(), grant.confirmed_at_ms);
    let auto = f.settings.mode.auto();
    let revision = f.auto_revision;
    let reason = if f.halted.is_some() {
        Some("halted")
    } else if dest.problem.is_some() {
        Some("destination_changed")
    } else if f.pending.is_some() {
        Some("destination_pending")
    } else {
        None
    };
    if let Some(next) = req.enabled {
        let (Some(shown), Some(shown_stamp), Some(expected)) = (req.address.as_deref(), req.confirmed_at_ms, req.expected_revision) else {
            return Err(Reply::fail(400, "bad_request", "Supply address, confirmed_at_ms and expected_revision with enabled."));
        };
        if shown != address || shown_stamp != stamp {
            return Err(changed());
        }
        // Already as asked: a repeat (or another register's identical change) is done, unwritten.
        if next != auto {
            if expected != revision {
                return Err(changed());
            }
            if next && reason.is_some() {
                return Err(blocked());
            }
            st.commit(|f| f.settings.mode = super::flash::mode(f.settings.mode.manual(), next)).map_err(|_| save_failed())?;
        }
    }
    let f = st.file();
    Ok(json!({
        "ok": true,
        "address": address,
        "confirmed_at_ms": stamp,
        "enabled": f.settings.mode.auto(),
        "revision": f.auto_revision,
        "blocked": reason.is_some(),
        "blocked_reason": reason,
    }))
}

/// `POST /v1/register-sweeps` on the POS router.
pub async fn pos_control(State(h): State<TillHandle>, headers: HeaderMap, Json(req): Json<Control>) -> Result<Reply, Reply> {
    let admin =
        h.sweep_admin.as_ref().ok_or_else(|| Reply::fail(501, "sweeps_unavailable", "This service does not run automatic sweeps."))?;
    let _guard = admin.payout_lock().lock().await;
    dispatch(admin.dir(), admin.pairing_dir(), &headers, req)
}

pub(super) fn dispatch(dir: &std::path::Path, pairing_dir: &std::path::Path, headers: &HeaderMap, req: Control) -> Result<Reply, Reply> {
    // The POS bearer, explicitly, even where loopback is exempt for sales. The pay token is not it.
    let pos = headers.get("authorization").and_then(|h| h.to_str().ok()).and_then(|s| s.strip_prefix("Bearer ")).ok_or_else(failure)?;
    if !crate::pos::read_token(pairing_dir).ok().flatten().is_some_and(|t| crate::pos::token_eq(t.as_bytes(), pos.trim().as_bytes())) {
        return Err(failure());
    }
    let secret = headers.get(SECRET_HEADER).and_then(|v| v.to_str().ok()).ok_or_else(failure)?;
    let mut st = store(dir)?;
    control(&mut st, secret.trim(), req).map(Reply::ok)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::payout::store::{Destination, Mode};

    pub const ADDRESS: &str = "owner@merchant.example";

    pub fn destination(address: &str, stamp: u64) -> Destination {
        Destination {
            address: address.into(),
            callback_host: "pay.merchant.example".into(),
            min_sendable_msat: 1_000,
            max_sendable_msat: 10_000_000,
            description: "shop".into(),
            confirmed_at_ms: stamp,
            problem: None,
        }
    }
    pub fn enrollment(address: &str, stamp: u64) -> Enrollment {
        Enrollment { expected_destination: address.into(), expected_confirmed_at_ms: stamp, url: None }
    }
    pub fn read() -> Control {
        Control { address: None, confirmed_at_ms: None, enabled: None, expected_revision: None }
    }
    pub fn write(address: &str, stamp: u64, enabled: bool, expected_revision: u64) -> Control {
        Control {
            address: Some(address.into()),
            confirmed_at_ms: Some(stamp),
            enabled: Some(enabled),
            expected_revision: Some(expected_revision),
        }
    }
    /// The secret out of a pairing text.
    pub fn secret_of(text: &str) -> String {
        assert!(text.starts_with(SWEEP_PAIR_SCHEME));
        text.split_once("&r=").unwrap().1.to_owned()
    }

    fn setup(dir: &std::path::Path, mode: Mode) {
        store(dir)
            .unwrap()
            .commit(|f| {
                f.settings.mode = mode;
                f.destination = Some(destination(ADDRESS, 42));
            })
            .unwrap();
    }

    fn headers(pos: &str, secret: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("authorization", format!("Bearer {pos}").parse().unwrap());
        if let Some(s) = secret {
            h.insert(SECRET_HEADER, s.parse().unwrap());
        }
        h
    }

    #[test]
    fn standalone_grant_toggles_dedups_survives_restart_and_never_touches_the_schedule() {
        let dir = tempfile::tempdir().unwrap();
        setup(dir.path(), Mode::Manual);
        let before = store(dir.path()).unwrap().file().clone();
        let reply = issue(dir.path(), "http://192.168.1.20:9877", "fixturepos", enrollment(ADDRESS, 42)).unwrap();
        let text = reply.body["text"].as_str().unwrap();
        assert!(text.starts_with("fedimintcard-till-sweep:http://192.168.1.20:9877?t=fixturepos&r="));
        let secret = secret_of(text);
        assert_eq!(secret.len(), 64);
        let raw = std::fs::read_to_string(PayoutStore::path_in(dir.path())).unwrap();
        assert!(!raw.contains(&secret), "only the hash is stored");
        let mut st = store(dir.path()).unwrap();
        assert_eq!(st.file().settings.mode, Mode::Manual, "issuing does not change the switch");
        assert_eq!(st.file().version, 1, "a register grant alone keeps the legacy file version");

        let r = control(&mut st, &secret, read()).unwrap();
        assert_eq!((r["enabled"].as_bool(), r["address"].as_str(), r["confirmed_at_ms"].as_u64()), (Some(false), Some(ADDRESS), Some(42)));
        let rev = r["revision"].as_u64().unwrap();

        let on = control(&mut st, &secret, write(ADDRESS, 42, true, rev)).unwrap();
        assert_eq!(on["enabled"], true);
        assert_eq!(on["revision"].as_u64(), Some(rev + 1));
        assert_eq!(st.file().settings.mode, Mode::Both, "manual withdrawals stay as the owner set them");

        // A retry of the same request after a lost answer, also after a restart: done, unwritten.
        for _ in 0..2 {
            let mut st = store(dir.path()).unwrap();
            let again = control(&mut st, &secret, write(ADDRESS, 42, true, rev)).unwrap();
            assert_eq!((again["enabled"].as_bool(), again["revision"].as_u64()), (Some(true), Some(rev + 1)));
        }
        let st = store(dir.path()).unwrap();
        let f = st.file();
        assert_eq!(f.auto_revision, rev + 1);
        assert_eq!(f.destination, before.destination, "the destination is the owner's");
        assert_eq!(
            (f.settings.reserve_sat, f.settings.threshold_sat, f.settings.interval_minutes),
            (before.settings.reserve_sat, before.settings.threshold_sat, before.settings.interval_minutes)
        );
        assert_eq!(f.next_auto_at_ms, before.next_auto_at_ms);
        assert!(f.records.is_empty(), "a switch never starts a payout itself");

        let mut st = store(dir.path()).unwrap();
        let off = control(&mut st, &secret, write(ADDRESS, 42, false, rev + 1)).unwrap();
        assert_eq!((off["enabled"].as_bool(), off["revision"].as_u64()), (Some(false), Some(rev + 2)));
        // The replayed enable now sees a newer revision: refused, nothing changes.
        let stale = control(&mut st, &secret, write(ADDRESS, 42, true, rev)).unwrap_err();
        assert_eq!(stale.body["error"], "sweep_changed");
        assert!(!st.file().settings.mode.auto());
    }

    #[test]
    fn standalone_grant_refuses_wrong_rotated_revoked_and_rebound_access() {
        let dir = tempfile::tempdir().unwrap();
        setup(dir.path(), Mode::Manual);
        let secret =
            secret_of(issue(dir.path(), "https://pos.example", "pos", enrollment(ADDRESS, 42)).unwrap().body["text"].as_str().unwrap());
        let mut st = store(dir.path()).unwrap();
        let code = |r: Result<Value, Reply>| r.unwrap_err().body["error"].as_str().unwrap().to_owned();
        assert_eq!(code(control(&mut st, "pos", read())), "sweep_binding");
        assert_eq!(code(control(&mut st, &"0".repeat(64), read())), "sweep_binding");
        assert_eq!(code(control(&mut st, &secret.to_uppercase(), read())), "sweep_binding");
        // Writes must name exactly what the owner bound and what the register showed.
        assert_eq!(code(control(&mut st, &secret, write("thief@evil.example", 42, true, 0))), "sweep_changed");
        assert_eq!(code(control(&mut st, &secret, write(ADDRESS, 41, true, 0))), "sweep_changed");
        let mut partial = write(ADDRESS, 42, true, 0);
        partial.expected_revision = None;
        assert_eq!(code(control(&mut st, &secret, partial)), "bad_request");
        // No field can name a destination or settings.
        for body in [
            json!({"enabled": true, "expected_revision": 0, "address": ADDRESS, "confirmed_at_ms": 42, "destination": "x@y.z"}),
            json!({"enabled": true, "mode": "auto"}),
            json!({"threshold_sat": 1}),
        ] {
            assert!(serde_json::from_value::<Control>(body).is_err());
        }
        // Unhealthy: enabling is blocked, pausing still works.
        for unhealthy in [0, 1, 2] {
            st.commit(|f| match unhealthy {
                0 => f.halted = Some("review".into()),
                1 => f.destination.as_mut().unwrap().problem = Some("moved".into()),
                _ => {
                    f.pending = Some(crate::payout::store::PendingDestination {
                        dest: destination("next@merchant.example", 0),
                        token: "t".into(),
                        expires_at_ms: u64::MAX,
                    })
                }
            })
            .unwrap();
            let rev = st.file().auto_revision;
            assert_eq!(code(control(&mut st, &secret, write(ADDRESS, 42, true, rev))), "sweep_blocked");
            assert_eq!(control(&mut st, &secret, read()).unwrap()["blocked"], true);
            st.commit(|f| {
                f.halted = None;
                f.destination.as_mut().unwrap().problem = None;
                f.pending = None;
            })
            .unwrap();
        }
        // Rotation: the earlier code stops working.
        let newer =
            secret_of(issue(dir.path(), "https://pos.example", "pos", enrollment(ADDRESS, 42)).unwrap().body["text"].as_str().unwrap());
        let mut st = store(dir.path()).unwrap();
        assert_eq!(code(control(&mut st, &secret, read())), "sweep_binding");
        assert!(control(&mut st, &newer, read()).is_ok());
        // A destination the owner confirms again (or replaces) is a new binding: the grant is gone.
        st.commit(|f| f.destination = Some(destination(ADDRESS, 43))).unwrap();
        assert_eq!(code(control(&mut st, &newer, read())), "sweep_binding");
        st.commit(|f| f.destination = Some(destination(ADDRESS, 42))).unwrap();
        assert!(control(&mut st, &newer, read()).is_ok());
        // Explicit revocation keeps the switch where it was.
        let rev = st.file().auto_revision;
        control(&mut st, &newer, write(ADDRESS, 42, true, rev)).unwrap();
        st.commit(remove_grant).unwrap();
        let mut st = store(dir.path()).unwrap();
        assert_eq!(code(control(&mut st, &newer, read())), "sweep_binding");
        assert!(st.file().settings.mode.auto());
        // Issuing for anything but the confirmed destination is refused.
        for (a, s) in [("thief@evil.example", 42), (ADDRESS, 41)] {
            assert_eq!(issue(dir.path(), "https://pos.example", "pos", enrollment(a, s)).unwrap_err().body["error"], "sweep_changed");
        }
        assert!(store(dir.path()).unwrap().file().register_grant.is_none());
    }

    #[test]
    fn standalone_route_needs_the_pos_bearer_and_the_grant_secret() {
        let dir = tempfile::tempdir().unwrap();
        setup(dir.path(), Mode::Manual);
        let pos = crate::pos::ensure_token(dir.path()).unwrap().0;
        let pay = crate::pos::ensure_pay_token(dir.path()).unwrap().0;
        let secret =
            secret_of(issue(dir.path(), "https://pos.example", &pos, enrollment(ADDRESS, 42)).unwrap().body["text"].as_str().unwrap());
        assert!(dispatch(dir.path(), dir.path(), &HeaderMap::new(), read()).is_err());
        assert!(dispatch(dir.path(), dir.path(), &headers(&pos, None), read()).is_err());
        assert!(dispatch(dir.path(), dir.path(), &headers(&pay, Some(&secret)), read()).is_err(), "the pay scope never reaches sweeps");
        assert!(dispatch(dir.path(), dir.path(), &headers(&secret, Some(&pos)), read()).is_err());
        let ok = dispatch(dir.path(), dir.path(), &headers(&pos, Some(&secret)), read()).unwrap();
        assert_eq!(ok.body["address"], ADDRESS);
        assert!(!crate::pos::pay_scope_allows("/v1/register-sweeps"));
    }

    #[test]
    fn older_payout_files_upgrade_without_a_grant_or_revision() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            PayoutStore::path_in(dir.path()),
            br#"{"version":1,"settings":{"mode":"both","reserve_sat":1,"threshold_sat":2,"max_fee_sat":3,"max_fee_ppm":4,"interval_minutes":60},"records":[],"next_auto_at_ms":7}"#,
        )
        .unwrap();
        let mut st = store(dir.path()).unwrap();
        assert!(st.file().register_grant.is_none() && st.file().flash_grant.is_none());
        assert_eq!(st.file().auto_revision, 0);
        assert_eq!(control(&mut st, &"a".repeat(64), read()).unwrap_err().body["error"], "sweep_binding");
        // Every writer bumps the revision only when the automatic half changes.
        st.commit(|f| f.settings.mode = Mode::Auto).unwrap();
        assert_eq!(st.file().auto_revision, 0);
        st.commit(|f| f.settings.mode = Mode::Manual).unwrap();
        st.commit(|f| f.auto_revision = 99).unwrap();
        assert_eq!(store(dir.path()).unwrap().file().auto_revision, 1, "writers cannot set the counter");
    }
}

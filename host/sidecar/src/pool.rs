//! The phones' offline kits and the charges they took (docs/POS-OFFLINE.md, docs/TILL-API.md):
//! the pool ledger `<data_dir>/offline_pool.json` (0600), the kit a paired phone fetches
//! (`GET /v1/offline/kit`), and its charges taken offline, ingested into this till's own offline
//! queue (`POST /v1/offline/charges`) as `queued`, for the sender to report and settle as the
//! till's own.
//!
//! A kit's pool holds blinded nonces only: the till keeps each one's spend key and blinding key
//! (`Issued`) until a charge that pays to it is ingested, when they move to the queue entry's
//! `host` (the ledger keeps `Used` and the txid). An entry is used once, by one phone, within its
//! kit's redeem window (expiry plus a grace); past it, the entries never used are dropped with
//! their secrets, and the kit's record stays as its tombstone. Writes go to the queue first, then
//! the ledger: [`reconcile`] finishes a ledger that a crash left behind.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::sync::Mutex;

use anyhow::{Context, Result, bail};
use fedimint_card_pos_core::files::{HostKind, HostPending, write_private_json};
use fedimint_card_pos_core::kit::{KIT_MAX_BYTES, Kit, PoolTier};
use fedimint_card_pos_core::mint::MintFee;
use fedimint_card_pos_core::mint::MintVersion;
use fedimint_card_pos_core::nonce_for;
use fedimint_card_pos_core::plan;
use fedimint_card_pos_core::queue::{ChargeState, OfflineCharge, OfflineConfig, OfflineError, Queue};
use fedimint_core::core::ModuleInstanceId;
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::module::registry::{ModuleDecoderRegistry, ModuleRegistry};
use fedimint_core::secp256k1::hashes::Hash as _;
use fedimint_core::secp256k1::{Keypair, Message, PublicKey, SECP256K1, XOnlyPublicKey};
use fedimint_core::transaction::{Transaction, TransactionSignature};
use fedimint_core::{Amount, Tiered};
use fedimint_mint_common::Nonce;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tbs::{AggregatePublicKey, BlindingKey};

use crate::sales::{SaleRec, SalesStore, SlotMsat};

pub const POOL_FILE: &str = "offline_pool.json";
pub const POOL_VERSION: u32 = 1;
/// Pool entries per tier in a new kit (decision 2 of 2026-11-09): a charge takes a tier at most
/// once, and the count cap is 200.
pub const KIT_DEPTH: usize = 40;
/// A phone asking again within this long gets the kit it has, while every tier has
/// [`REDELIVER_MIN_LEFT`] entries left.
pub const REDELIVER_WITHIN_MS: u64 = 3_600_000;
pub const REDELIVER_MIN_LEFT: usize = 4;
/// Most kits a phone holds that have not expired; at the cap it gets the newest again, its tiers
/// topped up when one has run low.
pub const MAX_LIVE_KITS: usize = 3;
/// A kit given again is good for the kit lifetime from that fetch: its expiry and redeem window
/// move then, at most once in this long (each move is a write of the ledger).
pub const REFRESH_STEP_MS: u64 = 3_600_000;
/// Most charges one `POST /v1/offline/charges` takes.
pub const MAX_INGEST: usize = 50;
const DAY_MS: u64 = 86_400_000;

/// How long a kit is good for, and how long after that its pool entries are still redeemed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KitConfig {
    pub ttl_ms: u64,
    pub grace_ms: u64,
}

impl Default for KitConfig {
    fn default() -> Self {
        Self { ttl_ms: 7 * DAY_MS, grace_ms: 30 * DAY_MS }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PoolFile {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub kits: Vec<KitRec>,
    #[serde(default)]
    pub entries: Vec<PoolRec>,
    /// Original phone charge declarations for receipts whose queue entries have settled.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub receipts: HashMap<String, String>,
}

/// A kit issued to a phone. Kept after it is reclaimed (a tombstone).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KitRec {
    pub kit_id: String,
    pub phone_id: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    /// Its entries are redeemed until then; then those never used are dropped with their secrets.
    pub redeem_until_ms: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reclaimed: bool,
}

/// One till note a kit's pool offers: its blinded nonce (hex) and what became of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolRec {
    pub blinded: String,
    pub amount_msat: u64,
    pub kit_id: String,
    pub state: EntryState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum EntryState {
    /// In a kit, its secrets here: the note's spend key and blinding key, hex.
    Issued { secret_key: String, blinding_key: String },
    /// A phone's charge that pays to it was ingested: its secrets are in that queue entry. Kept
    /// after its kit is reclaimed: how a charge sent again is known once the sender has settled
    /// it out of the queue.
    Used { txid: String },
    /// Its kit's redeem window passed unused, secrets wiped: what an earlier build kept. The next
    /// kit call drops it.
    Reclaimed,
}

/// The ledger, saved like the queue (0600, fsync, rename, fsync of the directory); every change
/// goes through [`PoolLedger::commit`].
pub struct PoolLedger {
    path: PathBuf,
    pub file: PoolFile,
    fault: Option<usize>,
}

impl PoolLedger {
    pub fn open(data_dir: &Path) -> Result<Self> {
        let path = data_dir.join(POOL_FILE);
        let file: PoolFile = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).with_context(|| format!("parsing {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PoolFile { version: POOL_VERSION, ..Default::default() },
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        if file.version > POOL_VERSION {
            bail!("{} has version {}, this build understands {POOL_VERSION}", path.display(), file.version);
        }
        Ok(Self { path, file, fault: None })
    }

    /// Change the ledger with `f` and save it; what is in memory changes only once it is on disk.
    pub fn commit<R>(&mut self, f: impl FnOnce(&mut PoolFile) -> R) -> Result<R> {
        let mut next = self.file.clone();
        let r = f(&mut next);
        if let Some(n) = self.fault {
            if n == 0 {
                self.fault = None;
                bail!("writing {} failed (an injected fault)", self.path.display());
            }
            self.fault = Some(n - 1);
        }
        write_private_json(&self.path, &next)?;
        self.file = next;
        Ok(r)
    }

    /// Tests: fail the write after the next `n` (0: the next one), once.
    #[doc(hidden)]
    pub fn fail_write_after(&mut self, n: Option<usize>) {
        self.fault = n;
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn kit(&self, kit_id: &str) -> Option<&KitRec> {
        self.file.kits.iter().find(|k| k.kit_id == kit_id)
    }
}

/// A crash between the queue's write and the ledger's: every pool entry a queued charge pays to
/// is that charge's, and its secrets are in the queue.
pub fn reconcile(queue: &Queue, pool: &mut PoolLedger) -> Result<usize> {
    let owed: Vec<(String, String)> =
        queue.file.charges.iter().flat_map(|c| c.pool.iter().map(|p| (p.blinded.clone(), c.txid.clone()))).collect();
    let behind = pool
        .file
        .entries
        .iter()
        .filter(|e| matches!(e.state, EntryState::Issued { .. }) && owed.iter().any(|(b, _)| *b == e.blinded))
        .count();
    let missing: Vec<_> = queue
        .file
        .charges
        .iter()
        .filter(|c| !c.pool.is_empty() && !pool.file.receipts.contains_key(&c.txid))
        .map(|c| (c.txid.clone(), receipt_digest(c)))
        .collect();
    if behind == 0 && missing.is_empty() {
        return Ok(0);
    }
    pool.commit(|f| {
        for e in &mut f.entries {
            if let (EntryState::Issued { .. }, Some((_, txid))) = (&e.state, owed.iter().find(|(b, _)| *b == e.blinded)) {
                e.state = EntryState::Used { txid: txid.clone() };
            }
        }
        f.receipts.extend(missing);
    })?;
    tracing::warn!("offline pool: {behind} entr(ies) of queued phone charges were still issued; marked used");
    Ok(behind)
}

/// What a kit and an ingest need of the till's federation.
#[derive(Clone)]
pub struct TillKeys {
    pub mint_version: MintVersion,
    pub federation_id: String,
    pub mint_id: ModuleInstanceId,
    pub tbs_pks: Tiered<AggregatePublicKey>,
    pub fee: MintFee,
    pub surplus_allowed: bool,
}

impl TillKeys {
    pub fn of(w: &crate::wallet::Wallet) -> Self {
        Self {
            federation_id: w.federation_id().to_string(),
            mint_version: w.mint_version,
            mint_id: w.mint_id,
            tbs_pks: w.mint_cfg.tbs_pks.clone(),
            fee: w.mint_cfg.fee_consensus.clone(),
            surplus_allowed: w.surplus_allowed(),
        }
    }

    fn fee_msat(&self, a: u64) -> u64 {
        self.fee.fee(Amount::from_msats(a)).msats
    }

    /// The tiers a kit's pool covers: from the smallest note the planner gives the till
    /// (`plan::lowest_till_note`) to the largest at or below the phone's value cap.
    pub fn pool_tiers(&self, cap_msat: u64) -> Vec<u64> {
        let fee = |a: u64| self.fee_msat(a);
        let floors = self.fee.output_floors();
        let lowest = plan::lowest_till_note(&fee, floors.preferred).max(floors.minimum);
        self.tbs_pks.iter().map(|(a, _)| a.msats).filter(|t| t.is_power_of_two() && *t >= lowest && *t <= cap_msat).collect()
    }
}

// ------------------------------------------------------------------ kits

/// The kit for `phone_id` (`GET /v1/offline/kit`): the one it has while it is young and full
/// enough, or while the phone is at its cap of live kits (its tiers topped up if one ran low),
/// good for the kit lifetime from this fetch; else a new one. What is answered is in the ledger
/// first. Each call reclaims kits past their redeem window. `NotReady` without the registry's
/// certificate key.
#[allow(clippy::too_many_arguments)]
pub fn issue_kit(
    pool: &Mutex<PoolLedger>,
    keys: &TillKeys,
    cfg: &OfflineConfig,
    kits: &KitConfig,
    cert_key: Option<String>,
    header: Option<[u8; 80]>,
    phone_id: &str,
    now: u64,
) -> Result<Kit> {
    let Some(cert_key) = cert_key else {
        bail!(OfflineError::NotReady(
            "this till has no certificate key from the registry yet (it fetches one while online), so it cannot issue an offline kit"
                .into()
        ));
    };
    let mut pool = pool.lock().unwrap();
    reclaim(&mut pool, now)?;
    let live: Vec<&KitRec> = pool.file.kits.iter().filter(|k| k.phone_id == phone_id && !k.reclaimed && k.expires_at_ms > now).collect();
    let at_cap = live.len() >= MAX_LIVE_KITS;
    let newest = live.iter().max_by_key(|k| k.issued_at_ms).map(|k| (*k).clone());
    let kit = KitParts { keys, cfg, cert_key: &cert_key, header };
    let rec = match newest {
        Some(k) if at_cap => redeliver(&mut pool, k, &kit, kits, now, true)?,
        Some(k) if now.saturating_sub(k.issued_at_ms) < REDELIVER_WITHIN_MS && fewest_left(&pool, &k) >= REDELIVER_MIN_LEFT => {
            redeliver(&mut pool, k, &kit, kits, now, false)?
        }
        _ => mint_kit(&mut pool, &kit, kits, phone_id, now)?,
    };
    let kit = kit_of(&pool, &rec, keys, cfg, &cert_key, header);
    let len = serde_json::to_vec(&kit)?.len();
    if len > KIT_MAX_BYTES {
        bail!("the offline kit would be {len} bytes, more than {KIT_MAX_BYTES}");
    }
    Ok(kit)
}

/// Entries of `kit` still issued, in its emptiest tier.
fn fewest_left(pool: &PoolLedger, kit: &KitRec) -> usize {
    let mut per: std::collections::BTreeMap<u64, usize> = Default::default();
    for e in pool.file.entries.iter().filter(|e| e.kit_id == kit.kit_id) {
        let n = per.entry(e.amount_msat).or_default();
        if matches!(e.state, EntryState::Issued { .. }) {
            *n += 1;
        }
    }
    per.values().copied().min().unwrap_or(0)
}

/// The kit `rec` as a phone gets it: its entries still issued, and the till's keys, fees, caps
/// and header as they are now.
fn kit_of(pool: &PoolLedger, rec: &KitRec, keys: &TillKeys, cfg: &OfflineConfig, cert_key: &str, header: Option<[u8; 80]>) -> Kit {
    let mut tiers: Vec<PoolTier> = vec![];
    for e in pool.file.entries.iter().filter(|e| e.kit_id == rec.kit_id) {
        if !matches!(e.state, EntryState::Issued { .. }) {
            continue;
        }
        match tiers.iter_mut().find(|t| t.amount_msat == e.amount_msat) {
            Some(t) => t.blinded.push(e.blinded.clone()),
            None => tiers.push(PoolTier { amount_msat: e.amount_msat, blinded: vec![e.blinded.clone()] }),
        }
    }
    tiers.sort_by_key(|t| t.amount_msat);
    Kit {
        version: match keys.mint_version {
            MintVersion::V1 => 1,
            MintVersion::V2 => 2,
        },
        mint_version: keys.mint_version,
        kit_id: rec.kit_id.clone(),
        phone_id: rec.phone_id.clone(),
        federation_id: keys.federation_id.clone(),
        mint_instance_id: keys.mint_id,
        tbs_pks: keys.tbs_pks.iter().map(|(a, pk)| (a.msats.to_string(), pk.consensus_encode_to_hex())).collect(),
        fee_consensus: keys.fee.consensus_hex(),
        fee_headroom: cfg.fee_headroom,
        surplus_allowed: keys.surplus_allowed,
        cert_key: cert_key.to_owned(),
        cap_msat: cfg.cap_msat,
        cap_count: cfg.cap_count,
        issued_at_ms: rec.issued_at_ms,
        expires_at_ms: rec.expires_at_ms,
        block_header: header.map(hex::encode),
        pool: tiers,
    }
}

/// What every kit of this call carries besides its own record and pool.
struct KitParts<'a> {
    keys: &'a TillKeys,
    cfg: &'a OfflineConfig,
    cert_key: &'a str,
    header: Option<[u8; 80]>,
}

/// A new kit: [`KIT_DEPTH`] entries per tier, fewer if the kit would pass [`KIT_MAX_BYTES`].
fn mint_kit(pool: &mut PoolLedger, kit: &KitParts, kits: &KitConfig, phone_id: &str, now: u64) -> Result<KitRec> {
    let rec = KitRec {
        kit_id: hex::encode(rand::random::<[u8; 16]>()),
        phone_id: phone_id.to_owned(),
        issued_at_ms: now,
        expires_at_ms: now + kits.ttl_ms,
        redeem_until_ms: now + kits.ttl_ms + kits.grace_ms,
        reclaimed: false,
    };
    let entries = top_up(pool, &rec, kit)?;
    pool.commit(|f| {
        f.kits.push(rec.clone());
        f.entries.extend(entries);
    })?;
    Ok(rec)
}

/// The kit `rec` again, good for the kit lifetime from `now` and redeemed for the grace after
/// that (moved at most every [`REFRESH_STEP_MS`]); with `refill`, a kit with a tier under
/// [`REDELIVER_MIN_LEFT`] entries has every tier topped up to a new kit's depth, under its id. The
/// entries it already had stay, so the ledger grows only by what was used. Written before it is
/// answered.
fn redeliver(pool: &mut PoolLedger, mut rec: KitRec, kit: &KitParts, kits: &KitConfig, now: u64, refill: bool) -> Result<KitRec> {
    let moved = now.saturating_add(kits.ttl_ms) >= rec.expires_at_ms.saturating_add(REFRESH_STEP_MS);
    if moved {
        rec.expires_at_ms = now + kits.ttl_ms;
        rec.redeem_until_ms = rec.redeem_until_ms.max(rec.expires_at_ms + kits.grace_ms);
    }
    let fresh = if refill && fewest_left(pool, &rec) < REDELIVER_MIN_LEFT { top_up(pool, &rec, kit)? } else { vec![] };
    if moved || !fresh.is_empty() {
        if !fresh.is_empty() {
            tracing::info!("offline kit {} for phone {}: {} pool entries added to its tiers", rec.kit_id, rec.phone_id, fresh.len());
        }
        pool.commit(|f| {
            if let Some(r) = f.kits.iter_mut().find(|r| r.kit_id == rec.kit_id) {
                *r = rec.clone();
            }
            f.entries.extend(fresh);
        })?;
    }
    Ok(rec)
}

/// New entries that fill each of the pool's tiers in kit `rec` up to the depth a kit of them
/// holds: [`KIT_DEPTH`], fewer if the kit would pass [`KIT_MAX_BYTES`].
fn top_up(pool: &PoolLedger, rec: &KitRec, kit: &KitParts) -> Result<Vec<PoolRec>> {
    let tiers = kit.keys.pool_tiers(kit.cfg.cap_msat);
    if tiers.is_empty() {
        bail!("the federation has no note tier a kit's pool could hold");
    }
    // The kit's size: what it is with an empty pool, a tier's brackets, and 99 bytes an entry (its
    // 96 hex characters, quotes and a comma).
    let mut bare = kit_of(pool, rec, kit.keys, kit.cfg, kit.cert_key, kit.header);
    bare.pool = tiers.iter().map(|t| PoolTier { amount_msat: *t, blinded: vec![] }).collect();
    let base = serde_json::to_vec(&bare)?.len();
    let room = KIT_MAX_BYTES.saturating_sub(base + 1_024) / (tiers.len() * 99);
    let depth = KIT_DEPTH.min(room);
    if depth < KIT_DEPTH {
        tracing::warn!("offline kit: {} tiers fit {depth} entries each under {KIT_MAX_BYTES} bytes, not {KIT_DEPTH}", tiers.len());
    }
    if depth == 0 {
        bail!("an offline kit of {} tiers does not fit in {KIT_MAX_BYTES} bytes", tiers.len());
    }
    let mut have: HashMap<u64, usize> = HashMap::new();
    for e in pool.file.entries.iter().filter(|e| e.kit_id == rec.kit_id && matches!(e.state, EntryState::Issued { .. })) {
        *have.entry(e.amount_msat).or_default() += 1;
    }
    let mut entries = vec![];
    for t in &tiers {
        for _ in have.get(t).copied().unwrap_or(0)..depth {
            let kp = Keypair::new(SECP256K1, &mut rand::thread_rng());
            let bk = BlindingKey::random();
            entries.push(PoolRec {
                blinded: kit.keys.mint_version.blind(Nonce(kp.public_key()), bk).consensus_encode_to_hex(),
                amount_msat: *t,
                kit_id: rec.kit_id.clone(),
                state: EntryState::Issued { secret_key: hex::encode(kp.secret_bytes()), blinding_key: bk.consensus_encode_to_hex() },
            });
        }
    }
    Ok(entries)
}

/// Kits past their redeem window are reclaimed: each kit's record stays as its tombstone, and its
/// entries never used are dropped with their secrets (a charge naming one is refused all the
/// same). Entries a charge used stay.
fn reclaim(pool: &mut PoolLedger, now: u64) -> Result<()> {
    let due: HashSet<String> =
        pool.file.kits.iter().filter(|k| !k.reclaimed && k.redeem_until_ms <= now).map(|k| k.kit_id.clone()).collect();
    let stale = pool.file.entries.iter().any(|e| matches!(e.state, EntryState::Reclaimed));
    if due.is_empty() && !stale {
        return Ok(());
    }
    let before = pool.file.entries.len();
    pool.commit(|f| {
        for k in f.kits.iter_mut().filter(|k| due.contains(&k.kit_id)) {
            k.reclaimed = true;
        }
        f.entries.retain(|e| match e.state {
            EntryState::Used { .. } => true,
            EntryState::Issued { .. } => !due.contains(&e.kit_id),
            EntryState::Reclaimed => false,
        });
    })?;
    tracing::info!("offline pool: {} kit(s) reclaimed, {} unused entries dropped", due.len(), before - pool.file.entries.len());
    Ok(())
}

// ------------------------------------------------------------------ ingest

/// What became of one charge a phone sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ingested {
    pub txid: String,
    /// `queued` (now the till's), `already` (it had it), or `refused`.
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// A refusal for now (the till could not write it): the phone sends it again later.
    pub retry: bool,
}

impl Ingested {
    fn ok(txid: &str, status: &'static str) -> Self {
        Self { txid: txid.to_owned(), status, code: None, detail: None, retry: false }
    }

    fn refused(txid: &str, code: &'static str, detail: String, retry: bool) -> Self {
        Self { txid: txid.to_owned(), status: "refused", code: Some(code), detail: Some(detail), retry }
    }
}

/// A charge a phone sent, as its signed bytes say.
struct Checked {
    unsigned_hex: String,
    till_msat: u64,
    fees_msat: u64,
    fee_margin_msat: u64,
    hold: Option<String>,
}

/// Take `charges` from phone `phone_id` into the till's queue (`POST /v1/offline/charges`).
/// Each is checked from its signed bytes alone: no federation, no registry. A charge whose txid
/// the queue or the ledger has is `already`; those that check are queued with the till's secrets
/// for their pool outputs, then their pool entries are marked used (one write of each file for
/// the whole request), then their sales are recorded.
pub fn ingest(
    queue: &Mutex<Queue>,
    pool: &Mutex<PoolLedger>,
    keys: &TillKeys,
    sales: &Mutex<SalesStore>,
    phone_id: &str,
    charges: Vec<Value>,
    now: u64,
) -> Vec<Ingested> {
    let decoders = keys.mint_version.decoders(keys.mint_id);
    // The bytes of each, checked with no lock held.
    let checked: Vec<Result<(OfflineCharge, Checked), Ingested>> = charges
        .into_iter()
        .map(|v| {
            let hint = v.get("txid").and_then(Value::as_str).unwrap_or_default().to_owned();
            let c = serde_json::from_value::<OfflineCharge>(v)
                .map_err(|e| Ingested::refused(&hint, "bad_charge", format!("not an offline charge: {e}"), false))?;
            match check(&c, keys, &decoders) {
                Ok(x) => Ok((c, x)),
                Err((code, detail)) => Err(Ingested::refused(&c.txid, code, detail, false)),
            }
        })
        .collect();
    let mut results: Vec<Ingested> = vec![];
    // Charges whose sale to record, in order, each with whether it stands or falls with the
    // queue's write (taken by this request, or the same charge again within it).
    let mut record: Vec<(OfflineCharge, bool)> = vec![];
    // The answers that stand or fall with that write.
    let mut pending: Vec<usize> = vec![];
    {
        // The queue's lock, then the ledger's: the order every writer of both keeps.
        let mut q = queue.lock().unwrap();
        let mut pl = pool.lock().unwrap();
        let mut taken: Vec<OfflineCharge> = vec![];
        for item in checked {
            let (c, x) = match item {
                Ok(p) => p,
                Err(r) => {
                    results.push(r);
                    continue;
                }
            };
            match decide(&q, &pl, &taken, phone_id, c, x, now) {
                Decision::Already(entry) => {
                    let this_request = taken.iter().any(|t| t.txid == entry.txid);
                    if this_request {
                        pending.push(results.len());
                    }
                    results.push(Ingested::ok(&entry.txid, "already"));
                    record.push((entry, this_request));
                }
                Decision::Settled(txid) => results.push(Ingested::ok(&txid, "already")),
                Decision::Refused(r) => results.push(r),
                Decision::Take(entry) => {
                    pending.push(results.len());
                    results.push(Ingested::ok(&entry.txid, "queued"));
                    record.push((entry.clone(), true));
                    taken.push(entry);
                }
            }
        }
        if !taken.is_empty() {
            let r = q.commit(|f| {
                for e in &taken {
                    f.charges.push(e.clone());
                    for i in &e.inputs {
                        if !f.spent.contains(&i.nonce) {
                            f.spent.push(i.nonce.clone());
                        }
                    }
                }
            });
            match r {
                Ok(()) => {
                    let used: HashMap<&str, &str> =
                        taken.iter().flat_map(|e| e.pool.iter().map(|p| (p.blinded.as_str(), e.txid.as_str()))).collect();
                    let r = pl.commit(|f| {
                        f.receipts.extend(taken.iter().map(|c| (c.txid.clone(), receipt_digest(c))));
                        for e in f.entries.iter_mut() {
                            if let Some(txid) = used.get(e.blinded.as_str()) {
                                e.state = EntryState::Used { txid: (*txid).to_owned() };
                            }
                        }
                    });
                    if let Err(e) = r {
                        // The queue has the charges and their secrets: the ledger catches up when it
                        // is next opened.
                        tracing::warn!("{} phone charge(s) queued, their pool entries not yet marked used: {e:#}", taken.len());
                    }
                }
                Err(e) => {
                    // Nothing was queued: each is refused for now, and the phone sends it again.
                    let detail = format!("{e:#}");
                    for i in &pending {
                        results[*i] = Ingested::refused(&results[*i].txid, "internal", detail.clone(), true);
                    }
                    record.retain(|(_, written)| !written);
                }
            }
        }
    }
    // A repeat after an answer that was lost records the sale too, if it was not recorded.
    for (c, _) in &record {
        record_sale(sales, c, phone_id);
    }
    results
}

/// What becomes of one checked charge, given the queue, the ledger and the charges this request
/// takes before it.
enum Decision {
    Already(OfflineCharge),
    Settled(String),
    Refused(Ingested),
    Take(OfflineCharge),
}

fn decide(q: &Queue, pl: &PoolLedger, taken: &[OfflineCharge], phone_id: &str, c: OfflineCharge, checked: Checked, now: u64) -> Decision {
    let refused = |code, detail| Decision::Refused(Ingested::refused(&c.txid, code, detail, false));
    // Verify every pool output belongs to this phone, including on replays.
    let mut entries = Vec::with_capacity(c.pool.len());
    for p in &c.pool {
        let Some(e) = pl.file.entries.iter().find(|e| e.blinded == p.blinded) else {
            return refused("pool_entry_unknown", "A pool output was never issued here or has expired.".into());
        };
        let Some(kit) = pl.kit(&e.kit_id).filter(|k| k.phone_id == phone_id) else {
            return refused("pool_entry_unknown", "A pool output was issued to another phone.".into());
        };
        if e.amount_msat != p.amount_msat {
            return refused("bad_charge", "A pool output has a different denomination.".into());
        }
        entries.push((p, e, kit));
    }
    let receipt = receipt_digest(&c);
    if let Some(entry) = q.file.charges.iter().chain(taken).find(|x| x.txid == c.txid) {
        return if receipt_digest(entry) == receipt {
            Decision::Already(entry.clone())
        } else {
            refused("receipt_conflict", "The charge differs from the saved receipt.".into())
        };
    }
    if entries.iter().all(|(_, e, _)| matches!(&e.state,EntryState::Used {txid} if txid == &c.txid)) {
        return match pl.file.receipts.get(&c.txid) {
            Some(saved) if *saved == receipt => Decision::Settled(c.txid.clone()),
            Some(_) => refused("receipt_conflict", "The charge differs from the saved receipt.".into()),
            None => Decision::Refused(Ingested::refused(
                &c.txid,
                "legacy_receipt",
                "The older till kept no exact receipt. Keep this payment for reconciliation.".into(),
                true,
            )),
        };
    }
    let mut host = vec![];
    for (p, e, kit) in entries {
        let reused = q.file.charges.iter().chain(taken).any(|x| x.txid != c.txid && x.pool.iter().any(|y| y.blinded == p.blinded));
        match &e.state {
            EntryState::Used { .. } => return refused("pool_entry_reused", format!("pool entry {} paid another charge", p.blinded)),
            _ if reused => return refused("pool_entry_reused", format!("pool entry {} paid another charge", p.blinded)),
            EntryState::Issued { secret_key, blinding_key } if kit.redeem_until_ms > now => host.push(HostPending {
                amount_msat: p.amount_msat,
                secret_key: secret_key.clone(),
                blinding_key: blinding_key.clone(),
                kind: HostKind::Till,
                group: c.txid.clone(),
                out_idx: Some(p.out_idx),
            }),
            EntryState::Issued { .. } | EntryState::Reclaimed => {
                return refused("pool_entry_expired", format!("pool entry {}'s kit {} is past its redeem window", p.blinded, kit.kit_id));
            }
        }
    }
    let spent_before = |n: &String| q.file.spent.contains(n) || taken.iter().any(|t| t.inputs.iter().any(|i| i.nonce == *n));
    if let Some(i) = c.inputs.iter().find(|i| spent_before(&i.nonce)) {
        tracing::warn!(
            "phone charge {}: note {} was already taken offline here; the registry decides which is a double spend",
            c.txid,
            i.nonce
        );
    }
    Decision::Take(OfflineCharge {
        state: ChargeState::Queued,
        unsigned_hex: checked.unsigned_hex,
        signed_at: signed_time(&c),
        host,
        till_msat: checked.till_msat,
        overpay_msat: checked.till_msat - c.price_msat,
        fees_msat: checked.fees_msat,
        fee_margin_msat: checked.fee_margin_msat,
        detail: checked.hold,
        synced: false,
        ..c
    })
}

fn signed_time(c: &OfflineCharge) -> u64 {
    if c.signed_at == 0 { c.ts_unix_ms } else { c.signed_at }
}

fn receipt_digest(c: &OfflineCharge) -> String {
    use fedimint_core::bitcoin::hashes::sha256;
    let claims = (&c.signed_hex, &c.short_id, &c.client_ref, &c.inputs, &c.change, &c.pool, c.price_msat, c.ts_unix_ms, signed_time(c));
    sha256::Hash::hash(&serde_json::to_vec(&claims).expect("receipt consists of JSON values")).to_string()
}

/// The sale of a phone's charge, `offline` as the till's own; a `client_ref` the ledger has under
/// another transaction is dropped (with a warning) rather than the sale.
fn record_sale(sales: &Mutex<SalesStore>, c: &OfflineCharge, phone_id: &str) {
    let rec = SaleRec {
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
        warnings: vec![format!("taken offline by phone {phone_id}")],
        offline: true,
        double_spent: false,
        rejected: false,
        short_id: Some(c.short_id.clone()),
    };
    let mut s = sales.lock().unwrap();
    if let Err(e) = s.append(rec.clone()) {
        tracing::warn!("phone charge {}: {e:#}; recorded without its client_ref", c.txid);
        if let Err(e) = s.append(SaleRec { client_ref: None, ..rec }) {
            tracing::warn!("phone charge {}: sale not recorded: {e:#}", c.txid);
        }
    }
}

type Refusal = (&'static str, String);

/// The charge as its signed bytes say, checked against everything it declares: the txid, its
/// inputs (mint notes of this till's federation, each with its card's signature over the txid),
/// and each output either declared change (`blind(nonce, blinding key)`) or a pool entry, at its
/// index. A valid signed charge whose fees have changed remains on hold until its signed budget is sufficient.
fn check(c: &OfflineCharge, keys: &TillKeys, decoders: &ModuleDecoderRegistry) -> Result<Checked, Refusal> {
    let bad = |m: String| ("bad_charge", m);
    let signed = c.signed_hex.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| bad("no signed transaction".into()))?;
    let mut tx =
        Transaction::consensus_decode_hex(signed, decoders).map_err(|e| bad(format!("the signed transaction does not decode: {e}")))?;
    let txid = tx.tx_hash();
    if txid.to_string() != c.txid {
        return Err(bad(format!("the signed transaction is {txid}, not {}", c.txid)));
    }
    if c.short_id.len() != 8 || !c.short_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad("short_id is not 8 hex characters".into()));
    }
    if c.client_ref.as_deref().is_some_and(|r| r.is_empty() || r.len() > fedimint_card_pos_core::charge::MAX_CLIENT_REF || !r.is_ascii()) {
        return Err(bad("client_ref is not 1 to 128 ASCII characters".into()));
    }
    let TransactionSignature::NaiveMultisig(sigs) = &tx.signatures else { return Err(bad("not signed by the card".into())) };
    if tx.inputs.is_empty() || sigs.len() != tx.inputs.len() || c.inputs.len() != tx.inputs.len() {
        return Err(bad(format!("{} inputs, {} signatures, {} declared", tx.inputs.len(), sigs.len(), c.inputs.len())));
    }
    let reg = ModuleRegistry::default();
    let msg = Message::from_digest(txid.to_byte_array());
    let mut nonces = HashSet::new();
    let mut slots = HashSet::new();
    let mut output_nonces = HashSet::new();
    for ((input, sig), declared) in tx.inputs.iter().zip(sigs).zip(&c.inputs) {
        let (amount, nonce, signature) = keys
            .mint_version
            .read_input(keys.mint_id, input)
            .ok_or_else(|| bad("an input that is not a note of this till's mint".into()))?;
        let nonce_hex = hex::encode(nonce.0.serialize());
        if amount.msats != declared.amount_msat || nonce_hex != declared.nonce || signature.consensus_encode_to_hex() != declared.signature
        {
            return Err(bad(format!("input {nonce_hex} is not what the charge declares")));
        }
        if nonce_for(XOnlyPublicKey::from(nonce.0)) != nonce || !nonces.insert(nonce.0) || !slots.insert(declared.slot) {
            return Err(bad("input nonces and card slots must be unique".into()));
        }
        let pk = keys
            .tbs_pks
            .tier(&amount)
            .map_err(|_| ("bad_note", format!("{} msat is not a denomination of this federation", amount.msats)))?;
        if !keys.mint_version.verify(nonce, signature, *pk) {
            return Err(("bad_note", format!("note {nonce_hex}'s federation signature does not verify")));
        }
        let key = XOnlyPublicKey::from(nonce.0);
        if SECP256K1.verify_schnorr(sig, &msg, &key).is_err() {
            return Err(("bad_signature", format!("the card's signature for note {nonce_hex} does not verify")));
        }
    }
    if c.pool.is_empty() || tx.outputs.len() != c.change.len() + c.pool.len() {
        return Err(bad(format!("{} outputs, {} change and {} pool declared", tx.outputs.len(), c.change.len(), c.pool.len())));
    }
    let mut till_msat = 0u64;
    for (i, output) in tx.outputs.iter().enumerate() {
        let (amount, blinded) = keys
            .mint_version
            .read_output(keys.mint_id, output)
            .ok_or_else(|| bad(format!("output {i} is not a note of this till's mint")))?;
        let i = i as u64;
        let amount = amount.msats;
        if !output_nonces.insert(blinded.consensus_encode_to_hex()) || keys.tbs_pks.tier(&Amount::from_msats(amount)).is_err() {
            return Err(bad(format!("output {i} repeats a blinded nonce or uses an unknown denomination")));
        }
        let ok = if let Some(ch) = c.change.iter().find(|ch| ch.out_idx == i) {
            let nonce = PublicKey::from_str(&ch.nonce).map(Nonce).map_err(|_| bad(format!("change {i}'s nonce")))?;
            let bk = BlindingKey::consensus_decode_hex(&ch.blinding_key, &reg).map_err(|_| bad(format!("change {i}'s blinding key")))?;
            if !nonces.insert(nonce.0) || !slots.insert(ch.slot) || ch.nonce != hex::encode(nonce.0.serialize()) {
                return Err(bad("change nonces and card slots must be unique and canonical".into()));
            }
            ch.amount_msat == amount && keys.mint_version.blind(nonce, bk) == blinded && nonce_for(XOnlyPublicKey::from(nonce.0)) == nonce
        } else if let Some(p) = c.pool.iter().find(|p| p.out_idx == i) {
            till_msat = till_msat.checked_add(amount).ok_or_else(|| bad("till output total exceeds the amount range".into()))?;
            p.amount_msat == amount && p.blinded == blinded.consensus_encode_to_hex()
        } else {
            false
        };
        if !ok {
            return Err(bad(format!("output {i} is neither the change nor the pool entry the charge declares")));
        }
    }
    if c.price_msat == 0 || c.price_msat > till_msat {
        return Err(bad(format!("a price of {} msat for {till_msat} msat to the till", c.price_msat)));
    }
    let funding = coverage(c, keys).map_err(bad)?;
    tx.signatures = TransactionSignature::NaiveMultisig(vec![]);
    Ok(Checked {
        unsigned_hex: tx.consensus_encode_to_hex(),
        till_msat,
        fees_msat: funding.fees,
        fee_margin_msat: funding.margin,
        hold: funding.hold,
    })
}

/// Old queues may predate the full ingest checks. Recheck a phone's signed declarations before
/// letting any reported transaction reach the registry; direct till charges use its local wallet outputs.
pub(crate) fn report_coverage(c: &OfflineCharge, keys: &TillKeys) -> Result<Coverage, String> {
    if !c.pool.is_empty() {
        let checked = check(c, keys, &keys.mint_version.decoders(keys.mint_id)).map_err(|(_, detail)| detail)?;
        if c.till_msat != checked.till_msat || c.unsigned_hex != checked.unsigned_hex {
            return Err("saved charge disagrees with signed transaction".into());
        }
        return Ok(Coverage { fees: checked.fees_msat, margin: checked.fee_margin_msat, hold: checked.hold });
    }
    coverage(c, keys)
}

/// Compare signed face values with the wallet's current schedule. Insufficient fees, obsolete
/// output floors and exact-balance policies can all change while the phone is disconnected.
pub(crate) struct Coverage {
    pub fees: u64,
    pub margin: u64,
    pub hold: Option<String>,
}

fn coverage(c: &OfflineCharge, keys: &TillKeys) -> Result<Coverage, String> {
    let add = |total: u64, amount: u64| total.checked_add(amount).ok_or_else(|| "charge amount exceeds the supported range".to_owned());
    let mut ins = 0u64;
    let mut outs = 0u64;
    let mut fees = 0u64;
    for i in &c.inputs {
        ins = add(ins, i.amount_msat)?;
        fees = add(fees, keys.fee_msat(i.amount_msat))?;
    }
    let mut below_floor = false;
    let floor = keys.fee.output_floors().minimum;
    let outputs = c
        .change
        .iter()
        .map(|ch| ch.amount_msat)
        .chain(c.pool.iter().map(|p| p.amount_msat))
        .chain(c.host.iter().filter(|_| c.pool.is_empty()).map(|h| h.amount_msat));
    for amount in outputs {
        outs = add(outs, amount)?;
        fees = add(fees, keys.fee_msat(amount))?;
        below_floor |= amount < floor;
    }
    let budget = ins.checked_sub(outs).ok_or_else(|| "outputs exceed signed inputs".to_owned())?;
    let margin = budget.saturating_sub(fees);
    let hold = (below_floor || budget < fees || (!keys.surplus_allowed && budget != fees)).then(|| {
        "Awaiting a compatible federation fee schedule. The signed payment is retained and no merchant credit has been recorded.".to_owned()
    });
    Ok(Coverage { fees, margin, hold })
}

//! POS quotes are bound to the card's full slot-zero key and the sale reference. The
//! final guard is inside the spending planner, before change preparation or signing.
use super::*;
use crate::state::{StateStore, write_private_json};
use fedimint_card_host_card::{SlotState, is_change_slot};
use fedimint_core::bitcoin::hashes::{Hash as _, sha256};
use serde::{Deserialize, Serialize};

const LIFE: u64 = 5 * 60 * 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Terms {
    price_msat: u64,
    debit_msat: u64,
    overpaid_msat: u64,
    fees_msat: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Quote {
    quote_id: String,
    client_ref: String,
    card: String,
    expires: u64,
    #[serde(default)]
    transaction: Option<String>,
    terms: Terms,
}

pub(crate) struct Approval {
    quote: Quote,
    path: PathBuf,
}

#[derive(Debug)]
pub(crate) struct Changed(&'static str);
impl std::fmt::Display for Changed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Changed {}
impl Changed {
    pub(crate) fn reply(&self) -> Reply {
        Reply::fail(409, self.0, "review a fresh quote before paying")
    }
}

impl Approval {
    pub(crate) fn authorize(&self, price_msat: u64, debit_msat: u64, overpaid_msat: u64, fees_msat: u64) -> Result<()> {
        if self.quote.terms != (Terms { price_msat, debit_msat, overpaid_msat, fees_msat }) {
            return Err(Changed("quote_changed").into());
        }
        self.check_fresh()
    }

    pub(crate) fn id(&self) -> &str {
        &self.quote.quote_id
    }

    pub(crate) fn check_fresh(&self) -> Result<()> {
        if self.quote.transaction.is_some() {
            return Err(Changed("quote_already_used").into());
        }
        if now_ms() >= self.quote.expires {
            return Err(Changed("quote_expired").into());
        }
        Ok(())
    }

    pub(crate) fn check_card(&self, cw: &mut CardWallet) -> Result<()> {
        if on_card(|| cw.card.get_pub(0))?.to_string() != self.quote.card {
            return Err(Changed("quote_wrong_card").into());
        }
        Ok(())
    }

    pub(crate) fn bind_transaction(&self, txid: &str) -> Result<()> {
        match self.quote.transaction.as_deref() {
            Some(bound) if bound == txid => return Ok(()),
            Some(_) => return Err(Changed("quote_already_used").into()),
            None => {}
        }
        let mut bound = self.quote.clone();
        bound.transaction = Some(txid.to_string());
        write_private_json(&self.path, &bound)
    }

    pub(crate) fn check_pending(&self, p: &crate::state::PendingTx) -> Result<()> {
        let approved = &self.quote;
        let debit = p.spent.iter().map(|(_, n)| *n).sum::<u64>().checked_sub(p.change.iter().map(|(_, n)| *n).sum());
        anyhow::ensure!(
            p.client_ref.as_deref() == Some(approved.client_ref.as_str())
                && p.quoted_signing.as_ref().is_some_and(|s| s.quote_id == approved.quote_id)
                && approved.transaction.as_ref().is_none_or(|id| id == &p.txid)
                && debit == Some(approved.terms.debit_msat)
                && p.price_msat == approved.terms.price_msat
                && p.fees_msat == approved.terms.fees_msat
                && p.overpay_msat == approved.terms.overpaid_msat,
            "recorded transaction does not match quote authorization"
        );
        Ok(())
    }

    fn receipt(&self, sales: &Arc<Mutex<SalesStore>>) -> Option<Reply> {
        let lock = sales.lock().unwrap();
        let sale = lock.find_ref(&self.quote.client_ref)?;
        let terms = &self.quote.terms;
        let debit = sale.inputs.iter().map(|n| n.msat).sum::<u64>().checked_sub(sale.change.iter().map(|n| n.msat).sum());
        let credit = terms.price_msat.checked_add(terms.overpaid_msat)?;
        let gross = lock.file.wallet_credits.get(&sale.txid).map_or(sale.received_msat, |c| c.notes_msat);
        if sale.offline
            || sale.rejected
            || sale.double_spent
            || gross > credit
            || (!sale.collection_pending && gross != credit)
            || self.quote.transaction.as_deref() != Some(sale.txid.as_str())
            || sale.price_msat != terms.price_msat
            || sale.overpaid_msat != terms.overpaid_msat
            || sale.fees_msat != terms.fees_msat
            || debit != Some(terms.debit_msat)
        {
            return Some(Reply::fail(409, "conflict", "the recorded sale does not match this quote"));
        }
        Some(Reply::ok(charge_body(&lock, sale, &sale.warnings, sale.duration_ms)))
    }
}

fn file(dir: &Path, cref: &str) -> PathBuf {
    dir.join("charge-quotes").join(format!("{}.json", sha256::Hash::hash(cref.as_bytes())))
}

pub(crate) fn reserved(dir: &Path, cref: &str) -> bool {
    // If the ledger is inaccessible, refuse legacy charging of a potentially reserved ref.
    file(dir, cref).try_exists().unwrap_or(true)
}

fn load(path: &Path) -> Result<Option<Quote>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuoteBody {
    price_msat: u64,
    client_ref: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmBody {
    price_msat: u64,
    client_ref: String,
    quote_id: String,
    debit_msat: u64,
    pin: String,
}

pub(super) struct Request {
    price: u64,
    cref: String,
    confirm: Option<(String, u64, Vec<u8>)>,
}

pub(super) async fn quote(State(h): State<TillHandle>, headers: HeaderMap, body: Bytes) -> Reply {
    let Ok(v) = serde_json::from_slice::<QuoteBody>(&body) else {
        return Reply::fail(400, "bad_request", "expected a price and sale reference");
    };
    dispatch(&h, &headers, Request { price: v.price_msat, cref: v.client_ref, confirm: None }).await
}

pub(super) async fn confirm(State(h): State<TillHandle>, headers: HeaderMap, body: Bytes) -> Reply {
    let Ok(v) = serde_json::from_slice::<ConfirmBody>(&body) else {
        return Reply::fail(400, "bad_request", "expected confirmed quote terms and card PIN");
    };
    if v.quote_id.is_empty()
        || v.quote_id.len() > 128
        || v.debit_msat < v.price_msat
        || !(PIN_MIN..=PIN_MAX).contains(&v.pin.len())
        || !v.pin.bytes().all(|b| b.is_ascii_digit())
    {
        return Reply::fail(400, "bad_request", "invalid quote confirmation");
    }
    dispatch(
        &h,
        &headers,
        Request { price: v.price_msat, cref: v.client_ref, confirm: Some((v.quote_id, v.debit_msat, v.pin.into_bytes())) },
    )
    .await
}

async fn dispatch(h: &TillHandle, headers: &HeaderMap, req: Request) -> Reply {
    if let Some(r) = validate_price(req.price) {
        return r;
    }
    if req.cref.is_empty() || req.cref.len() > MAX_CLIENT_REF {
        return Reply::fail(400, "bad_request", "invalid sale reference");
    }
    let link = match link_of(h, headers) {
        Ok(Some(link)) => link,
        Ok(None) => return Reply::fail(400, "card_link_required", "connect the card to the till"),
        Err(e) => return e,
    };
    if let Some(r) = h.conn.lock().unwrap().refusal() {
        return r;
    }
    let closed = req.confirm.is_some();
    // A busy actor must never replay a ledger row by reference alone: only the actor
    // can verify the quote id, full card key and exact financial terms.
    let r = run_job(h, None, |reply| Job::Quoted { req, link: link.clone(), reply }).await;
    if closed {
        link.close();
    }
    r
}

pub(super) async fn run(
    cw: &mut CardWallet,
    ops: Option<&Ops>,
    opener: &CardOpener,
    link: &Link,
    sales: &Arc<Mutex<SalesStore>>,
    dir: &Path,
    req: Request,
) -> Reply {
    // A phone eCash sale's reference is never quoted or charged to a card. Checked in the actor at
    // both the quote and the confirm, so a receipt written while a quote was open stops its charge.
    if crate::pos_ecash::reserved(dir, &req.cref) {
        return crate::pos_ecash::reserved_reply();
    }
    let path = file(dir, &req.cref);
    let existing = match load(&path) {
        Ok(q) => q,
        Err(e) => return error_reply(&e),
    };
    let pk = match on_card(|| {
        cw.card = open_for(opener, Some(link))?;
        fedimint_card_host_card::require_holder_pin(cw.card.as_mut())?;
        cw.card.get_pub(0)
    }) {
        Ok(pk) => pk,
        Err(e) => return error_reply(&e),
    };
    let card = pk.to_string();
    let short = crate::ops::short_id_of(&pk);
    if let Some(q) = &existing
        && (q.card != card || q.client_ref != req.cref || q.terms.price_msat != req.price)
    {
        return Reply::fail(409, "quote_changed", "the sale reference belongs to a different card or price");
    }
    if let Some((id, debit, pin)) = req.confirm {
        let Some(q) = existing else { return Changed("quote_unknown").reply() };
        if id != q.quote_id || debit != q.terms.debit_msat {
            return Changed("quote_changed").reply();
        }
        let approval = Approval { quote: q, path };
        if let Some(r) = approval.receipt(sales) {
            return r;
        }
        // Use the card's own file, never a best-effort scan of all card files. I/O or
        // decode failure is unknown, not permission to build a replacement transaction.
        let previous = match ops {
            Some(o) => match StateStore::open(o.card_path(&short)) {
                Ok(store) => store.state.pending_txs.iter().find(|p| p.client_ref.as_deref() == Some(&req.cref)).cloned(),
                Err(e) => return error_reply(&e),
            },
            None => cw.pending_for_ref(&req.cref).cloned(),
        };
        let recovering = approval.quote.transaction.is_some() || previous.as_ref().is_some_and(|p| p.quoted_signing.is_some());
        if !online(cw).await {
            return Reply::fail(503, "offline", "quoted payments require an online federation");
        }
        if !recovering {
            if let Err(e) = approval.check_fresh() {
                return guarded_error(&e);
            }
            if previous.is_some() {
                return Reply::fail(409, "conflict", "this sale reference is already in use");
            }
            // Scope and compare the fresh read-only snapshot before maintenance can touch
            // the card or consume a PIN attempt. The planner rechecks the actual inputs again.
            match plan_quote(cw, ops, &short, &card, req.price).await {
                Ok(terms) if terms == approval.quote.terms => {}
                Ok(_) => return Changed("quote_changed").reply(),
                Err(e) if e.downcast_ref::<crate::plan::PlanError>().is_some() => return Changed("quote_changed").reply(),
                Err(e) => return guarded_error(&e),
            }
        }
        cw.pin = Some(pin);
        let base = match ops {
            Some(o) => {
                let attached = if recovering {
                    // Recovering skips card maintenance. Any resumed signing still requires
                    // fresh proof for the original quote's full card identity and approved debit.
                    async {
                        o.check_cert_key(cw).await;
                        let trust = cw.trusted_card()?;
                        anyhow::ensure!(trust.slot0().to_string() == approval.quote.card, "wrong card for quote recovery");
                        let operation = serde_json::to_vec(&("quote-recovery", &approval.quote.quote_id, debit))?;
                        on_card(|| trust.prove_presence(cw.card.as_mut(), &operation))?;
                        o.attach_matching(cw, &short, Some(&trust.identity())).await
                    }
                    .await
                } else {
                    o.attach(cw).await
                };
                match attached {
                    Ok(b) => Some(b),
                    Err(e) => return error_reply(&e),
                }
            }
            None => None,
        };
        ensure_hook(cw, sales);
        let r = if cw.store.state.slot_pubkey(0) != Some(approval.quote.card.as_str()) {
            Changed("quote_wrong_card").reply()
        } else if recovering {
            let p = cw.pending_for_ref(&req.cref).cloned();
            let mut issue = None;
            if let Some(p) = p
                && p.quoted_signing.is_some()
                && !p.submitted
            {
                if let Some(o) = ops {
                    o.check_cert_key(cw).await;
                }
                if let Err(e) = cw.resume_quoted_signing(p, &approval).await {
                    issue = Some(guarded_error(&e));
                }
            }
            match issue {
                Some(r) => r,
                None => {
                    let settled = settle(cw, &req.cref, req.price, sales).await;
                    sync_sales(cw, sales);
                    // Reload for the write-ahead interval between recording the exact
                    // transaction in the card file and binding its id in the quote file.
                    match load(&approval.path) {
                        Ok(Some(q)) => Approval { quote: q, path: approval.path.clone() }
                            .receipt(sales)
                            .or_else(|| settled.filter(|r| r.status != 200))
                            .unwrap_or_else(|| undecided_reply(approval.quote.transaction.as_deref())),
                        _ => undecided_reply(None),
                    }
                }
            }
        } else {
            charge_with_approval(cw, req.price, Some(req.cref), sales, Some(short), Some(&approval)).await
        };
        if let Some(b) = base {
            Ops::finish(cw, b).await;
        }
        return r;
    }
    if sales.lock().unwrap().find_ref(&req.cref).is_some() {
        return Reply::fail(409, "sale_exists", "look up this sale in the till ledger");
    }
    if let Some(q) = &existing
        && q.transaction.is_some()
    {
        return undecided_reply(q.transaction.as_deref());
    }
    if cw.store.state.pending_txs.iter().any(|p| p.client_ref.as_deref() == Some(&req.cref))
        || cw.store.state.tombstones.iter().any(|s| s.client_ref == req.cref)
        || ops.is_some_and(|o| o.card_for_ref(&req.cref).is_some())
    {
        return Reply::fail(409, "conflict", "recover the existing sale with this reference");
    }
    if !online(cw).await {
        return Reply::fail(503, "offline", "quoted payments require an online federation");
    }
    let terms = match plan_quote(cw, ops, &short, &card, req.price).await {
        Ok(t) => t,
        Err(e) => return error_reply(&e),
    };
    let q = match existing {
        Some(q) if now_ms() < q.expires && q.terms == terms => q,
        _ => Quote {
            quote_id: hex::encode(rand::random::<[u8; 16]>()),
            client_ref: req.cref,
            card,
            expires: now_ms() + LIFE,
            transaction: None,
            terms,
        },
    };
    if let Err(e) = write_private_json(&path, &q) {
        return error_reply(&e);
    }
    let mut body = serde_json::to_value(q.terms).expect("numeric quote");
    body["ok"] = true.into();
    body["quote_id"] = q.quote_id.into();
    Reply::ok(body)
}

fn guarded_error(e: &anyhow::Error) -> Reply {
    e.downcast_ref::<Changed>().map_or_else(|| error_reply(e), Changed::reply)
}

async fn online(cw: &CardWallet) -> bool {
    matches!(tokio::time::timeout(Duration::from_secs(3), cw.wallet.client.api().session_count()).await, Ok(Ok(_)))
}

async fn plan_quote(cw: &mut CardWallet, ops: Option<&Ops>, short: &str, pk: &str, price: u64) -> Result<Terms> {
    // Read the registry and card but do not run normal attach: it can renew slots, write
    // notes or use the PIN. Work with a separate state value so this preview writes no card state.
    let (state, extra) = if let Some(o) = ops {
        let remote = o.client.state(short).await?;
        anyhow::ensure!(remote.belongs_to(&cw.wallet.federation_id().to_string(), cw.wallet.mint_version), "wrong federation");
        anyhow::ensure!(remote.slots.iter().any(|s| s.slot == 0 && s.pubkey == pk), "the registry has a different slot-zero key");
        let mut snapshot = StateStore::open(o.card_path(short))?.state;
        anyhow::ensure!(
            snapshot.ops_outbox.is_empty() && snapshot.pending_txs.is_empty() && remote.open_txs.is_empty(),
            "card has outstanding operations; recover it before requesting a quote"
        );
        let extra = remote.unkeyed_slots.iter().filter(|s| !is_change_slot(**s)).count();
        let cert_key = crate::claim::read_cert_key(cw.store.path().parent().context("missing registry data directory")?)?;
        crate::ops::merge_checked(&mut snapshot, &remote, cert_key.as_deref());
        (snapshot, extra)
    } else {
        (cw.store.state.clone(), 0)
    };
    anyhow::ensure!(state.slot_pubkey(0) == Some(pk), "this card belongs to a different wallet");
    anyhow::ensure!(state.pending_txs.is_empty(), "recover the previous transaction before requesting a quote");
    let slots = on_card(|| cw.card.get_state())?;
    let notes: Vec<_> = state
        .live_notes()
        .into_iter()
        .filter(|n| {
            let slot = slots.states.get(usize::from(n.slot));
            slot == Some(&SlotState::Note) || (n.reg_sig.is_some() && matches!(slot, Some(SlotState::Keyed | SlotState::Change)))
        })
        .map(|n| n.amount_msat)
        .collect();
    let fee = cw.fee_fn();
    let plan = crate::plan::solve(&notes, price, state.free_slots().len() + extra, &fee, cw.wallet.mint_cfg.fee_consensus.output_floors())?;
    let inputs = plan.inputs.iter().map(|i| notes[*i]).sum::<u64>();
    let debit = inputs - plan.change.iter().sum::<u64>();
    let fees = plan.inputs.iter().map(|i| fee(notes[*i])).sum::<u64>() + plan.till.iter().chain(&plan.change).map(|n| fee(*n)).sum::<u64>();
    anyhow::ensure!(debit == price + plan.overpay + fees, "inconsistent charge plan");
    Ok(Terms { price_msat: price, debit_msat: debit, overpaid_msat: plan.overpay, fees_msat: fees })
}

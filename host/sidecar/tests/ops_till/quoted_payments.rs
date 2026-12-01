//! A private LAN-free shop: real POS HTTP/WebSocket handlers, the local registry,
//! a funded Fedimint test federation and the 4.x applet simulator. Every tap opens
//! a separate phone/card link. Reopening the till discards the actor and its RAM.
use super::*;
use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use fedimint_card_sidecar::till::{self, NoCard};
use fedimint_core::TransactionId;
use fedimint_core::bitcoin::hashes::Hash;
use futures::{SinkExt, StreamExt};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

const PRICE: u64 = 2_000;
const START: u64 = 1 << 21;
const Q: &str = "/v1/charge/quote";
const C: &str = "/v1/charge/confirm";
const POS_TOKEN: &str = "testpos000000000000000000000000000";
const PAY_TOKEN: &str = "testpay000000000000000000000000000";

struct Shop {
    _fed: FederationTest,
    reg: Registry,
    short: String,
    till: Till,
    card: Arc<Mutex<SoftCard>>,
    other: Arc<Mutex<SoftCard>>,
    prior_wallet_ops: HashSet<OperationId>,
}

impl Shop {
    async fn open() -> anyhow::Result<Option<Self>> {
        let Ok(url) = std::env::var("OPS_TEST_URL") else {
            eprintln!("skipped: no isolated OPS_TEST_URL");
            return Ok(None);
        };
        let url = reqwest::Url::parse(&url)?;
        anyhow::ensure!(
            url.scheme() == "http" && url.host_str().and_then(|h| IpAddr::from_str(h).ok()).is_some_and(|ip| ip.is_loopback()),
            "this suite only provisions an isolated loopback registry"
        );
        let fed = federation().await?;
        let reg = Registry::connect(&fed_id(&fed)).await?.expect("checked registry");
        let mut till = Till::new(&fed, &reg, "quoted POS private fixture", Amount::from_sats(10_000)).await?;
        let card = Rc::new(RefCell::new(SoftCard::v4()));
        let short = reg.provision(&card).await?;
        let other = Rc::new(RefCell::new(SoftCard::v4()));
        reg.provision(&other).await?;
        till.load(&card, &[START]).await?;
        till.cw.card = Box::new(NoCard);
        let prior_wallet_ops: HashSet<_> = till
            .cw
            .wallet
            .client
            .operation_log()
            .paginate_operations_rev(100, None)
            .await
            .into_iter()
            .map(|(key, _)| key.operation_id)
            .collect();
        tokio::time::timeout(Duration::from_secs(60), async {
            for &op in &prior_wallet_ops {
                while till.cw.wallet.client.has_active_states(op).await {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        })
        .await?;
        let share = |c: Rc<RefCell<SoftCard>>| Arc::new(Mutex::new(Rc::try_unwrap(c).ok().expect("detached setup").into_inner()));
        Ok(Some(Self { _fed: fed, reg, short, till, card: share(card), other: share(other), prior_wallet_ops }))
    }

    async fn run<T, F: Future<Output = T>>(&self, test: impl FnOnce(SocketAddr) -> F) -> anyhow::Result<T> {
        self.run_with_fault(None, test).await
    }

    async fn run_with_fault<T, F: Future<Output = T>>(
        &self,
        fault: Option<CrashPoint>,
        test: impl FnOnce(SocketAddr) -> F,
    ) -> anyhow::Result<T> {
        let root = self.till.dir.path();
        let mut cw = CardWallet::new(self.till.cw.wallet.clone(), StateStore::open(root.join("card_state.json"))?, Box::new(NoCard));
        cw.crash_point = fault;
        let ledger = SalesStore::open(root.join("sales.json"))?;
        let (h, actor) = till::new_with_ops(
            cw,
            "http://127.0.0.1:1".into(),
            ledger,
            Box::new(|| anyhow::bail!("a quoted sale always requires the phone")),
            Some(self.till.ops.clone()),
        )
        .await;
        let h = h.with_pos_token_everywhere(POS_TOKEN.into()).with_pay_token(Some(PAY_TOKEN.into()));
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = socket.local_addr()?;
        let server = tokio::spawn(async move {
            axum::serve(socket, till::router(h).into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
        });
        let outcome = tokio::select! {
            item = test(addr) => item,
            _ = actor => panic!("till stopped before its requests finished"),
        };
        server.abort();
        let _ = server.await;
        Ok(outcome)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cut {
    None,
    BeforeSign,
    AfterSign,
    LoseMerchantReply,
}

#[derive(Default, Debug)]
struct Trace {
    ins: Vec<u8>,
    // One entry for each actual successful signature observed on the simulated card,
    // even when the link is cut before the response can reach the handler.
    signatures: Vec<(u8, TransactionId)>,
}

async fn tap(addr: SocketAddr, path: &str, body: Value, card: Arc<Mutex<SoftCard>>, cut: Cut) -> anyhow::Result<(u16, Value, Trace)> {
    tap_with_headers(addr, path, body, card, cut, reqwest::header::HeaderMap::new()).await
}

async fn tap_with_headers(
    addr: SocketAddr,
    path: &str,
    body: Value,
    card: Arc<Mutex<SoftCard>>,
    cut: Cut,
    headers: reqwest::header::HeaderMap,
) -> anyhow::Result<(u16, Value, Trace)> {
    let mut ws_request = format!("ws://{addr}/v1/card/link").into_client_request()?;
    ws_request.headers_mut().insert("Authorization", format!("Bearer {POS_TOKEN}").parse()?);
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_request).await?;
    let ready: Value = serde_json::from_str(ws.next().await.unwrap()?.to_text()?)?;
    assert_eq!(ready["type"], "ready");
    let id = ready["link"].as_str().expect("paired link").to_owned();
    let (stop, mut stopped) = oneshot::channel::<()>();
    let phone = tokio::spawn(async move {
        let mut trace = Trace::default();
        loop {
            let next = tokio::select! {_ = &mut stopped => break, msg = ws.next() => msg};
            let Some(Ok(Message::Text(text))) = next else { break };
            let command: Value = serde_json::from_str(text.as_str())?;
            let apdu = hex::decode(command["apdu"].as_str().unwrap())?;
            let ins = apdu[1];
            trace.ins.push(ins);
            if cut == Cut::BeforeSign && ins == 0x12 {
                break;
            }
            let answer = softkit::answer(&mut card.lock().unwrap(), &apdu);
            if ins == 0x12 && answer.ends_with(&[0x90, 0]) {
                let digest = TransactionId::from_byte_array(apdu[5..37].try_into()?);
                trace.signatures.push((apdu[2], digest));
                if cut == Cut::AfterSign {
                    break;
                }
            }
            let reply = json!({"type": "rapdu", "id": command["id"], "rapdu": hex::encode(answer)});
            if ws.send(Message::Text(reply.to_string().into())).await.is_err() {
                break;
            }
        }
        let _ = ws.close(None).await;
        Ok::<_, anyhow::Error>(trace)
    });
    let response = reqwest::Client::new()
        .post(format!("http://{addr}{path}"))
        .bearer_auth(POS_TOKEN)
        .headers(headers)
        .header("X-Card-Link", id)
        .timeout(Duration::from_secs(130))
        .json(&body)
        .send()
        .await?;
    let status = response.status().as_u16();
    // Drop the HTTP response after the till committed, before the POS reads any
    // receipt bytes. Only a later attempt via a new HTTP connection can recover it.
    let body = if cut == Cut::LoseMerchantReply {
        drop(response);
        Value::Null
    } else {
        response.json::<Value>().await?
    };
    let _ = stop.send(());
    Ok((status, body, phone.await??))
}

fn request(cref: &str) -> Value {
    json!({"client_ref":cref,"price_msat":PRICE})
}

fn approval(cref: &str, q: &Value) -> Value {
    json!({"client_ref":cref,"price_msat":q["price_msat"],"quote_id":q["quote_id"],"debit_msat":q["debit_msat"],"pin":"1234"})
}

async fn get(addr: SocketAddr, path: &str) -> anyhow::Result<Value> {
    Ok(reqwest::Client::new().get(format!("http://{addr}{path}")).bearer_auth(POS_TOKEN).send().await?.error_for_status()?.json().await?)
}

async fn quote(shop: &Shop, addr: SocketAddr, cref: &str) -> anyhow::Result<Value> {
    let initial = shop.card.lock().unwrap().get_state()?;
    let bal = shop.till.cw.wallet.balance_msat().await?;
    let (status, q, trace) = tap(addr, Q, request(cref), shop.card.clone(), Cut::None).await?;
    assert_eq!(status, 200, "{q}; {trace:?}");
    assert!(trace.ins.contains(&0x11) && trace.ins.iter().all(|i| matches!(i, 0xa4 | 0xca | 0x11 | 0x16 | 0xc0)), "{trace:?}");
    let after = shop.card.lock().unwrap().get_state()?;
    assert_eq!(after.states, initial.states, "quote changed card slots");
    assert_eq!(after.wrong_tries, initial.wrong_tries, "quote used a PIN");
    assert_eq!(q["debit_msat"].as_u64().unwrap(), PRICE + q["overpaid_msat"].as_u64().unwrap() + q["fees_msat"].as_u64().unwrap());
    assert_eq!(shop.till.cw.wallet.balance_msat().await?, bal);
    assert!(open_txs(&shop.reg.state(&shop.short).await?).is_empty());
    Ok(q)
}

async fn economic_receipt(shop: &Shop, addr: SocketAddr, cref: &str, q: &Value, receipt: &Value, before: u64) -> anyhow::Result<()> {
    let debit = q["debit_msat"].as_u64().unwrap();
    assert_eq!(receipt["price_msat"], q["price_msat"]);
    let credit = q["price_msat"].as_u64().unwrap() + q["overpaid_msat"].as_u64().unwrap();
    let sum = |k: &str| receipt[k].as_array().unwrap().iter().map(|n| n["msat"].as_u64().unwrap()).sum::<u64>();
    assert_eq!(sum("inputs") - sum("change"), debit);
    assert_eq!(receipt["fees_msat"], q["fees_msat"]);
    assert_eq!(receipt["received_msat"], credit);
    assert_eq!(receipt["collection_pending"], false);
    let ledger = get(addr, "/v1/sales").await?;
    let rows = ledger["sales"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{ledger}");
    assert_eq!(rows[0]["client_ref"], cref);
    assert_eq!(rows[0]["txid"], receipt["txid"]);
    let state = shop.reg.state(&shop.short).await?;
    assert_eq!(live_msat(&state), START - debit, "registry card balance after change");
    assert!(open_txs(&state).is_empty());
    let wallet = &shop.till.cw.wallet;
    let new_ops = wallet
        .client
        .operation_log()
        .paginate_operations_rev(100, None)
        .await
        .into_iter()
        .filter(|(key, _)| !shop.prior_wallet_ops.contains(&key.operation_id))
        .collect::<Vec<_>>();
    assert_eq!(new_ops.len(), 1, "exactly one wallet operation collecting the merchant's notes");
    let op = new_ops[0].0.operation_id;
    let reissue_fee = wallet.client.get_operation_fees(op).await?.expect("wallet records its collection fee").get_bitcoin().msats;
    let after = wallet.balance_msat().await?;
    assert_eq!(receipt["wallet_credit_msat"].as_u64(), after.checked_sub(before));
    assert_eq!(rows[0]["wallet_credit_msat"], receipt["wallet_credit_msat"]);
    assert_eq!(rows[0]["received_msat"], credit);
    assert_eq!(after.checked_sub(before), Some(credit - reissue_fee), "one wallet credit net of its separate mint reissue fee");
    eprintln!(
        "verified wallet operation {:?}: module={}, gross={}msat, reissue_fee={}msat, net_credit={}msat",
        op,
        new_ops[0].1.operation_module_kind(),
        credit,
        reissue_fee,
        after - before
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn quoted_lost_reply_after_sign_and_restart_retries_the_identical_transaction() -> anyhow::Result<()> {
    let Some(shop) = Shop::open().await? else { return Ok(()) };
    let shop = &shop;
    let cref = "quoted-lost-signature";
    let before = shop.till.cw.wallet.balance_msat().await?;
    let (q, slot, digest) = shop
        .run(|addr| async move {
            let q = quote(shop, addr, cref).await?;
            let (status, body, trace) = tap(addr, C, approval(cref, &q), shop.card.clone(), Cut::AfterSign).await?;
            assert_ne!(status, 200, "{body}");
            assert_eq!(trace.signatures.len(), 1, "cut immediately after exactly one successful card signature: {trace:?}");
            let (slot, digest) = trace.signatures[0];
            let info = shop.card.lock().unwrap().get_slot(slot)?;
            assert_eq!(info.spent_hash, digest.to_byte_array(), "the card burned the exact intent before losing the reply");
            Ok::<_, anyhow::Error>((q, slot, digest))
        })
        .await??;
    let q = &q;
    let (retried_signs, balance_after_success) = shop
        .run(|addr| async move {
            let approve = approval(cref, q);
            let (wrong, _, wrong_trace) = tap(addr, C, approve.clone(), shop.other.clone(), Cut::None).await?;
            assert_ne!(wrong, 200);
            assert!(wrong_trace.signatures.is_empty());
            let (status, unread, retry) = tap(addr, C, approve, shop.card.clone(), Cut::LoseMerchantReply).await?;
            assert_eq!(status, 200, "restarted actor did not finish the original signed transaction: {retry:?}");
            assert_eq!(unread, Value::Null);
            assert!(retry.signatures.iter().all(|&(s, d)| s == slot && d == digest), "{retry:?}");
            let ledger = get(addr, "/v1/sales").await?;
            assert_eq!(ledger["sales"][0]["txid"], digest.to_string(), "{ledger}");
            Ok::<_, anyhow::Error>((retry.signatures.len(), shop.till.cw.wallet.balance_msat().await?))
        })
        .await??;
    // A second process restart, now after settlement but before the POS has read
    // any success receipt. The same approval can only retrieve the first sale.
    shop.run(|addr| async move {
        let (status,again,replay) = tap(addr,C,approval(cref,q),shop.card.clone(),Cut::None).await?;
        assert_eq!(status,200,"{again}"); assert_eq!(again["txid"],digest.to_string());
        assert!(replay.signatures.is_empty(),"{replay:?}");
        economic_receipt(shop,addr,cref,q,&again,before).await?;
        let card_after = live_msat(&shop.reg.state(&shop.short).await?);
        let merchant_after = shop.till.cw.wallet.balance_msat().await?;
        assert_eq!(merchant_after,balance_after_success,"replaying the committed receipt changed the wallet balance");
        eprintln!("verified simulator ledger: price={}msat, quote debit={}msat, actual debit={}msat, fee={}msat, overpay={}msat, card={}->{}msat, merchant={}->{}msat, receipt credit={}msat, single sale ID={}, original spent slot={}, original txid={}, successful signatures before lift=1, additional signatures for same intent={}, post-commit replay signatures=0",
            PRICE,q["debit_msat"],START-card_after,q["fees_msat"],q["overpaid_msat"],START,card_after,before,merchant_after,again["received_msat"],again["sale_id"],slot,digest,retried_signs);
        Ok::<_,anyhow::Error>(())
    }).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn quoted_denials_and_pre_signature_lift_leave_the_original_approval_recoverable() -> anyhow::Result<()> {
    let Some(shop) = Shop::open().await? else { return Ok(()) };
    let shop = &shop;
    let cref = "quoted-early-lift";
    let before = shop.till.cw.wallet.balance_msat().await?;
    let q = shop
        .run(|addr| async move {
            let q = quote(shop, addr, cref).await?;
            let approve = approval(cref, &q);
            let mut altered = approve.clone();
            altered["debit_msat"] = json!(q["debit_msat"].as_u64().unwrap() + 1);
            let mut wrong_ref = approve.clone();
            wrong_ref["client_ref"] = json!("not-this-quote");
            let mut wrong_id = approve.clone();
            wrong_id["quote_id"] = json!("not-this-id");
            for (body, card) in [
                (altered, shop.card.clone()),
                (wrong_ref, shop.card.clone()),
                (wrong_id, shop.card.clone()),
                (approve.clone(), shop.other.clone()),
            ] {
                let (status, out, trace) = tap(addr, C, body, card, Cut::None).await?;
                assert_eq!(status, 409, "{out}");
                assert!(trace.signatures.is_empty());
                assert!(!trace.ins.contains(&0x40));
            }
            let (_, body, trace) = tap(addr, C, approve, shop.card.clone(), Cut::BeforeSign).await?;
            assert_ne!(body["ok"], true, "{body}");
            assert!(trace.ins.contains(&0x12));
            assert!(trace.signatures.is_empty());
            assert_eq!(get(addr, "/v1/sales").await?["sales"], json!([]));
            assert_eq!(shop.till.cw.wallet.balance_msat().await?, before);
            Ok::<_, anyhow::Error>(q)
        })
        .await??;
    shop.run(|addr| async move {
        let (status, receipt, _) = tap(addr, C, approval(cref, &q), shop.card.clone(), Cut::None).await?;
        assert_eq!(status, 200, "{receipt}");
        economic_receipt(shop, addr, cref, &q, &receipt, before).await
    })
    .await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn quoted_expired_approval_is_refused_before_a_card_can_sign() -> anyhow::Result<()> {
    let Some(shop) = Shop::open().await? else { return Ok(()) };
    let shop = &shop;
    let cref = "quoted-expiry";
    shop.run(|addr| async move {
        let q = quote(shop, addr, cref).await?;
        let proofs = std::fs::read_dir(shop.till.dir.path().join("charge-quotes"))?.collect::<Result<Vec<_>, _>>()?;
        assert_eq!(proofs.len(), 1);
        let path = proofs[0].path();
        let mut record: Value = serde_json::from_slice(&std::fs::read(&path)?)?;
        assert_eq!(record["quote_id"], q["quote_id"]);
        record["expires"] = json!(0);
        std::fs::write(path, serde_json::to_vec(&record)?)?;
        let (status, out, trace) = tap(addr, C, approval(cref, &q), shop.card.clone(), Cut::None).await?;
        assert_eq!((status, out["error"].as_str()), (409, Some("quote_expired")), "{out}");
        assert!(trace.signatures.is_empty());
        assert!(!trace.ins.contains(&0x40));
        assert!(get(addr, "/v1/sales").await?["sales"].as_array().unwrap().is_empty());
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn quoted_stale_plan_cannot_charge_after_another_terminal_spends_the_cards_value() -> anyhow::Result<()> {
    let Some(shop) = Shop::open().await? else { return Ok(()) };
    let shop = &shop;
    shop.run(|addr| async move {
        let cref = "quoted-stale";
        // Both mint fee schedules can fund either half. After the competing sale's fee,
        // the remainder is below the first quote on either mint.
        let large = START / 2;
        let (status, old, trace) = tap(addr, Q, json!({"client_ref":cref,"price_msat":large}), shop.card.clone(), Cut::None).await?;
        assert_eq!(status, 200, "{old}");
        assert!(trace.signatures.is_empty());
        let other_ref = "quoted-separate-sale";
        let (status, other, _) = tap(addr, Q, json!({"client_ref":other_ref,"price_msat":large}), shop.card.clone(), Cut::None).await?;
        assert_eq!(status, 200, "{other}");
        let before = shop.till.cw.wallet.balance_msat().await?;
        let (status, receipt, _) = tap(addr, C, approval(other_ref, &other), shop.card.clone(), Cut::None).await?;
        assert_eq!(status, 200, "{receipt}");
        economic_receipt(shop, addr, other_ref, &other, &receipt, before).await?;
        assert!(live_msat(&shop.reg.state(&shop.short).await?) < large);
        let mut stale = approval(cref, &old);
        stale["price_msat"] = large.into();
        let (status, out, trace) = tap(addr, C, stale, shop.card.clone(), Cut::None).await?;
        assert_ne!(status, 200, "{out}");
        assert!(trace.signatures.is_empty(), "{trace:?}");
        economic_receipt(shop, addr, other_ref, &other, &receipt, before).await
    })
    .await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn quoted_registry_lost_submission_ack_recovers_its_exact_signed_bytes_after_restart() -> anyhow::Result<()> {
    let Some(shop) = Shop::open().await? else { return Ok(()) };
    let shop = &shop;
    let cref = "quoted-missing-ops-ack";
    let before = shop.till.cw.wallet.balance_msat().await?;
    let (q, txid) = shop
        .run_with_fault(Some(CrashPoint::SubmittedAnswerLost), |addr| async move {
            let q = quote(shop, addr, cref).await?;
            let (status, body, trace) = tap(addr, C, approval(cref, &q), shop.card.clone(), Cut::None).await?;
            assert_eq!(status, 202, "{body}");
            assert_eq!(trace.signatures.len(), 1);
            let txid = trace.signatures[0].1;
            let registry = open_txs(&shop.reg.state(&shop.short).await?);
            assert_eq!(registry.len(), 1);
            assert_eq!(registry[0]["txid"], txid.to_string());
            let original = registry[0]["signed_hex"].as_str().expect("registry received the exact signed bytes");
            let st = StateStore::open(shop.till.ops.card_path(&shop.short))?.state;
            let pending = st.pending_txs.iter().find(|t| t.txid == txid.to_string()).expect("local retry checkpoint");
            assert_eq!(pending.tx_hex.as_deref(), Some(original));
            assert_eq!(shop.till.cw.wallet.balance_msat().await?, before);
            Ok::<_, anyhow::Error>((q, txid))
        })
        .await??;
    shop.run(|addr| async move {
        let (status, r, trace) = tap(addr, C, approval(cref, &q), shop.card.clone(), Cut::None).await?;
        assert_eq!(status, 200, "{r}");
        assert_eq!(r["txid"], txid.to_string());
        assert!(trace.signatures.is_empty(), "recovery must use the stored signed bytes; {trace:?}");
        economic_receipt(shop, addr, cref, &q, &r, before).await
    })
    .await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn quoted_routes_refuse_missing_bearer_and_pay_only_pairing() -> anyhow::Result<()> {
    let Some(shop) = Shop::open().await? else { return Ok(()) };
    shop.run(|addr| async move {
        let http = reqwest::Client::new();
        for path in [Q, C] {
            let req = || http.post(format!("http://{addr}{path}")).json(&json!({}));
            assert_eq!(req().send().await?.status().as_u16(), 401);
            assert_eq!(req().bearer_auth(PAY_TOKEN).send().await?.status().as_u16(), 403);
            assert_eq!(req().bearer_auth(POS_TOKEN).send().await?.status().as_u16(), 400);
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn quoted_concurrent_confirmations_credit_the_till_once() -> anyhow::Result<()> {
    let Some(shop) = Shop::open().await? else { return Ok(()) };
    let shop = &shop;
    shop.run(|addr| async move {
        let cref = "two-checkouts-same-approval";
        let q = quote(shop, addr, cref).await?;
        let before = shop.till.cw.wallet.balance_msat().await?;
        let (a, b) = tokio::join!(
            tap(addr, C, approval(cref, &q), shop.card.clone(), Cut::None),
            tap(addr, C, approval(cref, &q), shop.card.clone(), Cut::None),
        );
        let (a, b) = (a?, b?);
        assert!(a.0 == 200 || b.0 == 200, "neither simultaneous request completed: {} / {}", a.1, b.1);
        let receipt = if a.0 == 200 { &a.1 } else { &b.1 };
        for (status, row, trace) in [&a, &b] {
            if *status == 200 {
                assert_eq!(row["txid"], receipt["txid"]);
                assert_eq!(row["sale_id"], receipt["sale_id"]);
            } else {
                assert!(matches!(*status, 202 | 409), "unexpected concurrent response: {status} {row}");
                assert!(trace.signatures.is_empty());
            }
        }
        assert_eq!(a.2.signatures.len() + b.2.signatures.len(), 1);
        economic_receipt(shop, addr, cref, &q, receipt, before).await?;
        let credited = shop.till.cw.wallet.balance_msat().await?;
        let (status, replay, trace) = tap(addr, C, approval(cref, &q), shop.card.clone(), Cut::None).await?;
        assert_eq!(status, 200, "{replay}");
        assert_eq!(replay["sale_id"], receipt["sale_id"]);
        assert!(trace.signatures.is_empty());
        assert_eq!(shop.till.cw.wallet.balance_msat().await?, credited);
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}

#[path = "portfolio.rs"]
mod portfolio;

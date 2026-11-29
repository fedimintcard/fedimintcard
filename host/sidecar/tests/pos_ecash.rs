//! Phone eCash at the till (`/pos/ecash/*`, docs/POS-ECASH.md), on an in-process federation:
//! exact amounts with the reissue fee, one credit per set of notes across references and
//! registers, recovery of an interrupted upload, and the POS bearer.

use std::time::Duration;

use axum::body::Body;
use axum::http::Request;
use fedimint_card_host_card::{Card, SoftCard};
use fedimint_card_sidecar::glue::CardWallet;
use fedimint_card_sidecar::pos_ecash::{Receipt, ReceiptState, receipt_path};
use fedimint_card_sidecar::sales::SalesStore;
use fedimint_card_sidecar::state::StateStore;
use fedimint_card_sidecar::till;
use fedimint_card_sidecar::wallet::{MintVersion, Wallet, v1_reissue_operation_id};
use fedimint_client::ClientHandleArc;
use fedimint_client::transaction::TransactionBuilder;
use fedimint_core::Amount;
use fedimint_core::config::FederationId;
use fedimint_core::core::OperationId;
use fedimint_dummy_client::{DummyClientInit, DummyClientModule};
use fedimint_dummy_server::DummyInit;
use fedimint_mint_client::{MintClientInit, OOBNotes};
use fedimint_mint_server::MintInit;
use fedimint_testing::federation::FederationTest;
use fedimint_testing::fixtures::Fixtures;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const TOKEN: &str = "pos-token-for-tests";
const PAY_TOKEN: &str = "pay-token-for-tests";

struct Fx {
    /// Keep alive: dropping it stops the guardians.
    _fed: FederationTest,
    till: Wallet,
    phone: Wallet,
    handle: till::TillHandle,
    dir: tempfile::TempDir,
}

/// Give `client` ecash out of thin air through the dummy module.
async fn fund(client: &ClientHandleArc, amount: Amount) -> anyhow::Result<()> {
    let dummy = client.get_first_module::<DummyClientModule>()?;
    let op = OperationId::new_random();
    let range = client
        .finalize_and_submit_transaction(op, "fund", |_| (), TransactionBuilder::new().with_inputs(dummy.create_input(amount)))
        .await?;
    client.await_primary_bitcoin_module_outputs(op, range.into_iter().collect()).await?;
    Ok(())
}

async fn fx(fees: bool) -> anyhow::Result<Fx> {
    assert!(
        std::env::var_os("FM_TEST_USE_REAL_DAEMONS").is_none(),
        "FM_TEST_USE_REAL_DAEMONS is set: these tests need the in-process fake bitcoin backend"
    );
    let fixtures = Fixtures::new_primary(MintClientInit, MintInit).with_module(DummyClientInit, DummyInit);
    let mut builder = fixtures.new_fed_builder(0);
    if !fees {
        builder = builder.disable_mint_fees();
    }
    let fed = tokio::time::timeout(Duration::from_secs(60), builder.build()).await?;
    let till = Wallet::from_client(fed.new_client().await).await?;
    let phone_client = fed.new_client().await;
    fund(&phone_client, Amount::from_sats(50_000)).await?;
    let phone = Wallet::from_client(phone_client).await?;
    let dir = tempfile::tempdir()?;
    let store = StateStore::open(dir.path().join("card_state.json"))?;
    let cw = CardWallet::new(till.clone(), store, Box::new(SoftCard::v4()));
    let sales = SalesStore::open(dir.path().join("sales.json"))?;
    // No card job runs in these tests: the actor is dropped, and the eCash routes never need it.
    let no_card: till::CardOpener = Box::new(|| -> anyhow::Result<Box<dyn Card>> { Err(anyhow::anyhow!("no card here")) });
    let (handle, _actor) = till::new(cw, "http://127.0.0.1:9".into(), sales, no_card).await;
    let handle = handle.with_ecash().with_pos_token(Some(TOKEN.into())).with_pay_token(Some(PAY_TOKEN.into()));
    Ok(Fx { _fed: fed, till, phone, handle, dir })
}

/// Notes from the phone's wallet worth about `msat` (rounded up to the mint's notes).
async fn notes(f: &Fx, msat: u64) -> anyhow::Result<(OOBNotes, u64)> {
    let (oob, face) = f.phone.export(msat, true, false).await?;
    Ok((oob, face.msats))
}

async fn call(f: &Fx, method: &str, uri: &str, bearer: Option<&str>, body: Value) -> (u16, Value) {
    let mut req = Request::builder().method(method).uri(uri).header("content-type", "application/json");
    if let Some(t) = bearer {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
    let resp = till::router(f.handle.clone()).oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn receive(f: &Fx, client_ref: &str, amount_msat: u64, notes: &str) -> (u16, Value) {
    call(f, "POST", "/pos/ecash/receive", Some(TOKEN), json!({"client_ref": client_ref, "amount_msat": amount_msat, "notes": notes})).await
}

async fn status(f: &Fx, client_ref: &str) -> (u16, Value) {
    call(f, "GET", &format!("/pos/ecash/status/{client_ref}"), Some(TOKEN), Value::Null).await
}

fn sales_json(f: &Fx) -> Value {
    serde_json::from_slice(&std::fs::read(f.dir.path().join("sales.json")).unwrap_or_else(|_| b"{\"sales\":[]}".to_vec())).unwrap()
}

/// Every file the till wrote for phone eCash, as text.
fn ecash_files(f: &Fx) -> Vec<String> {
    let mut out = vec![];
    let mut dirs = vec![f.dir.path().join(fedimint_card_sidecar::pos_ecash::DIR)];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            if e.path().is_dir() {
                dirs.push(e.path());
            } else {
                out.push(std::fs::read_to_string(e.path()).unwrap());
            }
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn exact_notes_pay_once_and_every_repeat_answers_the_same_sale() -> anyhow::Result<()> {
    let f = fx(true).await?;
    let (oob, face) = notes(&f, 100_000).await?;
    let text = oob.to_string();

    // Notes worth exactly the price are short of the reissue fee: refused, nothing taken.
    let (code, b) = receive(&f, "sale-1", face, &text).await;
    assert_eq!((code, b["error"].as_str()), (409, Some("amount_mismatch")), "{b}");
    let fee = b["reissue_fee_msat"].as_u64().unwrap();
    assert!(fee > 0, "{b}");
    assert_eq!(b["notes_msat"], face);
    assert_eq!(b["required_notes_msat"], face + fee);
    assert!(!b.to_string().contains(&text[..32]), "the notes are never echoed");
    assert_eq!(f.till.balance_msat().await?, 0);
    assert_eq!(status(&f, "sale-1").await.0, 404, "a refusal records nothing");

    // The price the notes pay once the till's reissue fee is taken: paid, credited in full.
    let price = face - fee;
    let (code, b) = receive(&f, "sale-1", price, &text).await;
    assert_eq!(code, 200, "{b}");
    assert_eq!(b, json!({"client_ref": "sale-1", "amount_msat": price, "status": "paid", "sale_id": 1}));
    assert_eq!(f.till.balance_msat().await?, price, "the quote is the client's own: the merchant gets the price to the msat");
    // The till named the reissue's operation before it existed.
    assert!(f.till.operation_known(v1_reissue_operation_id(&oob)).await);

    // A lost response: the same upload again, and the lookup, answer the same sale.
    assert_eq!(receive(&f, "sale-1", price, &text).await, (200, b.clone()));
    assert_eq!(status(&f, "sale-1").await, (200, b.clone()));
    assert_eq!(f.till.balance_msat().await?, price);

    // The same notes under another reference (another register) take nothing.
    let (code, b2) = receive(&f, "register-2/sale-9", price, &text).await;
    assert_eq!((code, b2["error"].as_str()), (409, Some("notes_already_used")), "{b2}");
    // The reference with other terms is a conflict, not a second sale.
    let (code, b3) = receive(&f, "sale-1", price - 1, &text).await;
    assert_eq!((code, b3["error"].as_str()), (409, Some("conflict")), "{b3}");
    assert_eq!(f.till.balance_msat().await?, price);

    // One sale in the ledger, at the price, with the reissue's fee.
    let s = sales_json(&f);
    let sales = s["sales"].as_array().unwrap();
    assert_eq!(sales.len(), 1, "{s}");
    assert_eq!(sales[0]["client_ref"], "sale-1");
    assert_eq!(sales[0]["price_msat"], price);
    assert_eq!(sales[0]["received_msat"], price);
    assert_eq!(sales[0]["fees_msat"], fee);
    assert_eq!(sales[0]["txid"].as_str().unwrap().len(), 64);

    // A card charge may not take the reference.
    let (code, b4) = call(&f, "POST", "/v1/charge", Some(TOKEN), json!({"price_msat": price, "client_ref": "sale-1"})).await;
    assert_eq!((code, b4["error"].as_str()), (409, Some("conflict")), "{b4}");

    // Nothing the till wrote holds the notes.
    for file in ecash_files(&f) {
        assert!(!file.contains(&text[..32]), "{file}");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn two_registers_with_the_same_notes_get_one_sale() -> anyhow::Result<()> {
    let f = fx(false).await?;
    let (oob, face) = notes(&f, 64_000).await?;
    let text = oob.to_string();
    let (a, b) = tokio::join!(receive(&f, "reg-a/1", face, &text), receive(&f, "reg-b/1", face, &text));
    let mut answers = [a, b];
    answers.sort_by_key(|(code, _)| *code);
    assert_eq!(answers[0].0, 200, "{answers:?}");
    assert_eq!(answers[0].1["status"], "paid");
    assert_eq!((answers[1].0, answers[1].1["error"].as_str()), (409, Some("notes_already_used")), "{answers:?}");
    assert_eq!(f.till.balance_msat().await?, face);
    assert_eq!(sales_json(&f)["sales"].as_array().unwrap().len(), 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn fedi_strings_base32_and_uri_wrapped_are_taken() -> anyhow::Result<()> {
    let f = fx(false).await?;
    let (oob, face) = notes(&f, 32_000).await?;
    // The same notes as base32 with the `fedimint` prefix, in a URI, broken over lines.
    let b32 = fedimint_core::base32::encode_prefixed(fedimint_core::base32::FEDIMINT_PREFIX, &oob);
    let (head, tail) = b32.split_at(40);
    let wrapped = format!("fedimint:{head}\n  {tail}\n");
    let (code, b) = receive(&f, "b32", face, &wrapped).await;
    assert_eq!(code, 200, "{b}");
    assert_eq!(b["status"], "paid");
    // The base64 form of the same notes is the same payment: a repeat, not a second credit.
    assert_eq!(receive(&f, "b32", face, &oob.to_string()).await.1["sale_id"], b["sale_id"]);
    assert_eq!(f.till.balance_msat().await?, face);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn foreign_or_unreadable_notes_and_missing_bearers_are_refused_with_nothing_written() -> anyhow::Result<()> {
    let f = fx(false).await?;
    let (oob, face) = notes(&f, 16_000).await?;
    let body = json!({"client_ref": "x", "amount_msat": face, "notes": oob.to_string()});

    // The POS bearer, from every peer; the pay token never.
    assert_eq!(call(&f, "POST", "/pos/ecash/receive", None, body.clone()).await.0, 401);
    assert_eq!(call(&f, "POST", "/pos/ecash/receive", Some("nope"), body.clone()).await.0, 401);
    assert_eq!(call(&f, "POST", "/pos/ecash/receive", Some(PAY_TOKEN), body.clone()).await.0, 403);
    assert_eq!(call(&f, "GET", "/pos/ecash/status/x", Some(PAY_TOKEN), Value::Null).await.0, 403);
    assert_eq!(call(&f, "GET", "/pos/ecash/status/x", None, Value::Null).await.0, 401);

    let other = OOBNotes::new(FederationId::dummy().to_prefix(), oob.notes().clone());
    let (code, b) = receive(&f, "x", face, &other.to_string()).await;
    assert_eq!((code, b["error"].as_str()), (409, Some("wrong_federation")), "{b}");
    let (code, b) = receive(&f, "x", face, "not ecash at all").await;
    assert_eq!((code, b["error"].as_str()), (400, Some("unsupported_notes")), "{b}");
    let (code, b) = receive(&f, "x", 0, &oob.to_string()).await;
    assert_eq!((code, b["error"].as_str()), (400, Some("bad_request")), "{b}");
    let (code, b) =
        call(&f, "POST", "/pos/ecash/receive", Some(TOKEN), json!({"client_ref": "x", "amount_msat": "1", "notes": oob.to_string()})).await;
    assert_eq!(code, 400);
    assert!(!b.to_string().contains(&oob.to_string()[..32]), "{b}");
    assert!(ecash_files(&f).is_empty());
    assert_eq!(f.till.balance_msat().await?, 0);

    // Still the phone's: the notes pay now.
    assert_eq!(receive(&f, "x", face, &oob.to_string()).await.1["status"], "paid");
    Ok(())
}

/// A receipt as a till leaves it when it stops after writing it and before the wallet saw the notes.
fn cut_short(f: &Fx, client_ref: &str, amount_msat: u64, text: &str) -> anyhow::Result<()> {
    let n = f.till.check_phone_notes(text).map_err(|r| anyhow::anyhow!("{r:?}"))?;
    let r = Receipt {
        merchant_pays_fee: false,
        version: 1,
        client_ref: client_ref.into(),
        amount_msat,
        notes_msat: n.face_msat,
        quoted_fee_msat: 0,
        notes_key: n.notes_key.clone(),
        operation_id: hex::encode(n.operation_id.0),
        mint: MintVersion::V1,
        state: ReceiptState::Submitting,
        txid: None,
        fee_msat: None,
        received_msat: None,
        sale_id: None,
        error: None,
        detail: None,
        created_at_ms: 1,
        updated_at_ms: 1,
    };
    fedimint_card_sidecar::state::write_private_json(&receipt_path(f.dir.path(), client_ref), &r)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_cut_short_is_resumed_by_its_phone_or_closed_by_a_lookup() -> anyhow::Result<()> {
    let f = fx(false).await?;

    // The phone sends again: the till takes the notes it never took.
    let (n1, face1) = notes(&f, 8_000).await?;
    cut_short(&f, "again", face1, &n1.to_string())?;
    assert!(!f.till.operation_known(v1_reissue_operation_id(&n1)).await);
    let (code, b) = receive(&f, "again", face1, &n1.to_string()).await;
    assert_eq!((code, b["status"].as_str()), (200, Some("paid")), "{b}");
    assert_eq!(f.till.balance_msat().await?, face1);

    // The phone only looks it up: closed, and the notes are still the phone's.
    let (n2, face2) = notes(&f, 4_000).await?;
    cut_short(&f, "looked-up", face2, &n2.to_string())?;
    let (code, b) = status(&f, "looked-up").await;
    assert_eq!((code, b["status"].as_str(), b["error"].as_str()), (200, Some("failed"), Some("interrupted")), "{b}");
    // Closed for good under that reference, even with the notes in hand.
    assert_eq!(receive(&f, "looked-up", face2, &n2.to_string()).await.1["status"], "failed");
    assert_eq!(f.till.balance_msat().await?, face1);
    // A new reference takes them: the closed one never did.
    assert_eq!(receive(&f, "new-ref", face2, &n2.to_string()).await.1["status"], "paid");
    assert_eq!(f.till.balance_msat().await?, face1 + face2);
    assert_eq!(sales_json(&f)["sales"].as_array().unwrap().len(), 2);

    // The background resolver has nothing left to do.
    assert_eq!(f.handle.ecash().unwrap().resolve_all(Duration::from_secs(1)).await, 0);
    Ok(())
}

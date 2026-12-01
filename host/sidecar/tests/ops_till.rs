//! O3: the till on ops (docs/OPS-PLAN.md § 7), against a running registry Worker.
//!
//! Skipped unless `OPS_TEST_URL` names a registry with a bootstrapped operator, e.g. a local
//! `wrangler dev` (from `registry/`):
//!
//! ```text
//! openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
//!   | openssl pkcs8 -topk8 -nocrypt -outform DER | base64 | tr -d '\n' > <scratch dir>/cert.key
//! npx wrangler dev --local --ip 127.0.0.1 --port 8799 --persist-to <scratch dir> \
//!   --var "CERT_SIGNING_KEY:$(cat <scratch dir>/cert.key)" \
//!   --var 'OPERATOR_SETUP:{"action":"bootstrap","nonce":"local-o4-nonce-0001","name":"op","password":"local o4 password"}'
//! OPS_TEST_URL=http://127.0.0.1:8799 cargo test -p fedimint-card-sidecar --test ops_till
//! ```
//!
//! Set `CARD_TEST_MINT=v2` to run these cases with a Bitcoin mint v2 federation at 10 msat per item.
//! The default is a mint v1 federation.
//!
//! O4 adds the holder's side: a card loaded by the reference loader (`holder.rs`) from a wallet of
//! its own, then charged at a till; and a load whose signatures are forged, refused by ops.
//!
//! `OPS_TEST_OPERATOR` and `OPS_TEST_PASSWORD` default to that bootstrap. Each test makes its own
//! batch, till tokens and cards (random short ids), so a persisted registry can be reused. Never
//! point this at the staging or production registry: it writes rows there.
//!
//! The federation is the in-process fixture of `till_service.rs`; the card is a 4.0 [`SoftCard`]
//! set up as the Setup app sets one up: registered with its keys, its attestation key certified by
//! this registry (`CERT_SIGNING_KEY`, which the registry also signs every note with), the
//! registry's key and the anchor on the card, and its PIN set sealed under that certificate. It is
//! loaded through the till's own `topup` (a load, recorded in ops as an intent with no inputs).

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fedimint_card_host_card::{Card, SoftCard, softkit};
use fedimint_card_sidecar::glue::{CardWallet, CrashPoint};
use fedimint_card_sidecar::holder::{LoadCrash, Loader, outcome_body};
use fedimint_card_sidecar::ops::{FederationReport, Ops, OpsConfig, report_federation, short_id_of};
use fedimint_card_sidecar::sales::SalesStore;
use fedimint_card_sidecar::shares;
use fedimint_card_sidecar::state::StateStore;
use fedimint_card_sidecar::till::{card_balance_job, charge_job};
use fedimint_card_sidecar::wallet::Wallet;
use fedimint_client::ClientHandleArc;
use fedimint_client::transaction::TransactionBuilder;
use fedimint_core::Amount;
use fedimint_core::core::OperationId;
use fedimint_core::secp256k1::XOnlyPublicKey;
use fedimint_core::secp256k1::schnorr::Signature;
use fedimint_dummy_client::{DummyClientInit, DummyClientModule};
use fedimint_dummy_server::DummyInit;
use fedimint_mint_client::MintClientInit;
use fedimint_mint_server::MintInit;
use fedimint_testing::federation::FederationTest;
use fedimint_testing::fixtures::Fixtures;
use serde_json::{Value, json};

// ------------------------------------------------------------------ the registry

struct Registry {
    url: String,
    http: reqwest::Client,
    operator: String,
    batch_id: u64,
}

impl Registry {
    /// Sign in and make a batch, or `None` (and a note on stderr) when `OPS_TEST_URL` is unset.
    async fn connect(federation_id: &str) -> anyhow::Result<Option<Self>> {
        let Ok(url) = std::env::var("OPS_TEST_URL") else {
            eprintln!("skipped: set OPS_TEST_URL to a local `wrangler dev` of registry/ (see this file's docs)");
            return Ok(None);
        };
        let name = std::env::var("OPS_TEST_OPERATOR").unwrap_or_else(|_| "op".into());
        let password = std::env::var("OPS_TEST_PASSWORD").unwrap_or_else(|_| "local o4 password".into());
        let http = reqwest::Client::new();
        let url = url.trim_end_matches('/').to_owned();
        // All fixtures in this process use the same isolated registry. Reuse its operator
        // session so exercising both new and legacy routes does not exhaust the login limit.
        static LOGIN: tokio::sync::OnceCell<(String, String, String)> = tokio::sync::OnceCell::const_new();
        let (issuer, account, token) = LOGIN
            .get_or_try_init(|| async {
                let session: Value = http
                    .post(format!("{url}/auth/operator/session"))
                    .json(&json!({"name": name, "password": password}))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                Ok::<_, anyhow::Error>((url.clone(), name.clone(), session["token"].as_str().expect("an operator token").to_owned()))
            })
            .await?;
        anyhow::ensure!(issuer == &url && account == &name, "fixture operator or registry changed mid-suite");
        let operator = token.clone();
        let mut r = Self { url, http, operator, batch_id: 0 };
        let b = r
            .op_post(
                "/registry/batches",
                json!({"federation_id": federation_id, "count": 10, "pin_policy": "batch", "load_sha256": "a".repeat(64)}),
            )
            .await?;
        r.batch_id = b["batch"]["batch_id"].as_u64().expect("a batch id");
        Ok(Some(r))
    }

    async fn op_post(&self, path: &str, body: Value) -> anyhow::Result<Value> {
        let resp = self.http.post(format!("{}{path}", self.url)).bearer_auth(&self.operator).json(&body).send().await?;
        let status = resp.status();
        let v: Value = resp.json().await?;
        anyhow::ensure!(status.is_success(), "{path}: {status} {v}");
        Ok(v)
    }

    /// Read the synthetic guardians' own consensus client config in an independent client.
    /// The operator must pin these keys before receiving any report from a newly paired till.
    async fn approve_guardian_config(&self, fed: &FederationTest) -> anyhow::Result<()> {
        use fedimint_core::encoding::Encodable as _;
        use std::collections::BTreeMap;
        let independent = fed.new_client().await;
        let cfg = independent.config().await;
        anyhow::ensure!(cfg.global.calculate_federation_id() == fed.id());
        let (version, tiers): (_, BTreeMap<String, String>) = if let Ok((_, mint)) =
            cfg.get_first_module_by_kind::<fedimint_mint_common::config::MintClientConfig>(fedimint_mint_common::KIND)
        {
            ("v1", mint.tbs_pks.iter().map(|(a, k)| (a.msats.to_string(), k.consensus_encode_to_hex())).collect())
        } else {
            let (_, mint) =
                cfg.get_first_module_by_kind::<fedimint_mintv2_common::config::MintClientConfig>(fedimint_mintv2_common::KIND)?;
            ("v2", mint.tbs_agg_pks.iter().map(|(d, k)| (d.amount().msats.to_string(), k.consensus_encode_to_hex())).collect())
        };
        anyhow::ensure!(!tiers.is_empty());
        let approval = self
            .op_post("/registry/federation-keys", json!({"federation_id": fed_id(fed), "mint_version": version, "tbs_pks": tiers}))
            .await?;
        anyhow::ensure!(approval["ok"] == true, "operator mint approval was not acknowledged");
        Ok(())
    }

    async fn enroll_reader(&self, name: &str) -> anyhow::Result<Value> {
        let t = self.op_post("/tills", json!({"name": name})).await?;
        let id = t["till_id"].as_u64().ok_or_else(|| anyhow::anyhow!("missing till id"))?;
        let result = self
            .http
            .put(format!("{}/tills/{id}/slot-key-access", self.url))
            .bearer_auth(&self.operator)
            .json(&json!({"enabled":true}))
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        anyhow::ensure!(result["enabled"] == true);
        Ok(t)
    }

    /// A till token and the till's `Ops`, with its own data directory.
    async fn till(&self, name: &str, dir: &std::path::Path) -> anyhow::Result<Ops> {
        let t = self.enroll_reader(name).await?;
        let cfg = OpsConfig { url: self.url.clone(), token: t["token"].as_str().expect("a till token").to_owned() };
        Ops::new(&cfg, dir)
    }

    /// Set up a blank 4.0 card with a key in every slot it has, registered with all of them.
    async fn provision(&self, card: &Rc<RefCell<SoftCard>>) -> anyhow::Result<String> {
        let n = card.borrow().slot_len();
        self.set_up(card, n, None).await
    }

    /// Split keying: a 32-slot 4.0 card whose install tap keyed slots 0-7 only, registered with
    /// those eight keys and `slot_count` 32. A till keys 8-31 at later taps.
    async fn provision_split(&self, card: &Rc<RefCell<SoftCard>>) -> anyhow::Result<String> {
        assert_eq!(card.borrow().slot_len(), 32);
        self.set_up(card, 8, Some(32)).await
    }

    /// What the Setup app does to a blank 4.0 card: key slots `0..keyed`, register the card with
    /// those keys, have this registry certify the card's attestation key over slot 0's, put the
    /// certificate, the registry's key and the anchor on the card, and set the PIN sealed to the
    /// card checked under that key.
    async fn set_up(&self, card: &Rc<RefCell<SoftCard>>, keyed: u8, slot_count: Option<u8>) -> anyhow::Result<String> {
        assert!(card.borrow().version().sign_once(), "a till takes 4.0 cards only");
        let keys: Vec<XOnlyPublicKey> = (0..keyed).map(|s| card.borrow_mut().gen_key(s)).collect::<anyhow::Result<_>>()?;
        let short_id = short_id_of(&keys[0]);
        let holder = card.borrow().version() == fedimint_card_host_card::AppletVersion::V4_1;
        let mut row = json!({
            "short_id": short_id,
            "batch_id": self.batch_id,
            "installed_at": 1_762_000_000_000u64,
            "load_sha256": "a".repeat(64),
            "pin_set": !holder,
            "pin_policy": if holder { "holder" } else { "batch" },
            "notes_issued": 0,
            "slot_pubkeys": keys.iter().map(|k| k.to_string()).collect::<Vec<_>>(),
        });
        if let Some(n) = slot_count {
            row["slot_count"] = json!(n);
        }
        self.op_post("/registry/cards", row).await?;

        let key: Value = self.http.get(format!("{}/registry/cert-key", self.url)).send().await?.error_for_status()?.json().await?;
        let key = hex::decode(key["key"].as_str().expect("the registry's certificate key"))?;
        let attest_pub = card.borrow_mut().attest_init()?;
        let cert =
            self.op_post(&format!("/registry/cards/{short_id}/attestation"), json!({"attest_pub": hex::encode(&attest_pub)})).await?;
        let mut c = card.borrow_mut();
        c.set_cert(&hex::decode(cert["cert"].as_str().expect("a certificate"))?)?;
        c.set_registry_key(key.as_slice().try_into()?)?;
        if !holder {
            softkit::ready_for_pin(&mut *c)?;
            softkit::open_test_session_under(&mut *c, &key)?;
        }
        Ok(short_id)
    }

    async fn state(&self, short_id: &str) -> anyhow::Result<Value> {
        let resp = self.http.get(format!("{}/cards/{short_id}/state", self.url)).bearer_auth(&self.operator).send().await?;
        Ok(resp.error_for_status()?.json().await?)
    }
}

fn live_msat(state: &Value) -> u64 {
    state["notes"].as_array().unwrap().iter().filter(|n| n["status"] == "live").map(|n| n["amount_msat"].as_u64().unwrap()).sum()
}

fn open_txs(state: &Value) -> Vec<Value> {
    state["open_txs"].as_array().unwrap().clone()
}

// ------------------------------------------------------------------ the federation and tills

/// The physical card, handed to whichever till it is tapped on.
struct Shared(Rc<RefCell<SoftCard>>, Option<(u8, u8, bool)>);

impl Shared {
    fn new(card: Rc<RefCell<SoftCard>>) -> Self {
        Self(card, None)
    }
}

impl Card for Shared {
    fn trusted_slot_keys(&self) -> bool {
        self.0.borrow().trusted_slot_keys()
    }
    fn gen_key(&mut self, slot: u8) -> anyhow::Result<XOnlyPublicKey> {
        self.0.borrow_mut().gen_key(slot)
    }
    fn gen_key_overwrite(&mut self, slot: u8) -> anyhow::Result<XOnlyPublicKey> {
        self.0.borrow_mut().gen_key_overwrite(slot)
    }
    fn get_pub(&mut self, slot: u8) -> anyhow::Result<XOnlyPublicKey> {
        self.0.borrow_mut().get_pub(slot)
    }
    fn sign(&mut self, slot: u8, msg32: &[u8; 32]) -> anyhow::Result<Signature> {
        self.0.borrow_mut().sign(slot, msg32)
    }
    fn apdu(&mut self, apdu: &[u8]) -> anyhow::Result<Vec<u8>> {
        if let Some((ins, p1, after)) = self.1
            && apdu.get(1..3) == Some(&[ins, p1])
        {
            if after {
                self.0.borrow_mut().apdu(apdu)?;
            }
            anyhow::bail!("test card left the NFC field");
        }
        self.0.borrow_mut().apdu(apdu)
    }
}

async fn fund(client: &ClientHandleArc, amount: Amount) -> anyhow::Result<()> {
    let dummy = client.get_first_module::<DummyClientModule>()?;
    let op = OperationId::new_random();
    let range = client
        .finalize_and_submit_transaction(op, "fund", |_| (), TransactionBuilder::new().with_inputs(dummy.create_input(amount)))
        .await?;
    client.await_primary_bitcoin_module_outputs(op, range.into_iter().collect()).await?;
    Ok(())
}

async fn federation() -> anyhow::Result<FederationTest> {
    assert!(
        std::env::var_os("FM_TEST_USE_REAL_DAEMONS").is_none(),
        "FM_TEST_USE_REAL_DAEMONS is set: these tests need the in-process fake bitcoin backend"
    );
    let fixtures = match std::env::var("CARD_TEST_MINT").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("v1") => Fixtures::new_primary(MintClientInit, MintInit),
        Ok("v2") => Fixtures::new_primary(fedimint_mintv2_client::MintClientInit, fedimint_card_fed_tests::ten_msat_mint::TenMsatMint),
        _ => anyhow::bail!("CARD_TEST_MINT must be v1 or v2"),
    }
    .with_module(DummyClientInit, DummyInit);
    Ok(tokio::time::timeout(Duration::from_secs(60), fixtures.new_fed_builder(0).build()).await?)
}

/// One till: its own federation client, data directory, sales ledger and ops token.
struct Till {
    cw: CardWallet,
    ops: Ops,
    sales: Arc<Mutex<SalesStore>>,
    dir: tempfile::TempDir,
}

impl Till {
    async fn new(fed: &FederationTest, reg: &Registry, name: &str, funds: Amount) -> anyhow::Result<Self> {
        reg.approve_guardian_config(fed).await?;
        let client = fed.new_client().await;
        if funds.msats > 0 {
            fund(&client, funds).await?;
        }
        let wallet = Wallet::from_client(client).await?;
        let dir = tempfile::tempdir()?;
        let store = StateStore::open(dir.path().join("card_state.json"))?;
        let ops = reg.till(name, dir.path()).await?;
        // The simulated till has completed pairing before its first customer taps.
        let cert_key = ops.client.cert_key(Duration::from_secs(15)).await?.expect("fixture registry signs cards");
        fedimint_card_sidecar::claim::write_cert_key(dir.path(), &cert_key)?;
        // What `serve` does at startup: the federation's name and mint keys, which ops checks
        // every note against.
        report_federation(&ops.client, &FederationReport::of(&wallet).await).await;
        let cw = CardWallet::new(wallet, store, Box::new(fedimint_card_sidecar::till::NoCard));
        let sales = Arc::new(Mutex::new(SalesStore::open(dir.path().join("sales.json"))?));
        Ok(Self { cw, ops, sales, dir })
    }

    fn tap(&mut self, card: &Rc<RefCell<SoftCard>>) {
        self.cw.card = Box::new(Shared::new(card.clone()));
    }

    /// Load `amounts` onto the card from this till's wallet, recorded in ops.
    async fn load(&mut self, card: &Rc<RefCell<SoftCard>>, amounts: &[u64]) -> anyhow::Result<()> {
        self.tap(card);
        let base = self.ops.attach(&mut self.cw).await?;
        let r = self.cw.topup(amounts).await;
        Ops::finish(&mut self.cw, base).await;
        r.map(|_| ())
    }

    async fn charge(&mut self, card: &Rc<RefCell<SoftCard>>, price: u64, client_ref: &str, pin: &str) -> (u16, Value) {
        self.tap(card);
        self.cw.pin = Some(pin.as_bytes().to_vec());
        let r = charge_job(&mut self.cw, Some(&self.ops), price, Some(client_ref.into()), &self.sales).await;
        self.cw.pin = None;
        (r.status, r.body)
    }

    fn sale_refs(&self) -> Vec<String> {
        self.sales.lock().unwrap().file.sales.iter().filter_map(|s| s.client_ref.clone()).collect()
    }
}

fn fed_id(fed: &FederationTest) -> String {
    fed.id().to_string()
}

// ------------------------------------------------------------------ (a) a charge end to end

#[tokio::test(flavor = "multi_thread")]
async fn a_charge_runs_through_ops_end_to_end() -> anyhow::Result<()> {
    let fed = federation().await?;
    let Some(reg) = Registry::connect(&fed_id(&fed)).await? else { return Ok(()) };
    let mut till = Till::new(&fed, &reg, "o3 front desk", Amount::from_sats(10_000)).await?;
    let card = Rc::new(RefCell::new(SoftCard::v4()));
    let short_id = reg.provision(&card).await?;

    till.tap(&card);
    let empty = card_balance_job(&mut till.cw, Some(&till.ops), &till.sales).await;
    assert_eq!(empty.body["holder_pin_required"], false);
    assert_eq!(empty.body["live_msat"], 0);
    let first = serde_json::from_value(json!({"short_id":short_id,"new_pin":"7123"}))?;
    let unchanged = fedimint_card_sidecar::till::holder_pin::run(&mut till.cw, Some(&till.ops), first).await?;
    assert_eq!(unchanged.body["error"], "card_not_new");

    till.load(&card, &[1 << 16, 1 << 14]).await?;
    let s = reg.state(&short_id).await?;
    assert_eq!(live_msat(&s), (1 << 16) + (1 << 14), "the load is live in ops: {s}");
    assert!(open_txs(&s).is_empty(), "{s}");
    assert!(till.dir.path().join("cards").join(format!("{short_id}.json")).exists());

    // A wrong PIN is its own error, and the intent it left is recorded rejected.
    let (status, body) = till.charge(&card, 50_000, "o3-a-wrong", "9999").await;
    assert_eq!((status, body["error"].as_str()), (403, Some("wrong_pin")), "{body}");
    assert!(!body.to_string().contains("9999"), "the PIN is never echoed");
    let s = reg.state(&short_id).await?;
    assert!(open_txs(&s).is_empty(), "the refused charge is not left open: {s}");
    assert_eq!(live_msat(&s), (1 << 16) + (1 << 14));

    let (status, body) = till.charge(&card, 50_000, "o3-a", "1234").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["collection_pending"], false, "{body}");
    let sum = |k: &str| -> u64 { body[k].as_array().unwrap().iter().map(|c| c["msat"].as_u64().unwrap()).sum() };
    let left = (1 << 16) + (1 << 14) - sum("inputs") + sum("change");
    let s = reg.state(&short_id).await?;
    assert!(open_txs(&s).is_empty(), "the outcome reached ops: {s}");
    assert_eq!(live_msat(&s), left, "ops holds the untouched notes plus the change: {s}");
    assert_eq!(till.sale_refs(), vec!["o3-a".to_string()]);

    // What `serve` does at startup: the federation's name, for the provisioner to show.
    let mut report = FederationReport::of(&till.cw.wallet).await;
    report.name = Some("O3 test federation".into());
    report_federation(&till.ops.client, &report).await;
    let feds = reg.http.get(format!("{}/registry/federations", reg.url)).bearer_auth(&reg.operator).send().await?.json::<Value>().await?;
    assert!(
        feds["federations"].as_array().unwrap().iter().any(|f| f["federation_id"] == fed_id(&fed) && f["name"] == "O3 test federation"),
        "{feds}"
    );

    // The balance job reads the same state back from ops.
    till.tap(&card);
    let b = card_balance_job(&mut till.cw, Some(&till.ops), &till.sales).await;
    assert_eq!(b.status, 200, "{:?}", b.body);
    assert_eq!(b.body["live_msat"].as_u64(), Some(left));

    // A holder can rotate a legacy batch PIN on a funded card. The same notes stay spendable.
    till.tap(&card);
    let change = serde_json::from_value(json!({"short_id":short_id,"old_pin":"1234","new_pin":"7123"}))?;
    let changed = fedimint_card_sidecar::till::holder_pin::run(&mut till.cw, Some(&till.ops), change).await?;
    assert_eq!(changed.body["pin_set"], true);
    assert_eq!(live_msat(&reg.state(&short_id).await?), left);
    let (status, body) = till.charge(&card, 1_024, "o3-after-pin-change", "7123").await;
    assert_eq!(status, 200, "{body}");

    Ok(())
}

// ------------------------------------------------------------------ (b) recovery by another till

#[tokio::test(flavor = "multi_thread")]
async fn a_charge_killed_between_sign_and_outcome_is_finished_by_a_second_till() -> anyhow::Result<()> {
    use fedimint_core::encoding::Decodable;

    // Wait for the load's wallet change and each reissue before measuring nominal Bitcoin balances.
    async fn settled_position(wallet: &Wallet) -> anyhow::Result<(u64, Vec<OperationId>)> {
        let ops = wallet.client.operation_log().paginate_operations_rev(16, None).await;
        assert!(ops.len() < 16, "the fixture's complete operation history must fit on one page");
        let ids: Vec<_> = ops.into_iter().map(|(key, _)| key.operation_id).collect();
        tokio::time::timeout(Duration::from_secs(45), async {
            for id in &ids {
                while wallet.client.has_active_states(*id).await {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        })
        .await?;
        Ok((wallet.balance_msat().await?, ids))
    }

    let fed = federation().await?;
    let Some(reg) = Registry::connect(&fed_id(&fed)).await? else { return Ok(()) };
    let mut first = Till::new(&fed, &reg, "o3 first", Amount::from_sats(10_000)).await?;
    let mut second = Till::new(&fed, &reg, "o3 second", Amount::ZERO).await?;
    let card = Rc::new(RefCell::new(SoftCard::v4()));
    let short_id = reg.provision(&card).await?;
    first.load(&card, &[1 << 16, 1 << 14]).await?;
    let original_card_msat = live_msat(&reg.state(&short_id).await?);
    let before_first = settled_position(&first.cw.wallet).await?;
    let before_second = settled_position(&second.cw.wallet).await?;

    // The first till dies after the card signed and ops has the signed bytes, before it sends.
    first.cw.crash_point = Some(CrashPoint::BeforeSubmit);
    let (status, body) = first.charge(&card, 20_000, "o3-b-first", "1234").await;
    first.cw.crash_point = None;
    assert_eq!(status, 500, "{body}");
    let s = reg.state(&short_id).await?;
    let open = open_txs(&s);
    assert_eq!(open.len(), 1, "{s}");
    assert!(open[0]["signed_hex"].is_string(), "ops has the signed bytes: {s}");
    let crashed = open[0]["txid"].as_str().unwrap().to_owned();

    // The holder walks to another till. It resubmits the signed bytes (never re-signs), records
    // the federation's answer, and then makes its own sale.
    let (status, body) = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let result = second.charge(&card, 10_000, "o3-b-second", "1234").await;
            if result.0 != 503 || result.1["error"] != "recovering" {
                break result;
            }
            // The till reported a still-undecided transaction. Follow its balance recovery
            // instruction and repeat the same customer reference after consensus advances.
            second.tap(&card);
            card_balance_job(&mut second.cw, Some(&second.ops), &second.sales).await;
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await?;
    assert_eq!(status, 200, "{body}");
    let s = reg.state(&short_id).await?;
    assert!(open_txs(&s).is_empty(), "both charges are resolved in ops: {s}");
    assert_eq!(second.sale_refs(), vec!["o3-b-second".to_string()], "another till's charge is not its sale");
    assert_ne!(body["txid"].as_str(), Some(crashed.as_str()));

    // The first till collects its output, then stops before completing the receipt.
    first.tap(&card);
    first.cw.crash_point = Some(CrashPoint::AfterCollection);
    card_balance_job(&mut first.cw, Some(&first.ops), &first.sales).await;
    let interrupted = StateStore::open(first.ops.card_path(&short_id))?.state;
    assert!(interrupted.host_pending.iter().all(|h| h.group != crashed));
    let saved = interrupted.pending_txs.iter().find(|p| p.txid == crashed).expect("durable sale awaiting its receipt");
    assert!(saved.accepted);
    assert_eq!(saved.client_ref.as_deref(), Some("o3-b-first"));
    let received = saved.received_msat.expect("the acknowledged gross receipt is saved before the merchant secrets are removed");
    assert_eq!(Some(received), saved.price_msat.checked_add(saved.overpay_msat));
    let credited_first = settled_position(&first.cw.wallet).await?;
    assert!(credited_first.0 > before_first.0, "the original wallet already received its output");

    // Reopen the till's files over the same fixture wallet and complete the saved receipt.
    let wallet = Wallet::from_client(first.cw.wallet.client.clone()).await?;
    first.cw = CardWallet::new(wallet, StateStore::open(first.dir.path().join("card_state.json"))?, Box::new(Shared::new(card.clone())));
    first.sales = Arc::new(Mutex::new(SalesStore::open(first.dir.path().join("sales.json"))?));
    let b = card_balance_job(&mut first.cw, Some(&first.ops), &first.sales).await;
    assert_eq!(b.status, 200, "{:?}", b.body);
    let sales = first.sales.lock().unwrap().file.sales.clone();
    let sale = sales.iter().find(|s| s.client_ref.as_deref() == Some("o3-b-first")).expect("the first till's sale");
    assert_eq!(sales.len(), 1);
    assert_eq!(sale.txid, crashed);
    assert_eq!(sale.received_msat, received, "the reopened receipt keeps the acknowledged wallet amount");
    let other_sales = second.sales.lock().unwrap().file.sales.clone();
    assert_eq!(other_sales.len(), 1);
    let other_sale = &other_sales[0];
    let mut card_debit = 0;
    let after_first = settled_position(&first.cw.wallet).await?;
    assert_eq!(after_first, credited_first, "finishing the saved receipt did not reissue or credit again");
    let after_second = settled_position(&second.cw.wallet).await?;
    for (wallet, sale, before, after) in
        [(&first.cw.wallet, sale, &before_first, &after_first), (&second.cw.wallet, other_sale, &before_second, &after_second)]
    {
        assert!(!sale.collection_pending);
        assert_eq!(sale.received_msat, sale.price_msat + sale.overpaid_msat);
        let inputs: u64 = sale.inputs.iter().map(|n| n.msat).sum();
        let change: u64 = sale.change.iter().map(|n| n.msat).sum();
        assert_eq!(inputs, change + sale.received_msat + sale.fees_msat, "the card transaction must balance");
        card_debit += inputs - change;
        let new_ops: Vec<_> = after.1.iter().filter(|id| !before.1.contains(id)).copied().collect();
        assert_eq!(new_ops.len(), 1, "this till must reissue its own sale exactly once");
        let fee = wallet.client.get_operation_fees(new_ops[0]).await?.expect("accepted reissue fees").get_bitcoin();
        assert_eq!(before.0 + sale.received_msat, after.0 + fee.msats, "merchant credit net of the actual reissue fee");
        eprintln!(
            "fixture wallet msat: before={}, after={}, receipt_face={}, reissue_fee={}, card_fee={}, card_change={change}",
            before.0, after.0, sale.received_msat, fee.msats, sale.fees_msat,
        );
    }
    let remaining = original_card_msat - card_debit;
    assert_eq!(live_msat(&s), remaining);
    assert_eq!(b.body["live_msat"].as_u64(), Some(remaining));
    for note in s["notes"].as_array().unwrap().iter().filter(|n| n["status"] == "live") {
        let denomination = Amount::from_msats(note["amount_msat"].as_u64().unwrap());
        let nonce = fedimint_mint_common::Nonce(note["nonce"].as_str().unwrap().parse()?);
        let sig = tbs::Signature::consensus_decode_hex(note["signature"].as_str().unwrap(), &Default::default())?;
        let key = first.cw.wallet.mint_cfg.tbs_pks.get(denomination).expect("supported denomination");
        assert!(first.cw.wallet.mint_version.verify(nonce, sig, *key));
        assert!(!first.cw.is_spent(nonce).await?);
    }
    first.tap(&card);
    let again = card_balance_job(&mut first.cw, Some(&first.ops), &first.sales).await;
    assert_eq!(again.status, 200, "{:?}", again.body);
    assert_eq!(first.sale_refs(), ["o3-b-first"], "collection is idempotent across later taps");
    assert_eq!(again.body["live_msat"].as_u64(), Some(remaining));
    assert_eq!(settled_position(&first.cw.wallet).await?, after_first);
    assert_eq!(settled_position(&second.cw.wallet).await?, after_second);
    assert_eq!(live_msat(&reg.state(&short_id).await?), remaining);
    let local = StateStore::open(first.ops.card_path(&short_id))?.state;
    assert!(local.pending_txs.is_empty() && local.host_pending.is_empty() && local.ops_outbox.is_empty(), "{local:?}");
    eprintln!(
        "fixture recovery: card_before_msat={original_card_msat}, card_after_msat={remaining}, pending=0, receipts=2 (one per merchant)"
    );
    Ok(())
}

// ------------------------------------------------------------------ (c) two cards on one till

#[tokio::test(flavor = "multi_thread")]
async fn two_cards_are_charged_on_one_till() -> anyhow::Result<()> {
    let fed = federation().await?;
    let Some(reg) = Registry::connect(&fed_id(&fed)).await? else { return Ok(()) };
    let mut till = Till::new(&fed, &reg, "o3 two cards", Amount::from_sats(20_000)).await?;
    let a = Rc::new(RefCell::new(SoftCard::v4()));
    let b = Rc::new(RefCell::new(SoftCard::v4()));
    let id_a = reg.provision(&a).await?;
    let id_b = reg.provision(&b).await?;
    assert_ne!(id_a, id_b);
    till.load(&a, &[1 << 16]).await?;
    till.load(&b, &[1 << 15, 1 << 14]).await?;

    for (card, price, cref) in [(&a, 20_000, "o3-c-a1"), (&b, 15_000, "o3-c-b1"), (&a, 10_000, "o3-c-a2")] {
        let (status, body) = till.charge(card, price, cref, "1234").await;
        assert_eq!(status, 200, "{cref}: {body}");
    }
    let (sa, sb) = (reg.state(&id_a).await?, reg.state(&id_b).await?);
    assert!(open_txs(&sa).is_empty() && open_txs(&sb).is_empty());
    assert!(live_msat(&sa) < 1 << 16 && live_msat(&sb) < (1 << 15) + (1 << 14));
    assert_eq!(till.sale_refs(), vec!["o3-c-a1", "o3-c-b1", "o3-c-a2"]);
    for id in [&id_a, &id_b] {
        assert!(till.ops.card_path(id).exists(), "one local file per card");
    }
    // The till's own card_state.json is not where card state went.
    let own = StateStore::open(till.dir.path().join("card_state.json"))?.state;
    assert!(own.notes.is_empty() && own.slots.is_empty());
    Ok(())
}

// ------------------------------------------------------------------ no answer to `submitted`

#[tokio::test(flavor = "multi_thread")]
async fn signed_bytes_ops_never_answered_for_are_posted_again_never_abandoned() -> anyhow::Result<()> {
    let fed = federation().await?;
    let Some(reg) = Registry::connect(&fed_id(&fed)).await? else { return Ok(()) };
    let mut till = Till::new(&fed, &reg, "o3 unanswered", Amount::from_sats(20_000)).await?;
    let mut other = Till::new(&fed, &reg, "o3 other", Amount::ZERO).await?;
    let card = Rc::new(RefCell::new(SoftCard::v4()));
    let short_id = reg.provision(&card).await?;
    till.load(&card, &[1 << 16, 1 << 15, 1 << 14]).await?;
    let local = |t: &Till| StateStore::open(t.ops.card_path(&short_id)).unwrap().state;

    // 1. No answer, and ops never got the bytes: undecided, kept, nothing queued. The repeat
    //    posts them again, ops takes them, and the charge is sent.
    till.cw.crash_point = Some(CrashPoint::SubmittedUnreachable);
    let (status, body) = till.charge(&card, 10_000, "o3-u1", "1234").await;
    till.cw.crash_point = None;
    assert_eq!((status, body["error"].as_str()), (202, Some("undecided")), "{body}");
    let s = reg.state(&short_id).await?;
    assert!(open_txs(&s)[0]["signed_hex"].is_null(), "{s}");
    let st = local(&till);
    assert!(st.pending_txs[0].ops_unconfirmed && !st.pending_txs[0].submitted && st.pending_txs[0].tx_hex.is_some());
    assert!(st.ops_outbox.is_empty(), "no rejection queued");
    let (status, body) = till.charge(&card, 10_000, "o3-u1", "1234").await;
    assert_eq!(status, 200, "{body}");
    assert!(open_txs(&reg.state(&short_id).await?).is_empty());

    // 2. Ops took the bytes but the answer was lost: the next job sees them in ops and sends.
    till.cw.crash_point = Some(CrashPoint::SubmittedAnswerLost);
    let (status, body) = till.charge(&card, 10_000, "o3-u2", "1234").await;
    till.cw.crash_point = None;
    assert_eq!(status, 202, "{body}");
    assert!(open_txs(&reg.state(&short_id).await?)[0]["signed_hex"].is_string());
    let (status, body) = till.charge(&card, 10_000, "o3-u2", "1234").await;
    assert_eq!(status, 200, "{body}");

    // 3. No answer, and meanwhile another till records the charge rejected (ops had no signed
    //    bytes): the re-post gets 409 and the charge is abandoned, never sent.
    till.cw.crash_point = Some(CrashPoint::SubmittedUnreachable);
    let (status, _) = till.charge(&card, 10_000, "o3-u3", "1234").await;
    till.cw.crash_point = None;
    assert_eq!(status, 202);
    let lost = local(&till).pending_txs[0].txid.clone();
    // The card signed the lost charge, so the other till pays from the card's other notes, and
    // the registry signs the release that frees the signed slots for a later tap.
    let (status, body) = other.charge(&card, 10_000, "o3-other", "1234").await;
    assert_eq!(status, 200, "{body}");
    let s = reg.state(&short_id).await?;
    assert!(s["releases"].as_array().unwrap().iter().any(|r| r["txid"] == lost.as_str()), "{s}");
    till.tap(&card);
    let b = card_balance_job(&mut till.cw, Some(&till.ops), &till.sales).await;
    assert_eq!(b.status, 200, "{:?}", b.body);
    let st = local(&till);
    assert!(st.pending_txs.is_empty() && st.host_pending.iter().all(|h| h.group != lost), "{st:?}");
    assert_eq!(till.sale_refs(), vec!["o3-u1".to_string(), "o3-u2".to_string()], "o3-u3 never became a sale");
    assert!(open_txs(&reg.state(&short_id).await?).is_empty());
    Ok(())
}

// ------------------------------------------------------------------ O4: holder loading

/// A holder's own wallet, separate from every till's: its own client and data directory.
struct Holder {
    wallet: Wallet,
    dir: tempfile::TempDir,
}

impl Holder {
    async fn new(fed: &FederationTest, funds: Amount) -> anyhow::Result<Self> {
        let client = fed.new_client().await;
        fund(&client, funds).await?;
        Ok(Self { wallet: Wallet::from_client(client).await?, dir: tempfile::tempdir()? })
    }

    fn loader(&self, reg: &Registry) -> anyhow::Result<Loader<'_>> {
        Loader::new(&self.wallet, &reg.url, self.dir.path())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_card_loaded_from_the_holders_wallet_is_charged_at_a_till() -> anyhow::Result<()> {
    let fed = federation().await?;
    let Some(reg) = Registry::connect(&fed_id(&fed)).await? else { return Ok(()) };
    // The till only reports the federation's keys; it puts no value on the card.
    let mut till = Till::new(&fed, &reg, "o4 till", Amount::ZERO).await?;
    let holder = Holder::new(&fed, Amount::from_sats(10_000)).await?;
    let card = Rc::new(RefCell::new(SoftCard::v4()));
    let short_id = reg.provision(&card).await?;
    let before = holder.wallet.balance_msat().await?;

    let r = holder.loader(&reg)?.load(&mut Shared::new(card.clone()), &[(1 << 16) + (1 << 14)]).await?;
    assert_eq!(r.short_id, short_id);
    assert_eq!(r.notes.iter().map(|(_, a)| a).sum::<u64>(), (1 << 16) + (1 << 14));
    assert!(holder.loader(&reg)?.pending()?.is_empty(), "the journal is empty once ops has the outcome");
    assert!(holder.wallet.balance_msat().await? < before - ((1 << 16) + (1 << 14)), "the value came from the holder's wallet");
    let s = reg.state(&short_id).await?;
    assert_eq!(live_msat(&s), (1 << 16) + (1 << 14), "{s}");
    assert!(s["notes"].as_array().unwrap().iter().all(|n| n["signature"].is_string()), "{s}");

    // The holder walks up to the till and types the PIN.
    let (status, body) = till.charge(&card, 30_000, "o4-a", "1234").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(till.sale_refs(), vec!["o4-a".to_string()]);
    let s = reg.state(&short_id).await?;
    assert!(open_txs(&s).is_empty() && live_msat(&s) < (1 << 16) + (1 << 14), "{s}");

    // A second load goes into the slots still free; the till's change notes are not touched.
    let held = live_msat(&s);
    holder.loader(&reg)?.load(&mut Shared::new(card.clone()), &[1 << 15]).await?;
    assert_eq!(live_msat(&reg.state(&short_id).await?), held + (1 << 15));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_load_with_forged_signatures_is_refused_and_the_real_ones_finish_it() -> anyhow::Result<()> {
    let fed = federation().await?;
    let Some(reg) = Registry::connect(&fed_id(&fed)).await? else { return Ok(()) };
    let _till = Till::new(&fed, &reg, "o4 keys", Amount::ZERO).await?;
    let holder = Holder::new(&fed, Amount::from_sats(10_000)).await?;
    let card = Rc::new(RefCell::new(SoftCard::v4()));
    let short_id = reg.provision(&card).await?;

    // The wallet submits, then dies before ops has the outcome.
    let mut loader = holder.loader(&reg)?;
    loader.crash = Some(LoadCrash::AfterCommit);
    let err = loader.load(&mut Shared::new(card.clone()), &[(1 << 16) + (1 << 14)]).await.expect_err("the load stops after commit");
    assert!(format!("{err:#}").contains("simulated crash after commit"), "{err:#}");
    let pending = loader.pending()?;
    assert_eq!(pending.len(), 1);
    let p = &pending[0];
    let s = reg.state(&short_id).await?;
    assert_eq!(live_msat(&s), 0, "pending, not live: {s}");

    // The federation's real signatures, as the wallet would collect them.
    let txid: fedimint_core::TransactionId = p.txid.parse().map_err(|_| anyhow::anyhow!("txid"))?;
    holder.wallet.client.api().await_transaction(txid).await;
    let mut real = vec![];
    for n in &p.notes {
        use fedimint_core::encoding::{Decodable, Encodable};
        let nonce = fedimint_mint_common::Nonce(n.nonce.parse()?);
        let key = tbs::BlindingKey::consensus_decode_hex(&n.blinding_key, &Default::default())?;
        let out = fedimint_core::OutPoint { txid, out_idx: n.out_idx };
        let sig =
            shares::note_signature(&holder.wallet, out, Amount::from_msats(n.amount_msat), nonce, key, Duration::from_secs(60)).await?;
        real.push((n.nonce.clone(), sig.consensus_encode_to_hex()));
    }
    let post = |body: Value| {
        let url = format!("{}/cards/{short_id}/load/outcome", reg.url);
        let http = reg.http.clone();
        async move { http.post(url).json(&body).send().await.unwrap().status().as_u16() }
    };
    // Swapped between the two notes: each a real signature, on the other note (and the other tier).
    let swapped = vec![(real[0].0.clone(), real[1].1.clone()), (real[1].0.clone(), real[0].1.clone())];
    assert_eq!(post(outcome_body(&p.txid, &swapped)).await, 422);
    // One bit of one signature flipped.
    let mut flipped = real.clone();
    let last = flipped[1].1.pop().unwrap();
    flipped[1].1.push(if last == '0' { '1' } else { '0' });
    assert_eq!(post(outcome_body(&p.txid, &flipped)).await, 422);
    let s = reg.state(&short_id).await?;
    assert_eq!(live_msat(&s), 0, "a refused outcome changes nothing: {s}");

    // The wallet comes back and finishes with the real signatures.
    let r = holder.loader(&reg)?.resume().await?;
    assert_eq!(r, 1);
    assert_eq!(live_msat(&reg.state(&short_id).await?), (1 << 16) + (1 << 14));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_load_that_never_left_the_wallet_frees_its_slots_on_the_next_run() -> anyhow::Result<()> {
    let fed = federation().await?;
    let Some(reg) = Registry::connect(&fed_id(&fed)).await? else { return Ok(()) };
    let _till = Till::new(&fed, &reg, "o4 uncommitted", Amount::ZERO).await?;
    let holder = Holder::new(&fed, Amount::from_sats(10_000)).await?;
    let card = Rc::new(RefCell::new(SoftCard::v4()));
    let short_id = reg.provision(&card).await?;
    let before = holder.wallet.balance_msat().await?;

    let mut loader = holder.loader(&reg)?;
    loader.crash = Some(LoadCrash::BeforeCommit);
    let err = loader.load(&mut Shared::new(card.clone()), &[1 << 16]).await.expect_err("the load stops before commit");
    assert!(format!("{err:#}").contains("simulated crash before commit"), "{err:#}");
    assert_eq!(holder.wallet.balance_msat().await?, before, "nothing left the wallet");
    let free = |s: &Value| s["notes"].as_array().unwrap().is_empty();
    assert!(!free(&reg.state(&short_id).await?), "ops holds the load pending");

    // The next run tells ops it was never sent, then loads.
    let r = holder.loader(&reg)?.load(&mut Shared::new(card.clone()), &[1 << 16]).await?;
    assert_eq!(r.resumed, 1);
    let s = reg.state(&short_id).await?;
    assert_eq!(live_msat(&s), 1 << 16, "{s}");
    assert_eq!(s["notes"].as_array().unwrap().len(), 1, "the first load left no note behind: {s}");
    Ok(())
}

// ------------------------------------------------------------------ split keying

fn unkeyed(state: &Value) -> Vec<u64> {
    state["unkeyed_slots"].as_array().unwrap().iter().map(|s| s.as_u64().unwrap()).collect()
}

fn key_in(state: &Value, slot: u64) -> Option<String> {
    state["slots"].as_array().unwrap().iter().find(|s| s["slot"] == slot).map(|s| s["pubkey"].as_str().unwrap().to_owned())
}

/// A 32-slot card registered with keys for slots 0-7 gets the rest from tills, at the taps that
/// need them: a charge whose change has no keyed slot to go to, a holder load through a till, and
/// a till's own load. Each keys the shortfall plus `KEY_AHEAD`, lowest slots first, and a key an
/// earlier tap made but never recorded is recorded as it is.
#[tokio::test(flavor = "multi_thread")]
async fn a_split_keyed_card_is_keyed_by_the_till_at_the_taps_that_need_slots() -> anyhow::Result<()> {
    use fedimint_card_host_card::CHANGE_SLOTS_FROM;
    use fedimint_card_sidecar::ops::{KEY_AHEAD, MIN_CHANGE_SPARES};
    let fed = federation().await?;
    let Some(reg) = Registry::connect(&fed_id(&fed)).await? else { return Ok(()) };
    let mut till = Till::new(&fed, &reg, "split keying", Amount::from_sats(10_000)).await?;
    let holder = Holder::new(&fed, Amount::from_sats(100_000)).await?;
    let card = Rc::new(RefCell::new(SoftCard::v4()));
    let short_id = reg.provision_split(&card).await?;
    let s = reg.state(&short_id).await?;
    assert_eq!(s["slot_count"], 32, "{s}");
    assert_eq!(unkeyed(&s), (8..32).collect::<Vec<u64>>());

    // A holder fills the eight keyed slots (0-7: slot 0 takes a note like any other); their own
    // loader keys nothing.
    let eight = (1u64 << 20) - (1 << 12);
    let r = holder.loader(&reg)?.load(&mut Shared::new(card.clone()), &[eight]).await?;
    assert_eq!(r.notes.len(), 8);
    assert_eq!(unkeyed(&reg.state(&short_id).await?).len(), 24);

    // An earlier tap keyed slot 8 on the card and died before ops heard of it.
    let earlier = card.borrow_mut().gen_key(8)?.to_string();

    // A charge: the change needs slots, none keyed is free, so the till keys them first.
    let (status, body) = till.charge(&card, 50_000, "split-1", "1234").await;
    assert_eq!(status, 200, "{body}");
    let change = body["change"].as_array().unwrap().len();
    assert!(change > 0, "a charge with change: {body}");
    let s = reg.state(&short_id).await?;
    let keyed_now = (change + KEY_AHEAD) as u64;
    // A 4.0 till also keeps MIN_CHANGE_SPARES of the offline-change slots (24 and up) keyed.
    let spares = CHANGE_SLOTS_FROM as u64..(CHANGE_SLOTS_FROM as usize + MIN_CHANGE_SPARES) as u64;
    assert_eq!(unkeyed(&s), (8 + keyed_now..32).filter(|s| !spares.contains(s)).collect::<Vec<u64>>(), "{s}");
    assert_eq!(key_in(&s, 8).as_deref(), Some(earlier.as_str()), "the earlier tap's key, recorded as it is");
    for slot in 8..8 + keyed_now {
        assert_eq!(key_in(&s, slot), Some(card.borrow_mut().get_pub(slot as u8)?.to_string()), "slot {slot}");
    }
    assert!(body["change"].as_array().unwrap().iter().all(|c| c["slot"].as_u64().unwrap() >= 8), "{body}");
    assert!(open_txs(&s).is_empty(), "{s}");

    // The same key again replays: nothing changes, not even the version.
    let v = s["version"].as_u64().unwrap();
    let again = till.ops.client.slot_keys(&short_id, &[(8, earlier.clone())]).await?;
    assert!(again.replayed && again.added.is_empty(), "{again:?}");
    assert_eq!(again.version, v);
    // Another key on a keyed slot is a renewal, not a first key: 409.
    let other = card.borrow_mut().get_pub(9)?.to_string();
    let err = till.ops.client.slot_keys(&short_id, &[(8, other)]).await.expect_err("slot 8 has a key");
    assert!(matches!(err, fedimint_card_sidecar::ops::OpsError::Changed(_)), "{err}");

    // A holder load through the till uses only the slots available for loads.
    let before = unkeyed(&reg.state(&short_id).await?);
    let free = reg.http.get(format!("{}/cards/{short_id}/slots", reg.url)).send().await?.json::<Value>().await?;
    let free_n = free["free"].as_array().unwrap().len();
    let load = holder.loader(&reg)?.with_keyer(till.ops.client.clone());
    let r = load.load(&mut Shared::new(card.clone()), &[(1 << 24) - (1 << 12)]).await?;
    assert_eq!(r.notes.len(), 12);
    let s = reg.state(&short_id).await?;
    let available = free["unkeyed_slots"].as_array().unwrap().len();
    let n = (12 - free_n + KEY_AHEAD).min(available);
    assert_eq!(unkeyed(&s), before[n..].to_vec(), "{s}");

    // A second split-keyed card has room for the till's own load on either mint.
    let card = Rc::new(RefCell::new(SoftCard::v4()));
    let short_id = reg.provision_split(&card).await?;
    let free = reg.http.get(format!("{}/cards/{short_id}/slots", reg.url)).send().await?.json::<Value>().await?;
    let free_n = free["free"].as_array().unwrap().len();
    let before = unkeyed(&reg.state(&short_id).await?);
    let notes = free_n + 2;
    let amounts: Vec<u64> = (0..notes as u32).map(|i| 1u64 << (12 + i)).collect();
    till.load(&card, &[amounts.iter().sum()]).await?;
    let s = reg.state(&short_id).await?;
    let want = before.into_iter().skip(2 + KEY_AHEAD).filter(|s| !spares.contains(s)).collect::<Vec<_>>();
    assert_eq!(unkeyed(&s), want, "{s}");
    Ok(())
}

#[path = "ops_till/quoted_payments.rs"]
mod quoted_payments;

#[tokio::test(flavor = "multi_thread")]
async fn holder_claim_change_load_and_charge() -> anyhow::Result<()> {
    use fedimint_card_sidecar::till::holder_pin;
    let fed = federation().await?;
    let fed_id = fed_id(&fed);
    let Some(mut reg) = Registry::connect(&fed_id).await? else { return Ok(()) };
    let batch = reg
        .op_post("/registry/batches", json!({"federation_id":fed_id,"count":2,"pin_policy":"holder","load_sha256":"a".repeat(64)}))
        .await?;
    reg.batch_id = batch["batch"]["batch_id"].as_u64().unwrap();
    let mut till = Till::new(&fed, &reg, "holder PIN", Amount::from_sats(10_000)).await?;
    let card = Rc::new(RefCell::new(SoftCard::v4_1()));
    let id = reg.provision(&card).await?;
    till.tap(&card);
    let balance = card_balance_job(&mut till.cw, Some(&till.ops), &till.sales).await;
    assert_eq!(balance.body["holder_pin_required"], true, "{balance:?}");
    assert_eq!(balance.body["live_msat"], 0);
    assert!(till.load(&card, &[1000]).await.is_err());
    let first = || serde_json::from_value(json!({"short_id":id,"new_pin":"5123"})).unwrap();
    till.cw.headers = None;
    let absent = holder_pin::run(&mut till.cw, Some(&till.ops), first()).await?;
    assert_eq!(absent.body["error"], "header_required");
    assert!(!card.borrow_mut().get_state()?.pin_set);
    std::fs::write(till.dir.path().join(fedimint_card_sidecar::clock::HEADER_FILE), json!({"header":softkit::H900000}).to_string())?;
    let h = fedimint_card_sidecar::clock::Headers::new(None, till.dir.path());
    till.cw.headers = Some(h.clone());
    till.tap(&card);
    // Power down, lose the response and present the same physical card again at each boundary.
    // SET_PIN may already have committed when the transport reports failure.
    for (ins, p1, after) in [(0x45, 0, false), (0x41, 1, false), (0x41, 1, true), (0x45, 1, false)] {
        card.borrow_mut().select_applet()?;
        till.cw.card = Box::new(Shared(card.clone(), Some((ins, p1, after))));
        let err = holder_pin::run(&mut till.cw, Some(&till.ops), first()).await.expect_err("the tap was interrupted");
        assert!(format!("{err:#}").contains("left the NFC field"), "interruption at {ins:02x}/{p1} after={after}: {err:#}");
        let slots: Value = reg.http.get(format!("{}/cards/{id}/slots", reg.url)).send().await?.json().await?;
        assert_eq!(slots["holder_pin_required"], true);
        assert!(slots["free"].as_array().unwrap().is_empty());
        assert_eq!(live_msat(&reg.state(&id).await?), 0);
    }
    card.borrow_mut().select_applet()?;
    till.tap(&card);
    // SET_PIN was already committed on the interrupted tap; recovering that claim needs no new anchor.
    till.cw.headers = None;
    let activated = holder_pin::run(&mut till.cw, Some(&till.ops), first()).await?;
    assert_eq!(activated.body["pin_set"], true, "{activated:?}");
    till.cw.headers = Some(h);
    let again = holder_pin::run(&mut till.cw, Some(&till.ops), first()).await?;
    assert_eq!(again.body["error"], "card_not_new");
    let change = serde_json::from_value(json!({"short_id":id,"new_pin":"7238","old_pin":"5123"}))?;
    let changed = holder_pin::run(&mut till.cw, Some(&till.ops), change).await?;
    assert_eq!(changed.body["pin_set"], true);
    till.cw.pin = Some(b"7238".to_vec());
    till.load(&card, &[8192000, 1024000]).await?;
    let (status, result) = till.charge(&card, 1_024_000, "holder-pin-e2e", "7238").await;
    assert_eq!(status, 200, "{result}");
    assert!(open_txs(&reg.state(&id).await?).is_empty());
    let claimed = Rc::new(RefCell::new(SoftCard::v4_1()));
    let other = reg.provision(&claimed).await?;
    till.tap(&claimed);
    let registry_key = till.ops.client.cert_key(Duration::from_secs(10)).await?.unwrap();
    let trust = fedimint_card_host_card::trust_card(till.cw.card.as_mut(), &hex::decode(registry_key)?)?;
    softkit::ready_for_pin(till.cw.card.as_mut())?;
    fedimint_card_host_card::set_pin_sealed(till.cw.card.as_mut(), &trust, b"6527")?;
    let req = serde_json::from_value(json!({"short_id":other,"new_pin":"5123"}))?;
    assert_eq!(holder_pin::run(&mut till.cw, Some(&till.ops), req).await?.body["error"], "card_not_new");
    assert_eq!(claimed.borrow_mut().get_state()?.wrong_tries, 0);
    Ok(())
}

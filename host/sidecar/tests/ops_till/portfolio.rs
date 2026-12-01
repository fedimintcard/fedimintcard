//! Two guardian sets, two actual wallets on disk, one process and one paired register.
//! The registry and both funded cards are disposable test fixtures.
use super::*;
use anyhow::{Context, ensure};
use fedimint_card_sidecar::portfolio::HEADER;
use std::{
    path::Path,
    process::{Child, Command},
};

struct Process(Child);
impl Process {
    async fn stop(mut self) -> anyhow::Result<()> {
        ensure!(Command::new("kill").args(["-TERM", &self.0.id().to_string()]).status()?.success(), "send SIGTERM");
        let status = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Some(status) = self.0.try_wait()? {
                    return Ok::<_, std::io::Error>(status);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .context("the two-wallet till did not stop after SIGTERM")??;
        ensure!(status.success(), "the till exited unsuccessfully: {status}");
        Ok(())
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn copy_data(from: &Path, to: &Path) -> anyhow::Result<()> {
    std::fs::create_dir(to)?;
    for entry in from.read_dir()? {
        let entry = entry?;
        let dest = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_data(&entry.path(), &dest)?;
        } else {
            std::fs::copy(entry.path(), dest)?;
        }
    }
    Ok(())
}

async fn test_card(fed: &FederationTest, reg: &Registry) -> anyhow::Result<Arc<Mutex<SoftCard>>> {
    let mut loader = Till::new(fed, reg, "Multi-wallet card loader", Amount::from_sats(20_000)).await?;
    let card = Rc::new(RefCell::new(SoftCard::v4()));
    reg.provision(&card).await?;
    loader.load(&card, &[START]).await?;
    drop(loader);
    Ok(Arc::new(Mutex::new(Rc::try_unwrap(card).ok().context("simulated card still in loader")?.into_inner())))
}

// Seed the old on-disk journals in exactly the format a 4.0 merchant could restore.
// A paid top-up and an unclaimed refund must reserve funds only in their own wallet.
fn pending_records(dir: &Path, card: &mut SoftCard, marker: u8) -> anyhow::Result<(String, u64)> {
    use fedimint_card_sidecar::{pay::PayStore, topup::TopupStore};
    use fedimint_core::bitcoin::hashes::sha256;
    std::fs::create_dir_all(dir)?;
    let short = short_id_of(&card.get_pub(0)?);
    let cert = fedimint_card_host_card::Certificate::parse(&card.get_cert()?)?;
    let topup_id = format!("t{marker:02x}");
    let topup = serde_json::from_value(json!({"topup_id":topup_id,"client_ref":format!("owed-{marker}"),
        "requested_msat":1024,"amount_msat":1024,"invoice":"test fixture","operation_id":"", "created_at_ms":0,"expires_at_ms":0,
        "state":"paid","for_card":short}))?;
    TopupStore::open(TopupStore::path_in(dir))?.insert(topup)?;
    let refund = serde_json::from_value(json!({"pay_id":0, "origin_hash":sha256::Hash::hash(&[marker;32]).to_string(),
        "payer_key":hex::encode(cert.slot0),"payer_attestation":hex::encode(cert.attest_key),"short_id":short,
        "client_ref":format!("refund-{marker}"),"bolt11":"test fixture","payment_hash":"", "invoice_msat":1024,
        "fee_reserve_msat":0,"margin_msat":0,"price_msat":1024,"invoice_expires_at_ms":0,"created_at_ms":0,
        "updated_at_ms":0,"state":"pay_failed"}))?;
    let pay = PayStore::open(PayStore::path_in(dir))?.insert(refund)?;
    Ok((topup_id, pay.pay_id))
}

fn cache_header(dir: &Path) -> anyhow::Result<()> {
    // A public Bitcoin header, used only as the synthetic cards' clock.
    let hex = "00a0ab20247d4d9f582f9750344cdf62c46d81d046be960340960100000000000000000070f96945530651135839d8adc3f40e595118ec74c7ad81a3d17bb022e554fb0c937f4268743702177ad05f92";
    let header: [u8; 80] = hex::decode(hex)?.try_into().map_err(|_| anyhow::anyhow!("header length"))?;
    fedimint_card_sidecar::clock::Headers::new(None, dir).offer(header)?;
    Ok(())
}

async fn check_holder_pin_routing(shop: &ShopProcess, id: &str, other: &str) -> anyhow::Result<()> {
    let mut registry = Registry::connect(id).await?.context("isolated registry")?;
    let batch = registry
        .op_post("/registry/batches", json!({"federation_id":id,"count":1,"pin_policy":"holder","load_sha256":"a".repeat(64)}))
        .await?;
    registry.batch_id = batch["batch"]["batch_id"].as_u64().context("batch")?;
    let card = Rc::new(RefCell::new(SoftCard::v4_1()));
    let short = registry.provision(&card).await?;
    let card = Arc::new(Mutex::new(Rc::try_unwrap(card).ok().context("card still held")?.into_inner()));
    let (code, balance, _) = tap(shop.pos, "/v1/card/balance", json!({}), card.clone(), Cut::None).await?;
    assert_eq!(code, 200, "{balance}");
    assert_eq!(balance["holder_pin_required"], true);
    let first = json!({"short_id":short,"new_pin":"5123"});
    let change = json!({"short_id":short,"old_pin":"5123","new_pin":"7238"});
    for (path, body) in [("/v1/card/first-pin", first), ("/v1/card/change-pin", change)] {
        let mut other_wallet = reqwest::header::HeaderMap::new();
        other_wallet.insert(HEADER, other.parse()?);
        let (code, declined, trace) = tap_with_headers(shop.pos, path, body.clone(), card.clone(), Cut::None, other_wallet).await?;
        assert_eq!(code, 409, "{declined}");
        assert_eq!(declined["error"], "wrong_federation");
        assert!(trace.ins.is_empty(), "The other wallet must not send a PIN command.");
        let (code, confirmed, _) = tap(shop.pos, path, body, card.clone(), Cut::None).await?;
        assert_eq!(code, 200, "{confirmed}");
        assert_eq!(confirmed["pin_set"], true);
        assert_eq!(confirmed["short_id"], short);
    }
    assert_eq!(live_msat(&registry.state(&short).await?), 0);
    Ok(())
}

struct ShopProcess {
    binary: std::path::PathBuf,
    admin: SocketAddr,
    pos: SocketAddr,
    http: reqwest::Client,
    registry: String,
    ops_token: String,
}
impl ShopProcess {
    fn launch(&self, dir: &Path) -> anyhow::Result<Process> {
        self.launch_binary(dir, &self.binary)
    }
    fn launch_binary(&self, dir: &Path, binary: &Path) -> anyhow::Result<Process> {
        Ok(Process(
            Command::new(binary)
                .args(["till", "admin"])
                .env("CARD_DATA_DIR", dir)
                .env("TILL_ADMIN_PASSWORD", "synthetic-admin-password")
                .env_remove("TILL_ADMIN_PASSWORD_FILE")
                .env("TILL_ADMIN_LISTEN", self.admin.to_string())
                .env("TILL_LISTEN", self.pos.to_string())
                .env("OPS_URL", &self.registry)
                .env("OPS_TILL_TOKEN", &self.ops_token)
                .env("TILL_ESPLORA_URL", "")
                .env("CARD_BRIDGE_URL", "http://127.0.0.1:1")
                .spawn()?,
        ))
    }
    fn admin(&self, path: &str, wallet: Option<&str>) -> reqwest::RequestBuilder {
        let b = self.http.get(format!("http://{}/admin/{path}", self.admin)).bearer_auth("synthetic-admin-password");
        match wallet {
            Some(id) => b.header(HEADER, id),
            None => b,
        }
    }
    fn add(&self, f: &FederationTest) -> reqwest::RequestBuilder {
        self.http
            .post(format!("http://{}/admin/wallets", self.admin))
            .bearer_auth("synthetic-admin-password")
            .json(&json!({"invite":f.invite_code().to_string()}))
    }
    async fn ready(&self, n: usize) -> anyhow::Result<()> {
        tokio::time::timeout(Duration::from_secs(90), async {
            loop {
                if let Ok(r) = self.admin("wallets", None).send().await
                    && let Ok(v) = r.json::<Value>().await
                    && let Some(ws) = v["wallets"].as_array()
                    && ws.len() == n
                    && ws.iter().all(|s| s["available"] == true)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .context("wallets did not become available")?;
        Ok(())
    }
    async fn wallet_msat(&self, id: &str) -> anyhow::Result<u64> {
        self.admin("status", Some(id)).send().await?.error_for_status()?.json::<Value>().await?["wallet_balance_msat"]
            .as_u64()
            .context("missing measured wallet balance")
    }
    async fn receive(&self, w: &Wallet, reference: &str, wallet_routing: bool, amount_msat: u64) -> anyhow::Result<(String, u64)> {
        fund(&w.client, Amount::from_sats(1000)).await?;
        let (notes, face) = w.export_ecash(amount_msat, false, false).await?;
        let body = json!({"client_ref":reference, "amount_msat":face.msats,"notes":notes,"merchant_pays_fee":true});
        let send = || self.http.post(format!("http://{}/pos/ecash/receive", self.pos)).bearer_auth(POS_TOKEN).json(&body);
        if wallet_routing {
            let bad = send().header(HEADER, "ff".repeat(32)).send().await?;
            assert_eq!(bad.status(), 409);
        }
        let response = send().send().await?;
        let id = w.federation_id().to_string();
        if wallet_routing {
            assert_eq!(response.headers().get(HEADER).and_then(|s| s.to_str().ok()), Some(id.as_str()));
        }
        let status = response.status();
        let r = response.json::<Value>().await?;
        assert!(status.is_success(), "{r}");
        let mut receipt = r;
        for _ in 0..45 {
            if receipt["status"] == "credited" || receipt["status"] == "paid" {
                break;
            }
            if receipt["state"] == "credited" {
                break;
            }
            let r = self.http.get(format!("http://{}/pos/ecash/status/{reference}", self.pos)).bearer_auth(POS_TOKEN).send().await?;
            receipt = r.json().await?;
            if receipt["net_msat"].is_u64() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(receipt["net_msat"].as_u64().is_some_and(|n| n > 0), "{receipt}");
        Ok((id, receipt["net_msat"].as_u64().unwrap()))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_wallets_one_pairing_and_backup_restore() -> anyhow::Result<()> {
    let Ok(url) = std::env::var("OPS_TEST_URL") else {
        eprintln!("skipped: set OPS_TEST_URL to an isolated local registry");
        return Ok(());
    };
    ensure!(
        reqwest::Url::parse(&url)?.host_str().and_then(|s| s.parse::<IpAddr>().ok()).is_some_and(|ip| ip.is_loopback()),
        "local registry required"
    );
    let v1 = Fixtures::new_primary(MintClientInit, MintInit)
        .with_module(DummyClientInit, DummyInit)
        .with_module(fedimint_ln_client::LightningClientInit { gateway_conn: None }, fedimint_ln_server::LightningInit);
    let v2 = Fixtures::new_primary(fedimint_mintv2_client::MintClientInit, fedimint_card_fed_tests::ten_msat_mint::TenMsatMint)
        .with_module(DummyClientInit, DummyInit)
        .with_module(
            fedimint_lnv2_client::LightningClientInit { gateway_conn: None, custom_meta_fn: Arc::new(|| Value::Null) },
            fedimint_lnv2_server::LightningInit,
        );
    let legacy_mint = v1.new_fed_builder(0).disable_mint_fees().build().await;
    let modern_mint = v2.new_fed_builder(0).build().await;
    let primary_v2 = std::env::var_os("FC41_UPGRADE_V2_PRIMARY").is_some();
    let (a, b) = if primary_v2 { (modern_mint, legacy_mint) } else { (legacy_mint, modern_mint) };
    let ra = Registry::connect(&fed_id(&a)).await?.unwrap();
    let rb = Registry::connect(&fed_id(&b)).await?.unwrap();
    let ca = test_card(&a, &ra).await?;
    let cb = test_card(&b, &rb).await?;
    let token = ra.enroll_reader("Dual-wallet test shop").await?;
    let sock1 = std::net::TcpListener::bind("127.0.0.1:0")?;
    let sock2 = std::net::TcpListener::bind("127.0.0.1:0")?;
    // Keep the same executable across the backup restore even if another build finishes.
    let program = tempfile::tempdir()?;
    let binary = program.path().join("card-sidecar");
    std::fs::copy(env!("CARGO_BIN_EXE_card-sidecar"), &binary)?;
    let shop = ShopProcess {
        binary,
        admin: sock1.local_addr()?,
        pos: sock2.local_addr()?,
        http: reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(90)).build()?,
        registry: url,
        ops_token: token["token"].as_str().unwrap().to_owned(),
    };
    drop((sock1, sock2));
    let dir = tempfile::tempdir()?;
    // Set FC41_LEGACY_TILL_BIN to a separately compiled, pinned 4.0 release for the public
    // binary upgrade rehearsal. The default still covers disk migration without a second build.
    let legacy = std::env::var_os("FC41_LEGACY_TILL_BIN").map(std::path::PathBuf::from);
    let original = legacy.as_deref().unwrap_or(&shop.binary);
    let joined = Command::new(original).env("CARD_DATA_DIR", dir.path()).args(["join", &a.invite_code().to_string()]).output()?;
    ensure!(joined.status.success(), "prior wallet could not join its test federation");
    std::fs::write(fedimint_card_sidecar::pos::token_path(dir.path()), POS_TOKEN)?;
    let seed = std::fs::read(dir.path().join("mnemonic"))?;
    cache_header(dir.path())?;
    let history_a = pending_records(dir.path(), &mut ca.lock().unwrap(), 1)?;
    let old_service = shop.launch_binary(dir.path(), original)?;
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            if let Ok(r) = shop.admin("status", None).send().await
                && let Ok(s) = r.json::<Value>().await
                && s["joined"] == true
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .context("previous service did not open")?;
    let wa = Wallet::from_client(a.new_client().await).await?;
    let wb = Wallet::from_client(b.new_client().await).await?;
    let (id_a, net) = shop.receive(&wa, "before-upgrade", legacy.is_none(), if primary_v2 { 131_072 } else { 16_384 }).await?;
    let old_funds = shop.admin("status", None).send().await?.json::<Value>().await?;
    assert_eq!(old_funds["wallet_balance_msat"].as_u64(), Some(net));
    drop(old_service);
    let process = shop.launch(dir.path())?;
    shop.ready(1).await?;
    let resumed = shop.admin("status", Some(&id_a)).send().await?.json::<Value>().await?;
    assert_eq!(resumed["wallet_balance_msat"], old_funds["wallet_balance_msat"]);
    let restored_receipt = shop
        .http
        .get(format!("http://{}/pos/ecash/status/before-upgrade", shop.pos))
        .bearer_auth(POS_TOKEN)
        .send()
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(restored_receipt["net_msat"].as_u64(), Some(net));
    if legacy.is_some() {
        eprintln!(
            "released_till_upgrade_verified primary_v2={primary_v2} primary_wallet_msat={net} existing_receipt=1 prior_pairing=accepted"
        );
    }
    let history_b = pending_records(&dir.path().join("wallets").join(fed_id(&b)), &mut cb.lock().unwrap(), 2)?;
    cache_header(&dir.path().join("wallets").join(fed_id(&b)))?;
    assert!(shop.add(&b).send().await?.status().is_success());
    shop.ready(2).await?;
    assert_eq!(std::fs::read(dir.path().join("mnemonic"))?, seed);
    assert_eq!(shop.add(&a).send().await?.status(), 409);
    assert_eq!(shop.admin("payout", None).send().await?.status(), 409);
    let (id_b, _) = shop.receive(&wb, "second-wallet", true, 16_384).await?;
    check_holder_pin_routing(&shop, &id_a, &id_b).await?;
    check_holder_pin_routing(&shop, &id_b, &id_a).await?;
    let phone_dir = tempfile::tempdir()?;
    let phone = fedimint_card_pos_core::store::Store::open(phone_dir.path())?;
    for (card, id, reference) in [(ca.clone(), id_a.as_str(), "tap-a"), (cb.clone(), id_b.as_str(), "tap-b")] {
        let isolated = if id == id_a { &id_b } else { &id_a };
        let (before, other_before) = (shop.wallet_msat(id).await?, shop.wallet_msat(isolated).await?);
        let short = short_id_of(&card.lock().unwrap().get_pub(0)?);
        for path in ["/v1/card/first-pin", "/v1/card/change-pin"] {
            let wrong_wallet = if id == id_a { &id_b } else { &id_a };
            let response = shop
                .http
                .post(format!("http://{}{path}", shop.pos))
                .bearer_auth(POS_TOKEN)
                .header(HEADER, wrong_wallet)
                .json(&json!({"short_id":short}))
                .send()
                .await?;
            assert_eq!(response.status(), 409);
            assert_eq!(response.json::<Value>().await?["error"], "wrong_federation");
        }
        let (code, q, _) = tap(shop.pos, Q, request(reference), card.clone(), Cut::None).await?;
        assert_eq!(code, 200, "{q}");
        let (code, r, _) = tap(shop.pos, C, approval(reference, &q), card.clone(), Cut::None).await?;
        assert_eq!(code, 200, "{r}");
        let rows = shop.admin("sales", Some(id)).send().await?.error_for_status()?.json::<Value>().await?;
        let sale = rows["sales"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["client_ref"] == reference && s["federation_id"] == id)
            .context("missing card sale")?;
        let gross = sale["received_msat"].as_u64().context("missing collected notes")?;
        let credit = sale["wallet_credit_msat"].as_u64().context("missing measured wallet credit")?;
        ensure!(gross >= credit && credit > 0 && sale["collection_pending"] == false);
        assert_eq!(shop.wallet_msat(id).await?.checked_sub(before), Some(credit));
        assert_eq!(shop.wallet_msat(isolated).await?, other_before);
        eprintln!(
            "cutover_sale wallet={reference} price_msat={} gross_msat={gross} net_msat={credit} other_wallet_delta_msat=0",
            sale["price_msat"]
        );
        let (code, balance, _) = tap(shop.pos, "/v1/card/balance", json!({}), card.clone(), Cut::None).await?;
        assert_eq!(code, 200, "{balance}");
        let r = shop
            .http
            .get(format!("http://{}/v1/offline/kit?phone={}", shop.pos, phone.phone_id()))
            .bearer_auth(POS_TOKEN)
            .header(HEADER, id)
            .send()
            .await?;
        let code = r.status();
        let kit = r.json::<Value>().await?;
        assert!(code.is_success(), "{kit}");
        phone.charge(&mut *card.lock().unwrap(), &serde_json::to_string(&kit["kit"])?, 1024, &format!("offline-{reference}"), b"1234")?;
    }
    let before_collection = [(id_a.as_str(), shop.wallet_msat(&id_a).await?), (id_b.as_str(), shop.wallet_msat(&id_b).await?)];
    let payload: Value = serde_json::from_str(&phone.drain(50).body)?;
    let sync = || shop.http.post(format!("http://{}/v1/offline/charges", shop.pos)).bearer_auth(POS_TOKEN).json(&payload);
    let r = sync().send().await?.error_for_status()?.json::<Value>().await?;
    let results = r["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|row| row["status"] == "queued"), "{r}");
    assert_eq!(
        results.iter().filter_map(|r| r["federation_id"].as_str()).collect::<std::collections::BTreeSet<_>>(),
        [id_a.as_str(), id_b.as_str()].into()
    );
    let repeated = sync().send().await?.error_for_status()?.json::<Value>().await?;
    assert!(repeated["results"].as_array().unwrap().iter().all(|r| r["status"] == "already"), "{repeated}");
    let balance = |id: String| {
        let shop = &shop;
        async move {
            let status = shop.admin("status", Some(&id)).send().await?.error_for_status()?.json::<Value>().await?;
            status["wallet_balance_msat"].as_u64().context("wallet balance")
        }
    };
    tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            let rows = get(shop.pos, "/v1/sales").await?;
            let settled = rows["sales"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|r| r["offline"] == true && r["collection_pending"] == false && r["double_spent"] == false)
                .count();
            if settled == 2 {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .context("offline collections did not settle")??;
    let settled = get(shop.pos, "/v1/sales").await?;
    let sales = settled["sales"].as_array().context("missing combined receipts")?;
    for (id, before) in before_collection {
        let row = sales.iter().find(|r| r["offline"] == true && r["federation_id"] == id).context("missing offline receipt")?;
        let gross = row["received_msat"].as_u64().context("collected note value")?;
        let delta = shop.wallet_msat(id).await?.checked_sub(before).context("wallet decreased during collection")?;
        ensure!(delta > 0 && delta <= gross);
        assert_eq!(row["wallet_credit_msat"].as_u64(), Some(delta));
        eprintln!("cutover_offline wallet={} gross_msat={gross} net_msat={delta}", if id == id_a { "a" } else { "b" });
    }
    let gross = sales.iter().map(|r| r["received_msat"].as_u64().unwrap()).sum::<u64>();
    let credit = sales
        .iter()
        .filter(|r| r["received_msat"].as_u64().unwrap() > 0)
        .try_fold(0_u64, |n, r| n.checked_add(r["wallet_credit_msat"].as_u64()?));
    assert_eq!(settled["total_received_msat"].as_u64(), Some(gross));
    assert_eq!(settled["total_wallet_credit_msat"], json!(credit));
    let r = shop
        .http
        .put(format!("http://{}/admin/payout/settings", shop.admin))
        .bearer_auth("synthetic-admin-password")
        .header(HEADER, &id_a)
        .json(&json!({"reserve_sat":0,"mode":"manual"}))
        .send()
        .await?
        .error_for_status()?;
    drop(r);
    let total = shop.admin("status", Some(&id_b)).send().await?.error_for_status()?.json::<Value>().await?;
    let settings = shop.admin("payout", Some(&id_a)).send().await?.error_for_status()?.json::<Value>().await?;
    let amount_sat = settings["ecash_step_sat"].as_u64().context("wallet payout denomination")?.max(2);
    let withdrawal = |id: &str| {
        shop.http
            .post(format!("http://{}/admin/payout/ecash", shop.admin))
            .bearer_auth("synthetic-admin-password")
            .header(HEADER, id)
            .json(&json!({"request_id":"merchant-cashout","amount_sat":amount_sat}))
    };
    let r = withdrawal(&id_a).send().await?;
    let code = r.status();
    let payout = r.json::<Value>().await?;
    assert!(code.is_success(), "{payout}");
    assert_eq!(balance(id_b.clone()).await?, total["wallet_balance_msat"].as_u64().unwrap());
    let before = [balance(id_a.clone()).await?, balance(id_b.clone()).await?];
    assert!(before.iter().all(|n| *n > 0));
    let rows = get(shop.pos, "/v1/sales").await?;
    assert_eq!(rows["count"], 6, "{rows}");
    process.stop().await?;
    let backup = tempfile::tempdir()?;
    let restored = backup.path().join("restored");
    copy_data(dir.path(), &restored)?;
    let restored_process = shop.launch(&restored)?;
    shop.ready(2).await?;
    assert_eq!([balance(id_a.clone()).await?, balance(id_b.clone()).await?], before);
    assert_eq!(get(shop.pos, "/v1/sales").await?, rows);
    for (id, reference) in [(&id_a, "before-upgrade"), (&id_b, "second-wallet")] {
        let r = shop.http.get(format!("http://{}/pos/ecash/status/{reference}", shop.pos)).bearer_auth(POS_TOKEN).send().await?;
        assert_eq!(r.headers().get(HEADER).and_then(|v| v.to_str().ok()), Some(id.as_str()));
        assert!(r.status().is_success());
    }
    assert_eq!(history_a.1, history_b.1, "numeric refund IDs overlap across wallets");
    for (id, history, marker) in [(&id_a, &history_a, 1u8), (&id_b, &history_b, 2)] {
        let r = shop.http.get(format!("http://{}/v1/topup/{}", shop.pos, history.0)).bearer_auth(POS_TOKEN).send().await?;
        assert_eq!(r.headers().get(HEADER).unwrap().to_str()?, id);
        assert_eq!(r.json::<Value>().await?["state"], "paid");
        let r = shop
            .http
            .get(format!("http://{}/v1/pay/{}", shop.pos, history.1))
            .bearer_auth(POS_TOKEN)
            .header("X-Payment-Key", hex::encode([marker; 32]))
            .send()
            .await?;
        assert_eq!(r.headers().get(HEADER).unwrap().to_str()?, id);
        assert_eq!(r.json::<Value>().await?["state"], "pay_failed");
        let status = shop.admin("payout", Some(id)).send().await?.error_for_status()?.json::<Value>().await?;
        assert_eq!(status["funds"]["obligations"]["topups_sat"], 2, "{status}");
        assert_eq!(status["funds"]["obligations"]["pays_sat"], 2, "{status}");
        assert_eq!(status["settings"]["mode"], if id == &id_a { "manual" } else { "auto" });
    }
    let ambiguous = shop.http.get(format!("http://{}/v1/pay/{}", shop.pos, history_a.1)).bearer_auth(POS_TOKEN).send().await?;
    assert_eq!(ambiguous.status(), 409);
    let payout_id = payout["payout"]["id"].as_str().context("merchant payout ID")?;
    assert!(shop.admin(&format!("payout/records/{payout_id}"), Some(&id_a)).send().await?.status().is_success());
    assert_eq!(shop.admin(&format!("payout/records/{payout_id}"), Some(&id_b)).send().await?.status(), 404);
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("X-Payment-Key", hex::encode([1u8; 32]).parse()?);
    let refund_route = format!("/v1/pay/{}/refund", history_a.1);
    let (_, wrong_card, _) = tap_with_headers(shop.pos, &refund_route, json!({}), cb, Cut::None, headers.clone()).await?;
    assert_eq!(wrong_card["error"], "wrong_card", "{wrong_card}");
    let (code, refund, _) = tap_with_headers(shop.pos, &refund_route, json!({}), ca.clone(), Cut::None, headers.clone()).await?;
    assert_eq!(code, 200, "{refund}");
    assert_eq!(refund["state"], "refunded", "{refund}");
    let (code, again, trace) = tap_with_headers(shop.pos, &refund_route, json!({}), ca, Cut::None, headers).await?;
    assert_eq!(code, 200, "{again}");
    assert_eq!(again["refund_txid"], refund["refund_txid"]);
    assert!(trace.signatures.is_empty());
    assert_eq!(balance(id_b.clone()).await?, before[1], "another wallet cannot pay this refund");
    let a = shop.admin("payout", Some(&id_a)).send().await?.error_for_status()?.json::<Value>().await?;
    assert_eq!(a["funds"]["obligations"]["pays_sat"], 0, "{a}");
    assert_eq!(a["funds"]["obligations"]["topups_sat"], 2, "{a}");
    restored_process.stop().await?;
    eprintln!("two_wallet_restore_verified wallet_a_msat={} wallet_b_msat={} receipts=6", before[0], before[1]);
    Ok(())
}

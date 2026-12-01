//! First top-up and PIN maintenance. The registry receives only certified card identity,
//! challenges and the chip's signatures. PINs travel in sealed APDUs on the card link.
use super::*;
use fedimint_card_host_card::{AppletVersion, TrustedCard, change_pin_sealed, set_pin_sealed, v3, v3_apdu, verify_pin_held};
use zeroize::Zeroize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    short_id: String,
    new_pin: String,
    old_pin: Option<String>,
}

impl Drop for Request {
    fn drop(&mut self) {
        self.new_pin.zeroize();
        self.old_pin.zeroize();
    }
}

pub(super) async fn first(State(h): State<TillHandle>, headers: HeaderMap, body: Bytes) -> Reply {
    handle(&h, &headers, body, false).await
}

pub(super) async fn change(State(h): State<TillHandle>, headers: HeaderMap, body: Bytes) -> Reply {
    handle(&h, &headers, body, true).await
}

async fn handle(h: &TillHandle, headers: &HeaderMap, body: Bytes, change: bool) -> Reply {
    let link = match link_of(h, headers) {
        Ok(Some(link)) => link,
        Ok(None) => return Reply::fail(400, "card_link_required", "tap the holder's card"),
        Err(e) => return e,
    };
    let good_pin = |p: &str| (PIN_MIN..=PIN_MAX).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit());
    let parsed = serde_json::from_slice::<Request>(&body);
    if let Ok(mut raw) = body.try_into_mut() {
        raw.as_mut().zeroize();
    }
    let r = match parsed {
        Ok(req)
            if req.short_id.len() == 8
                && req.short_id.bytes().all(|c| c.is_ascii_hexdigit())
                && req.old_pin.is_some() == change
                && good_pin(&req.new_pin)
                && req.old_pin.as_deref().is_none_or(good_pin) =>
        {
            run_job(h, None, |reply| Job::HolderPin { req, link: link.clone(), reply }).await
        }
        _ => Reply::fail(400, "bad_request", "a card id and 4 to 8 digit PINs are required"),
    };
    link.close();
    r
}

async fn matching(cw: &mut CardWallet, ops: &Ops, trust: &TrustedCard, id: &str) -> Result<crate::ops::FreeSlots> {
    let free = ops.client.slots_for(id, Some(("X-Card-Identity", &trust.identity()))).await?;
    if free.federation_id != cw.wallet.federation_id().to_string() || free.mint_version != cw.wallet.mint_version {
        return Err(OpsError::Refused(409, "the card belongs to a different federation or mint".into()).into());
    }
    Ok(free)
}

#[derive(Debug)]
pub(crate) struct Unclaimed(pub String);
impl std::fmt::Display for Unclaimed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("choose a PIN at the first top-up before using this card")
    }
}
impl std::error::Error for Unclaimed {}

impl Unclaimed {
    pub(super) fn balance(&self) -> Reply {
        Reply::ok(json!({
            "ok":true,"card_version":"4.1","holder_pin_required":true,"short_id":self.0,
            "live_msat":0,"stranded_msat":0,"stranded_until_ms":null,"notes":[],"free_slots":[],"unkeyed_slots":[]
        }))
    }
}

pub async fn run(cw: &mut CardWallet, ops: Option<&Ops>, req: Request) -> Result<Reply> {
    let Some(ops) = ops else {
        return Ok(Reply::fail(503, "registry_required", "connect the till to its registry to manage a holder PIN"));
    };
    ops.check_cert_key(cw).await;
    let version = on_card(|| cw.card.applet_version())?;
    let trust = cw.trusted_card()?;
    let id = crate::ops::short_id_of(&trust.slot0());
    if req.short_id != id {
        return Ok(Reply::fail(409, "wrong_recipient", "tap the card you checked"));
    }
    on_card(|| trust.prove_presence(cw.card.as_mut(), b"holder-pin"))?;
    let free = matching(cw, ops, &trust, &id).await?;
    let new = req.new_pin.as_bytes();
    if let Some(old) = req.old_pin.as_deref() {
        if !version.is_current()
            || free.holder_pin_required == Some(true)
            || (version == AppletVersion::V4_1 && free.holder_pin_required.is_none())
        {
            return Ok(Reply::fail(409, "holder_pin_required", "complete the first PIN before changing it"));
        }
        on_card(|| verify_pin_held(cw.card.as_mut(), &trust, old.as_bytes(), &mut |_| {}))?;
        on_card(|| change_pin_sealed(cw.card.as_mut(), &trust, old.as_bytes(), new))?;
    } else {
        if version != AppletVersion::V4_1 || free.holder_pin_required != Some(true) {
            return Ok(not_new());
        }
        let state = on_card(|| cw.card.get_state())?;
        if !state.pin_set {
            let Some(header) = cw.headers.as_ref().and_then(|h| h.latest()) else {
                return Ok(Reply::fail(503, "header_required", "connect the till to obtain a current Bitcoin header"));
            };
            if let Err(err) = on_card(|| cw.card.set_header(&header)) {
                if matches!(status_word(&err), Some(v3::SW_LITTLE_WORK | v3::SW_WRONG_DATA)) {
                    return Ok(Reply::fail(503, "header_rejected", "the card needs a different Bitcoin header; refresh the till's header"));
                }
                return Err(err);
            }
        }
        let mut body = json!({"card_identity":trust.identity()});
        let started = ops.client.holder_pin(&id, "begin", &body).await?;
        let challenge = started["challenge"].as_str().context("expected a registry activation challenge")?;
        let nonce: [u8; 32] = hex::decode(challenge)?.try_into().map_err(|_| anyhow!("invalid registry activation challenge"))?;
        let reserved = started["reserved"].as_bool().context("missing activation reservation state")?;
        body["challenge"] = json!(challenge);
        if state.pin_set {
            // A pre-claimed chip cannot turn into a new card. Only a previous pn0 proof can
            // authorize recovery, and that recovery still needs the PIN the holder chose.
            if !reserved {
                return Ok(not_new());
            }
            on_card(|| verify_pin_held(cw.card.as_mut(), &trust, new, &mut |_| {}))?;
        } else {
            let proof = on_card(|| cw.card.apdu(&v3_apdu(v3::INS_HOLDER_PIN_PROOF, 0, &nonce)))?;
            body["proof"] = json!(hex::encode(proof));
            ops.client.holder_pin(&id, "reserve", &body).await?;
            if let Err(e) = on_card(|| set_pin_sealed(cw.card.as_mut(), &trust, new)) {
                if status_word(&e) == Some(0x6985) {
                    return Ok(not_new());
                }
                return Err(e);
            }
        }
        let proof = on_card(|| cw.card.apdu(&v3_apdu(v3::INS_HOLDER_PIN_PROOF, 1, &nonce)))?;
        body["proof"] = json!(hex::encode(proof));
        let result = ops.client.holder_pin(&id, "finish", &body).await?;
        anyhow::ensure!(result["pin_set"] == true, "the registry did not confirm activation");
    }
    Ok(Reply::ok(json!({"ok":true,"short_id":id,"pin_set":true})))
}

fn not_new() -> Reply {
    Reply::fail(409, "card_not_new", "this card is not new; check its balance or ask the organiser")
}

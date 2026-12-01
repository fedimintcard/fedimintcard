//! Registry-operated, read-only adapter. Terminate TLS and authenticate the
//! registry at the reverse proxy on the same machine. No wallet or till database.
use std::{collections::BTreeSet, env, net::Ipv4Addr, sync::Arc, time::Duration};

use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::post,
};
use fedimint_api_client::api::DynGlobalApi;
use fedimint_connectors::ConnectorRegistry;
use fedimint_core::{PeerId, invite_code::InviteCode, module::ApiRequestErased};
use futures::future::try_join_all;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};

struct Bridge {
    api: DynGlobalApi,
    module: u16,
    kind: String,
    requests: Semaphore,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rpc {
    jsonrpc: String,
    id: u16,
    method: String,
    params: [Envelope; 1],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    auth: Value,
    params: Value,
}

fn readable(kind: &str, method: &str, value: &Value) -> bool {
    match (kind, method) {
        ("mint", "note_spent") => value
            .as_str()
            .is_some_and(|s| s.len() == 66 && (s.starts_with("02") || s.starts_with("03")) && s.bytes().all(|b| b.is_ascii_hexdigit())),
        ("mintv2", "recovery_count") => value.is_null(),
        ("mintv2", "recovery_slice") => value.as_array().is_some_and(
            |v| matches!(v.as_slice(), [a,b] if a.as_u64().zip(b.as_u64()).is_some_and(|(a,b)| (1..=256).contains(&b.saturating_sub(a)))),
        ),
        _ => false,
    }
}

async fn rpc(State(bridge): State<Arc<Bridge>>, Path(id): Path<u16>, Json(batch): Json<Vec<Rpc>>) -> Result<impl IntoResponse, StatusCode> {
    let peer = PeerId::from(id);
    if !bridge.api.all_peers().contains(&peer) {
        return Err(StatusCode::NOT_FOUND);
    }
    let _permit = bridge.requests.try_acquire().map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let prefix = format!("module_{}_", bridge.module);
    let mut ids = BTreeSet::new();
    if batch.is_empty()
        || batch.len() > 33
        || !batch.iter().all(|q| {
            let p = &q.params[0];
            q.jsonrpc == "2.0"
                && ids.insert(q.id)
                && p.auth.is_null()
                && ((q.method == "federation_id" && p.params.is_null())
                    || q.method.strip_prefix(&prefix).is_some_and(|m| readable(&bridge.kind, m, &p.params)))
        })
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let module = bridge.api.with_module(bridge.module);
    let replies = batch.iter().map(|q| {
        let module = &module;
        let api = &bridge.api;
        let prefix = &prefix;
        async move {
            let req = ApiRequestErased::new(&q.params[0].params);
            let result = if let Some(method) = q.method.strip_prefix(prefix) {
                module.request_raw(peer, method, &req).await
            } else {
                api.request_raw(peer, "federation_id", &req).await
            }
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
            Ok::<Value, StatusCode>(json!({"jsonrpc":"2.0","id":q.id,"result":result}))
        }
    });
    let results = timeout(Duration::from_secs(3), try_join_all(replies)).await.map_err(|_| StatusCode::GATEWAY_TIMEOUT)??;
    let source = format!("{id}/{}", bridge.api.all_peers().len());
    Ok(([("x-settlement-peer", source)], Json(results)))
}

#[tokio::main]
async fn main() -> Result<()> {
    let invite: InviteCode = std::fs::read_to_string(env::var("SETTLEMENT_INVITE_FILE")?)?.trim().parse()?;
    let expected = env::var("SETTLEMENT_FEDERATION")?;
    let module: u16 = env::var("SETTLEMENT_MODULE")?.parse()?;
    let port: u16 = env::var("SETTLEMENT_PORT")?.parse()?;
    ensure!(invite.federation_id().to_string() == expected, "invite does not match pinned federation");
    let connectors = ConnectorRegistry::build_from_client_defaults().bind().await;
    let (cfg, api) = timeout(Duration::from_secs(60), fedimint_api_client::download_from_invite_code(&connectors, &invite)).await??;
    ensure!(cfg.global.calculate_federation_id().to_string() == expected);
    ensure!(api.all_peers() == &cfg.global.api_endpoints.keys().copied().collect());
    ensure!(cfg.global.api_endpoints.values().all(|e| e.url.scheme() == "iroh"));
    let kind = cfg.modules.get(&module).ok_or_else(|| anyhow::anyhow!("missing pinned mint"))?.kind().to_string();
    ensure!(matches!(kind.as_str(), "mint" | "mintv2"), "wrong module kind");
    let bridge = Arc::new(Bridge { api, module, kind, requests: Semaphore::new(16) });
    let app = Router::new().route("/guardians/{peer}", post(rpc)).layer(DefaultBodyLimit::max(64 * 1024)).with_state(bridge);
    axum::serve(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?, app).await?;
    Ok(())
}

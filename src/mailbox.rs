use crate::{
    ApiError, App, Result,
    auth::{self, INVALID, UNAVAILABLE},
    profile,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::Redirect,
    routing::{get, post},
};
use axum_extra::extract::CookieJar;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use std::{env, time::Duration};
use subtle::ConstantTimeEq;
use uuid::Uuid;
const DENIED: ApiError = ApiError(StatusCode::FORBIDDEN, "admin_denied");
const MISSING: ApiError = ApiError(StatusCode::NOT_FOUND, "admin_missing");
const CONFLICT: ApiError = ApiError(StatusCode::CONFLICT, "admin_conflict");
pub const PERMISSION: &str = "mailboxes.create";
const DOMAIN: &str = "killerwave.xyz";
const ORIGIN: &str = "https://mail.killerwave.xyz";
pub struct Service {
    endpoint: String,
    username: String,
    password: String,
    key: String,
    bridge_key: String,
    http: reqwest::Client,
}
impl Service {
    pub fn from_env() -> anyhow::Result<Option<Self>> {
        let Ok(endpoint) = env::var("MAILBOX_JMAP_URL") else {
            return Ok(None);
        };
        let url = reqwest::Url::parse(&endpoint)?;
        anyhow::ensure!(
            url.scheme() == "https" && url.username().is_empty() && url.password().is_none(),
            "invalid mailbox management url"
        );
        let account: ServerCredentials =
            serde_json::from_slice(&std::fs::read(env::var("MAILBOX_CREDENTIALS_FILE")?)?)?;
        let key = env::var("MAILBOX_DERIVATION_KEY")?;
        let bridge_key = env::var("MAILBOX_BRIDGE_KEY")?;
        anyhow::ensure!(
            key.len() >= 43 && bridge_key.len() >= 43 && key != bridge_key,
            "invalid mailbox keys"
        );
        Ok(Some(Self {
            endpoint,
            username: account.username,
            password: account.secret,
            key,
            bridge_key,
            http: reqwest::Client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(8))
                .build()?,
        }))
    }
    fn web_password(&self, id: Uuid) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.key.as_bytes())
            .expect("hmac accepts arbitrary key length");
        mac.update(b"killerwave webmail\0");
        mac.update(id.as_bytes());
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }
    async fn call(&self, method: &str, data: Value) -> Result<Value> {
        let response = self.http.post(&self.endpoint).basic_auth(&self.username, Some(&self.password))
            .json(&json!({"using":["urn:ietf:params:jmap:core","urn:stalwart:jmap"],"methodCalls":[[method,data,"kw"]]}))
            .send().await.map_err(|_| UNAVAILABLE)?.error_for_status().map_err(|_| UNAVAILABLE)?
            .json::<Value>().await.map_err(|_| UNAVAILABLE)?;
        let reply = &response["methodResponses"][0];
        if reply[0].as_str() != Some(method) {
            eprintln!("mailbox management method failed: {method}");
            return Err(UNAVAILABLE);
        }
        Ok(reply[1].clone())
    }
    async fn create(&self, row: &Mailbox) -> Result<String> {
        let ids = self.call("x:Domain/query", json!({})).await?;
        let domains = self
            .call(
                "x:Domain/get",
                json!({"ids":ids["ids"],"properties":["id","name"]}),
            )
            .await?;
        let domain = domains["list"]
            .as_array()
            .and_then(|list| list.iter().find(|row| row["name"] == DOMAIN))
            .and_then(|row| row["id"].as_str())
            .ok_or(UNAVAILABLE)?;
        let matches = self
            .call(
                "x:Account/query",
                json!({"filter":{"domainId":domain,"name":row.local_part}}),
            )
            .await?;
        if let Some(items) = matches["ids"].as_array().filter(|items| !items.is_empty()) {
            let accounts = self
                .call(
                    "x:Account/get",
                    json!({"ids":items,"properties":["id","name","description"]}),
                )
                .await?;
            let marker = format!("killerwave:{}", row.id);
            return accounts["list"]
                .as_array()
                .and_then(|list| list.iter().find(|item| item["name"] == row.local_part))
                .filter(|item| item["description"] == marker)
                .and_then(|item| item["id"].as_str())
                .map(str::to_owned)
                .ok_or(CONFLICT);
        }
        let reply = self.call("x:Account/set", json!({"create":{"new":{
            "@type":"User","name":row.local_part,"domainId":domain,"description":format!("killerwave:{}", row.id),
            "roles":{"@type":"User"},"credentials":{"0":{"@type":"Password","secret":self.web_password(row.id)}}
        }}})).await?;
        reply["created"]["new"]["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| {
                eprintln!("mailbox could not be provisioned");
                UNAVAILABLE
            })
    }
}
#[derive(Deserialize)]
struct ServerCredentials {
    username: String,
    secret: String,
}
#[derive(Serialize, sqlx::FromRow)]
pub struct Mailbox {
    pub id: Uuid,
    pub local_part: String,
    #[serde(skip)]
    remote_id: Option<String>,
}
pub async fn list(db: &sqlx::PgPool, account: Uuid) -> Result<Vec<Mailbox>> {
    Ok(sqlx::query_as("SELECT id,local_part,remote_id FROM mailboxes WHERE account_id=$1 AND remote_id IS NOT NULL ORDER BY local_part")
        .bind(account).fetch_all(db).await?)
}
pub async fn provision(app: &App, account: Uuid, local_part: &str) -> Result<Mailbox> {
    let service = app.0.mailbox.as_ref().ok_or(UNAVAILABLE)?;
    if !(2..=64).contains(&local_part.len())
        || !local_part
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
        || !local_part
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !local_part
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
        || local_part.contains("..")
        || matches!(local_part, "admin" | "postmaster" | "abuse")
    {
        return Err(INVALID);
    }
    let mut tx = app.0.db.begin().await?;
    let eligible: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM accounts WHERE id=$1 AND username IS NOT NULL AND deleted_at IS NULL AND NOT review_account)")
        .bind(account).fetch_one(&mut *tx).await?;
    if !eligible {
        return Err(MISSING);
    }
    sqlx::query("INSERT INTO mailboxes(id,account_id,local_part) VALUES($1,$2,$3) ON CONFLICT(local_part) DO NOTHING")
        .bind(Uuid::new_v4()).bind(account).bind(local_part).execute(&mut *tx).await?;
    tx.commit().await?;
    let mut tx = app.0.db.begin().await?;
    let mut row: Mailbox = sqlx::query_as("SELECT id,local_part,remote_id FROM mailboxes WHERE account_id=$1 AND local_part=$2 FOR UPDATE")
        .bind(account).bind(local_part).fetch_optional(&mut *tx).await?.ok_or(CONFLICT)?;
    if row.remote_id.is_none() {
        let remote_id = service.create(&row).await?;
        sqlx::query("UPDATE mailboxes SET remote_id=$2 WHERE id=$1")
            .bind(row.id)
            .bind(&remote_id)
            .execute(&mut *tx)
            .await?;
        row.remote_id = Some(remote_id);
    }
    tx.commit().await?;
    Ok(row)
}
async fn mine(State(app): State<App>, jar: CookieJar) -> Result<Json<Vec<Mailbox>>> {
    let viewer = profile::completed(&app, &jar).await?;
    Ok(Json(list(&app.0.db, viewer.id).await?))
}
#[derive(Deserialize)]
struct Challenge {
    state: String,
}
async fn start(
    State(app): State<App>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Query(input): Query<Challenge>,
) -> Result<Redirect> {
    if input.state.len() != 64 || !input.state.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(INVALID);
    }
    app.0.mailbox.as_ref().ok_or(UNAVAILABLE)?;
    let viewer = profile::completed(&app, &jar).await?;
    let session = auth::security::session(&jar)?;
    let token = auth::token();
    let result = sqlx::query(
        "INSERT INTO mailbox_logins(digest,session_id,mailbox_id)
        SELECT $1,$2,id FROM mailboxes WHERE id=$3 AND account_id=$4 AND remote_id IS NOT NULL",
    )
    .bind(auth::digest(&token))
    .bind(session)
    .bind(id)
    .bind(viewer.id)
    .execute(&app.0.db)
    .await?;
    if result.rows_affected() != 1 {
        return Err(MISSING);
    }
    Ok(Redirect::to(&format!(
        "{ORIGIN}/?_kw_ticket={token}&_kw_state={}",
        input.state
    )))
}
#[derive(Deserialize)]
struct Token {
    token: String,
}
#[derive(Serialize)]
struct Login {
    email: String,
    password: String,
    session: String,
}
pub fn is_internal(path: &str) -> bool {
    path.starts_with("/api/mail/internal/")
}
fn bridge<'a>(app: &'a App, headers: &HeaderMap) -> Result<&'a Service> {
    let service = app.0.mailbox.as_ref().ok_or(UNAVAILABLE)?;
    let supplied = headers
        .get("x-kw-mail-bridge")
        .map(|v| v.as_bytes())
        .unwrap_or_default();
    if !bool::from(service.bridge_key.as_bytes().ct_eq(supplied)) {
        return Err(DENIED);
    }
    Ok(service)
}
async fn claim(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Token>,
) -> Result<Json<Login>> {
    let service = bridge(&app, &headers)?;
    if input.token.len() != 43 {
        return Err(INVALID);
    }
    let mut tx = app.0.db.begin().await?;
    let (session, id, local): (String, Uuid, String) = sqlx::query_as(
        "DELETE FROM mailbox_logins l USING sessions s, mailboxes m, accounts a
        WHERE l.digest=$1 AND s.id=l.session_id AND s.expires_at>now() AND l.expires_at>now()
        AND m.id=l.mailbox_id AND m.account_id=s.account_id AND m.remote_id IS NOT NULL
        AND a.id=s.account_id AND a.deleted_at IS NULL AND NOT a.review_account
        RETURNING s.id,m.id,m.local_part",
    )
    .bind(auth::digest(&input.token))
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(DENIED)?;
    let proof = auth::token();
    sqlx::query("INSERT INTO mailbox_sessions(digest,session_id,mailbox_id) VALUES($1,$2,$3)")
        .bind(auth::digest(&proof))
        .bind(session)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(Login {
        email: format!("{local}@{DOMAIN}"),
        password: service.web_password(id),
        session: proof,
    }))
}
async fn validate(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Token>,
) -> Result<StatusCode> {
    bridge(&app, &headers)?;
    if input.token.len() != 43 {
        return Err(INVALID);
    }
    let active: bool = sqlx::query_scalar("SELECT EXISTS(
        SELECT 1 FROM mailbox_sessions m JOIN sessions s ON s.id=m.session_id JOIN mailboxes b ON b.id=m.mailbox_id
        JOIN accounts a ON a.id=s.account_id WHERE m.digest=$1 AND m.expires_at>now() AND s.expires_at>now()
        AND b.account_id=a.id AND b.remote_id IS NOT NULL AND a.deleted_at IS NULL AND NOT a.review_account)")
        .bind(auth::digest(&input.token)).fetch_one(&app.0.db).await?;
    if !active {
        return Err(DENIED);
    }
    Ok(StatusCode::NO_CONTENT)
}
async fn own_service(app: &App, jar: &CookieJar, id: Uuid) -> Result<String> {
    let viewer = profile::completed(app, jar).await?;
    sqlx::query_scalar(
        "SELECT remote_id FROM mailboxes WHERE account_id=$1 AND id=$2 AND remote_id IS NOT NULL",
    )
    .bind(viewer.id)
    .bind(id)
    .fetch_optional(&app.0.db)
    .await?
    .ok_or(MISSING)
}
#[derive(Deserialize)]
struct DeviceLabel {
    label: String,
}
async fn device_list(
    State(app): State<App>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>> {
    let remote = own_service(&app, &jar, id).await?;
    let service = app.0.mailbox.as_ref().ok_or(UNAVAILABLE)?;
    let ids = service
        .call("x:AppPassword/query", json!({"accountId":remote}))
        .await?;
    let reply = service.call("x:AppPassword/get",json!({"accountId":remote,"ids":ids["ids"],"properties":["id","description","createdAt"]})).await?;
    Ok(Json(reply["list"].clone()))
}
async fn device_create(
    State(app): State<App>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Json(input): Json<DeviceLabel>,
) -> Result<Json<Value>> {
    let label = input.label.trim();
    if label.is_empty() || label.chars().count() > 64 || label.chars().any(char::is_control) {
        return Err(INVALID);
    }
    let remote = own_service(&app, &jar, id).await?;
    let service = app.0.mailbox.as_ref().ok_or(UNAVAILABLE)?;
    let reply = service
        .call(
            "x:AppPassword/set",
            json!({"accountId":remote,"create":{"client":{
                "description":label,"permissions":{"@type":"Inherit"},"allowedIps":{}
            }}}),
        )
        .await?;
    let result = &reply["created"]["client"];
    if result["secret"].as_str().is_none() {
        return Err(CONFLICT);
    }
    Ok(Json(json!({"secret":result["secret"]})))
}
async fn device_remove(
    State(app): State<App>,
    jar: CookieJar,
    Path((id, device)): Path<(Uuid, String)>,
) -> Result<StatusCode> {
    let remote = own_service(&app, &jar, id).await?;
    let service = app.0.mailbox.as_ref().ok_or(UNAVAILABLE)?;
    let reply = service
        .call(
            "x:AppPassword/set",
            json!({"accountId":remote,"destroy":[device]}),
        )
        .await?;
    if reply["notDestroyed"].get(&device).is_some() {
        return Err(MISSING);
    }
    Ok(StatusCode::NO_CONTENT)
}
pub async fn bootstrap(app: &App) {
    if app.0.mailbox.is_none() {
        return;
    }
    let id = sqlx::query_scalar("SELECT a.id FROM mailbox_managers m JOIN accounts a ON a.id=m.account_id WHERE a.username='dev' AND a.deleted_at IS NULL AND NOT EXISTS(SELECT 1 FROM mailboxes WHERE local_part='ceo' AND remote_id IS NOT NULL)")
        .fetch_optional(&app.0.db).await;
    if let Ok(Some(id)) = id {
        if provision(app, id, "ceo").await.is_err() {
            eprintln!("initial ceo mailbox provisioning failed");
        }
    }
}
pub fn routes() -> Router<App> {
    Router::new()
        .route("/api/mail", get(mine))
        .route("/api/mail/{id}/start", get(start))
        .route(
            "/api/mail/{id}/devices",
            get(device_list).post(device_create),
        )
        .route(
            "/api/mail/{id}/devices/{device}/revoke",
            post(device_remove),
        )
        .route("/api/mail/internal/claim", post(claim))
        .route("/api/mail/internal/validate", post(validate))
}

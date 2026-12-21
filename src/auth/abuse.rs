use super::{RATE, UNAVAILABLE, key, rate_on};
use crate::{ApiError, App, Result};
use altcha::{
    Challenge, CreateChallengeOptions, Payload, VerifySolutionOptions, create_challenge,
    verify_solution,
};
use axum::{
    Json,
    extract::{ConnectInfo, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use rand::{Rng, rngs::OsRng};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};
use time::OffsetDateTime;
use tokio::sync::Semaphore;
const CAPTCHA: ApiError = ApiError(StatusCode::BAD_REQUEST, "captcha_invalid");
const LEGACY_LIMIT: ApiError = ApiError(StatusCode::TOO_MANY_REQUESTS, "captcha_required");
const MAIL_LIMIT: ApiError = ApiError(StatusCode::TOO_MANY_REQUESTS, "email_rate");
const CAPTCHA_TTL: i64 = 300;
const WINDOW: Duration = Duration::from_secs(10);
const DAY: i64 = 86_400;
const REGISTER_DAY: i32 = 60;
#[derive(Clone, Copy)]
pub struct ClientNet(IpAddr);
impl ClientNet {
    fn new(address: IpAddr) -> Self {
        let address = match address.to_canonical() {
            IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(ip.to_bits() & (u128::MAX << 64))),
            ip => ip,
        };
        Self(address)
    }
}
pub struct Protection {
    window: Mutex<Window>,
    pub smtp: Semaphore,
    daily: i32,
}
struct Window {
    until: Instant,
    auth: HashMap<IpAddr, u16>,
    reads: HashMap<IpAddr, u16>,
    auth_total: u16,
}
impl Window {
    fn new(now: Instant) -> Self {
        Self {
            until: now + WINDOW,
            auth: HashMap::new(),
            reads: HashMap::new(),
            auth_total: 0,
        }
    }
}
impl Protection {
    pub fn from_env() -> anyhow::Result<Self> {
        let daily = match std::env::var("AUTH_EMAIL_DAILY_LIMIT") {
            Ok(raw) => raw.parse()?,
            Err(std::env::VarError::NotPresent) => 120,
            Err(error) => return Err(error.into()),
        };
        anyhow::ensure!(
            (1..=10_000).contains(&daily),
            "AUTH_EMAIL_DAILY_LIMIT must be between 1 and 10000"
        );
        Ok(Self::new(daily))
    }
    pub fn new(daily: i32) -> Self {
        Self {
            window: Mutex::new(Window::new(Instant::now())),
            smtp: Semaphore::new(4),
            daily,
        }
    }
    fn admits(&self, ip: ClientNet, auth: bool) -> bool {
        let mut window = self
            .window
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let now = Instant::now();
        if window.until <= now {
            *window = Window::new(now);
        }
        if auth && window.auth_total >= 320 {
            return false;
        }
        let (sources, limit) = if auth {
            (&mut window.auth, 40)
        } else {
            (&mut window.reads, 180)
        };
        if sources.len() >= 4096 && !sources.contains_key(&ip.0) {
            return false;
        }
        let hits = sources.entry(ip.0).or_default();
        if *hits >= limit {
            return false;
        }
        *hits += 1;
        if auth {
            window.auth_total += 1;
        }
        true
    }
}
pub async fn limit(State(app): State<App>, mut request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let auth = path.starts_with("/api/auth/") || path == "/api/settings/email";
    let expensive_read =
        request.method() == Method::GET && matches!(path, "/api/feed" | "/api/discover");
    if auth || expensive_read {
        let forwarded = app
            .0
            .secure
            .then(|| request.headers().get("x-killerwave-client-ip"))
            .flatten()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<IpAddr>().ok());
        let peer = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|value| value.0.ip());
        let ip = ClientNet::new(forwarded.or(peer).unwrap_or(Ipv4Addr::LOCALHOST.into()));
        if !app.0.abuse.admits(ip, auth) {
            let mut response = RATE.into_response();
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("10"));
            return response;
        }
        request.extensions_mut().insert(ip);
    }
    next.run(request).await
}
fn signing_secret(app: &App) -> String {
    key(app, "registration captcha", "altcha")
}
pub async fn challenge(State(app): State<App>) -> Result<Json<Challenge>> {
    let options = CreateChallengeOptions {
        cost: 3000,
        counter: Some(OsRng.gen_range(120..=400)),
        key_prefix_length: Some(8),
        expires_at: Some(OffsetDateTime::now_utc().unix_timestamp() + CAPTCHA_TTL),
        hmac_signature_secret: Some(signing_secret(&app)),
        ..Default::default()
    };
    create_challenge(options).map(Json).map_err(|_| UNAVAILABLE)
}
pub(super) async fn verify(app: &App, proof: &Payload) -> Result<()> {
    let verified = verify_solution(VerifySolutionOptions::new(
        &proof.challenge,
        &proof.solution,
        signing_secret(app),
    ))
    .is_ok_and(|value| value.verified);
    if !verified {
        return Err(CAPTCHA);
    }
    let used = sqlx::query(
        "INSERT INTO rate_limits(id,hits,expires_at) VALUES($1,1,now() + interval '10 minutes')
         ON CONFLICT DO NOTHING",
    )
    .bind(key(
        app,
        "used registration captcha",
        &proof.challenge.parameters.nonce,
    ))
    .execute(&app.0.db)
    .await?;
    if used.rows_affected() != 1 {
        return Err(CAPTCHA);
    }
    Ok(())
}
#[derive(Clone, Copy)]
pub(super) enum MailKind {
    Register { client: ClientNet, proved: bool },
    Login { client: ClientNet },
    Change { client: ClientNet },
}
pub(super) async fn reserve_email(app: &App, recipient: &str, kind: MailKind) -> Result<()> {
    let client = match kind {
        MailKind::Register { client, .. }
        | MailKind::Login { client }
        | MailKind::Change { client } => client,
    };
    let recipient = app.0.contacts.email_lookup(recipient);
    let mut tx = app.0.db.begin().await?;
    rate_on(
        app,
        &mut *tx,
        &format!("auth-mail-recipient-hour:{recipient}"),
        4,
        3600,
    )
    .await
    .map_err(mail_limit)?;
    rate_on(
        app,
        &mut *tx,
        &format!("auth-mail-recipient-day:{recipient}"),
        8,
        DAY,
    )
    .await
    .map_err(mail_limit)?;
    rate_on(
        app,
        &mut *tx,
        &format!("auth-mail-ip-hour:{}", client.0),
        25,
        3600,
    )
    .await
    .map_err(mail_limit)?;
    if matches!(kind, MailKind::Change { .. }) {
        rate_on(app, &mut *tx, "auth-changes-day", 20, DAY)
            .await
            .map_err(mail_limit)?;
    }
    if let MailKind::Register { proved, .. } = kind {
        if !proved {
            rate_on(
                app,
                &mut *tx,
                &format!("auth-signup-unproved-ip:{}", client.0),
                3,
                DAY,
            )
            .await
            .map_err(legacy_limit)?;
            rate_on(app, &mut *tx, "auth-signup-unproved-day", 16, DAY)
                .await
                .map_err(legacy_limit)?;
        }
        rate_on(
            app,
            &mut *tx,
            &format!("auth-signup-ip:{}", client.0),
            15,
            DAY,
        )
        .await
        .map_err(mail_limit)?;
        rate_on(
            app,
            &mut *tx,
            "auth-signup-day",
            REGISTER_DAY.min((app.0.abuse.daily / 2).max(1)),
            DAY,
        )
        .await
        .map_err(mail_limit)?;
    }
    rate_on(app, &mut *tx, "auth-mail-minute", 15, 60)
        .await
        .map_err(mail_limit)?;
    rate_on(app, &mut *tx, "auth-mail-day", app.0.abuse.daily, DAY)
        .await
        .map_err(mail_limit)?;
    tx.commit().await?;
    Ok(())
}
fn mail_limit(error: ApiError) -> ApiError {
    if error.0 == RATE.0 { MAIL_LIMIT } else { error }
}
fn legacy_limit(error: ApiError) -> ApiError {
    if error.0 == RATE.0 {
        LEGACY_LIMIT
    } else {
        error
    }
}

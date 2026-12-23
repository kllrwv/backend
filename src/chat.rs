mod actions;
pub(crate) mod groups;
pub(crate) mod moderation;
use crate::{
    ApiError, App, Result,
    auth::{self, INVALID},
    profile,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use axum_extra::extract::CookieJar;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
const MISSING: ApiError = ApiError(StatusCode::NOT_FOUND, "profile_unavailable");
const FAILURE: ApiError = ApiError(StatusCode::INTERNAL_SERVER_ERROR, "unavailable");
const LIMIT: usize = 12 * 1024 * 1024;
pub fn routes() -> Router<App> {
    Router::new()
        .merge(actions::routes())
        .merge(groups::routes())
        .route("/api/chats", get(inbox))
        .route("/api/chats/watch", get(watch))
        .route("/api/chats/media/{id}", get(media))
        .route(
            "/api/chats/{peer}",
            get(history)
                .post(send)
                .layer(DefaultBodyLimit::max(LIMIT + 32768)),
        )
        .route("/api/chats/{peer}/read", post(read))
}
#[derive(Deserialize, Serialize, Default)]
#[serde(default)]
struct Content {
    reply: Option<i64>,
    quote: String,
    edited: bool,
    reactions: [String; 2],
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    votes: std::collections::BTreeMap<Uuid, String>,
    text: String,
    post: Option<Uuid>,
    mime: Option<String>,
    round: bool,
    voice: bool,
    duration_ms: Option<u32>,
    waveform: Vec<u8>,
    title: String,
}
#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    sender: Uuid,
    recipient: Uuid,
    request: Uuid,
    sent: i64,
    seen: bool,
    payload: Vec<u8>,
}
impl Row {
    fn deleted_key(&self, app: &App) -> String {
        auth::key(
            app,
            "dm-deleted",
            &format!("{}:{}:{}", self.sender, self.recipient, self.request),
        )
    }
    fn cipher(&self, app: &App, field: &str) -> Result<(LessSafeKey, Aad<Vec<u8>>)> {
        let context = format!(
            "{}:{}:{}:{field}",
            self.sender, self.recipient, self.request
        );
        let key = auth::keyed(app, "dm-v1", &context);
        Ok((
            LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).map_err(|_| FAILURE)?),
            Aad::from(context.into_bytes()),
        ))
    }
    fn seal(&self, app: &App, field: &str, mut bytes: Vec<u8>) -> Result<Vec<u8>> {
        let (key, aad) = self.cipher(app, field)?;
        let nonce = rand::random::<[u8; 12]>();
        key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), aad, &mut bytes)
            .map_err(|_| FAILURE)?;
        bytes.extend(nonce);
        Ok(bytes)
    }
    fn open(&self, app: &App, field: &str, mut bytes: Vec<u8>) -> Result<Vec<u8>> {
        let pos = bytes.len().checked_sub(12).ok_or(FAILURE)?;
        let nonce = Nonce::try_assume_unique_for_key(&bytes[pos..]).map_err(|_| FAILURE)?;
        let (key, aad) = self.cipher(app, field)?;
        let len = key
            .open_in_place(nonce, aad, &mut bytes[..pos])
            .map_err(|_| FAILURE)?
            .len();
        bytes.truncate(len);
        Ok(bytes)
    }
    fn content(&self, app: &App) -> Result<Content> {
        serde_json::from_slice(&self.open(app, "content", self.payload.clone())?)
            .map_err(|_| FAILURE)
    }
    fn view(&self, app: &App, me: Uuid) -> Result<Value> {
        Ok({
            let mut body = self.content(app)?;
            if me == self.recipient {
                body.reactions.swap(0, 1)
            }
            json!({"id":self.id,"mine":self.sender==me,"request":self.request,"sent":self.sent,"seen":self.seen,"body":body})
        })
    }
}
const PAIR: &str = "(sender=$1 and recipient=$2 and not sender_hidden) or (sender=$2 and recipient=$1 and not recipient_hidden)";
const ROW: &str = "id,sender,recipient,request,extract(epoch from sent)::bigint sent,seen,payload";
const PERSON: &str = "jsonb_build_object('id',a.id,'username',a.username,'name',a.display_name,'verified',a.verified,'avatar',not a.avatar_hidden and (a.avatar is not null or a.avatar_object_id is not null),'allowed',audience_allows(a.id,$1,a.message_access),'last',case when a.show_online and (select show_online from accounts where id=$1) then extract(epoch from a.last_seen)::bigint end)";
async fn person(app: &App, me: Uuid, peer: Uuid) -> Result<Value> {
    sqlx::query_scalar(&format!("select {PERSON} || jsonb_build_object('can_report',exists(select from live_direct_messages where sender=$2 and recipient=$1 and not recipient_hidden)) from accounts a where a.id=$2 and a.id<>$1 and a.username is not null and a.deleted_at is null and not accounts_blocked(a.id,$1)"))
    .bind(me).bind(peer).fetch_optional(&app.0.db).await?.ok_or(MISSING)
}
async fn inbox(State(app): State<App>, jar: CookieJar) -> Result<Json<Value>> {
    let me = profile::completed(&app, &jar).await?.id;
    let rows=sqlx::query(&format!("with peers as (
        select recipient peer,max(id) latest from live_direct_messages where sender=$1 and not sender_hidden group by recipient union all
        select sender,max(id) from live_direct_messages where recipient=$1 and not recipient_hidden group by sender
    ), recent as (select peer,max(latest) latest from peers group by peer)
    select {PERSON} person, m.*, (select count(*) from live_direct_messages where sender=a.id and recipient=$1 and not recipient_hidden and not seen) unread
    from recent join accounts a on a.id=peer join (select {ROW} from live_direct_messages) m on m.id=latest
    where a.deleted_at is null and not accounts_blocked(a.id,$1) order by latest desc"))
    .bind(me).fetch_all(&app.0.db).await?;
    use sqlx::{FromRow, Row as _};
    let mut list = Vec::new();
    for row in rows {
        let mut last = Row::from_row(&row)?.view(&app, me)?;
        last["body"]["quote"] = Value::Null;
        list.push(json!({"peer":row.try_get::<Value,_>("person")?,"last":last,"unread":row.try_get::<i64,_>("unread")?}));
    }
    Ok(Json(Value::Array(list)))
}
#[derive(Deserialize)]
struct Cursor {
    before: Option<i64>,
    count: Option<i64>,
}
async fn history(
    State(app): State<App>,
    jar: CookieJar,
    Path(peer): Path<Uuid>,
    Query(q): Query<Cursor>,
) -> Result<Json<Value>> {
    let me = profile::completed(&app, &jar).await?.id;
    let user = person(&app, me, peer).await?;
    let count = q.count.unwrap_or(50).clamp(50, 500);
    let rows=sqlx::query_as::<_,Row>(&format!("select {ROW} from live_direct_messages where ({PAIR}) and least(sender,recipient)=least($1::uuid,$2::uuid) and greatest(sender,recipient)=greatest($1,$2) and id<$3 order by id desc limit $4"))
        .bind(me).bind(peer).bind(q.before.unwrap_or(i64::MAX)).bind(count+1).fetch_all(&app.0.db).await?;
    let mut messages = rows
        .iter()
        .take(count as usize)
        .rev()
        .map(|r| r.view(&app, me))
        .collect::<Result<Vec<_>>>()?;
    actions::replies(&app, me, peer, &mut messages).await?;
    Ok(Json(
        json!({"peer":user,"messages":messages,"more":rows.len()>count as usize}),
    ))
}
#[derive(Deserialize)]
struct Receipt {
    through: i64,
}
async fn read(
    State(app): State<App>,
    jar: CookieJar,
    Path(peer): Path<Uuid>,
    Json(Receipt { through: id }): Json<Receipt>,
) -> Result<StatusCode> {
    let me = profile::completed(&app, &jar).await?.id;
    person(&app, me, peer).await?;
    let result=sqlx::query("update live_direct_messages set seen=true where recipient=$1 and sender=$2 and not recipient_hidden and id<=$3 and not seen and exists(select from live_direct_messages where recipient=$1 and sender=$2 and id=$3)")
        .bind(me).bind(peer).bind(id).execute(&app.0.db).await?;
    if result.rows_affected() > 0 {
        let _ = app.0.changes.send((me, peer));
    }
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
struct Watch {
    after: Option<i64>,
}
async fn watch(
    State(app): State<App>,
    jar: CookieJar,
    Query(q): Query<Watch>,
) -> Result<Json<Value>> {
    let mut events = app.0.changes.subscribe();
    let me = profile::completed(&app, &jar).await?.id;
    let Some(after) = q.after else {
        let cursor:i64=sqlx::query_scalar("select greatest(coalesce((select max(id) from live_direct_messages where recipient=$1 and not recipient_hidden),0),coalesce((select max(id) from group_visible where viewer=$1),0))").bind(me).fetch_one(&app.0.db).await?;
        return Ok(Json(json!({"cursor":cursor,"sounds":[]})));
    };
    let incoming = |cursor: i64| {
        sqlx::query_as::<_,(i64,bool)>("select m.id,coalesce((a.notice_preferences->>'all')::boolean,true) and coalesce((a.notice_preferences->>'messages')::boolean,true) and coalesce((a.notice_preferences->>'sound')::boolean,true) from live_direct_messages m join accounts a on a.id=m.recipient join accounts u on u.id=m.sender where m.recipient=$1 and not recipient_hidden and m.id>$2 and not accounts_blocked(m.sender,m.recipient) and u.deleted_at is null union all select g.id,coalesce((a.notice_preferences->>'all')::boolean,true) and coalesce((a.notice_preferences->>'messages')::boolean,true) and coalesce((a.notice_preferences->>'sound')::boolean,true) from group_visible g join accounts a on a.id=g.viewer where g.viewer=$1 and g.sender<>$1 and g.id>$2 and not g.muted and g.id>g.through_id order by 1 limit 50").bind(me).bind(cursor).fetch_all(&app.0.db)
    };
    let mut rows = incoming(after).await?;
    if rows.is_empty() {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            while let Ok((a, b)) = events.recv().await {
                if a == me || b == me {
                    break;
                }
            }
        })
        .await;
        if profile::completed(&app, &jar).await?.id != me {
            return Err(MISSING);
        }
        rows = incoming(after).await?;
    }
    let cursor = rows.last().map(|r| r.0).unwrap_or(after);
    let sounds: Vec<_> = rows
        .into_iter()
        .filter_map(|(id, enabled)| enabled.then_some(id))
        .collect();
    Ok(Json(json!({"cursor":cursor,"sounds":sounds})))
}
async fn send(
    State(app): State<App>,
    jar: CookieJar,
    Path(peer): Path<Uuid>,
    form: Multipart,
) -> Result<Json<Value>> {
    send_to(app, jar, peer, form, false).await
}
async fn send_to(
    app: App,
    jar: CookieJar,
    peer: Uuid,
    mut form: Multipart,
    group: bool,
) -> Result<Json<Value>> {
    let me = profile::completed(&app, &jar).await?.id;
    auth::rate(&app, &format!("dm:{me}"), 90, 60).await?;
    if group {
        groups::member(&mut *app.0.db.acquire().await?, peer, me).await?;
    } else if person(&app, me, peer).await?["allowed"] != true {
        return Err(MISSING);
    }
    let mut body = Content::default();
    let mut request = None;
    let mut media = None;
    let mut permit = None;
    while let Some(field) = form.next_field().await.map_err(|_| INVALID)? {
        match field.name().unwrap_or_default() {
            "file" if media.is_none() => {
                permit = Some(app.0.upload_slots.try_acquire().map_err(|_| auth::RATE)?);
                auth::rate(&app, &format!("dm-file:{me}"), 60, 3600).await?;
                let file = crate::media::attachment(&app, field, false).await?;
                if file.bytes.len() > LIMIT {
                    return Err(INVALID);
                }
                body.mime = Some(file.mime.into());
                body.title = file.title;
                media = Some(file.bytes.to_vec());
            }
            name => {
                let name = name.to_owned();
                let data = crate::media::read(field, 16384, INVALID).await?;
                let text = std::str::from_utf8(&data).map_err(|_| INVALID)?.trim();
                match name.as_str() {
                    "request" => request = Some(Uuid::parse_str(text).map_err(|_| INVALID)?),
                    "text" if text.chars().count() <= 4000 => body.text = text.into(),
                    "reply" => body.reply = Some(text.parse().map_err(|_| INVALID)?),
                    "quote" if text.chars().count() <= 4000 => body.quote = text.into(),
                    "post" => body.post = Some(Uuid::parse_str(text).map_err(|_| INVALID)?),
                    "round" => body.round = text == "true",
                    "voice" => body.voice = text == "true",
                    "duration_ms" => body.duration_ms = Some(text.parse().map_err(|_| INVALID)?),
                    "waveform" => {
                        body.waveform = serde_json::from_str(text).map_err(|_| INVALID)?
                    }
                    _ => return Err(INVALID),
                }
            }
        }
    }
    if body.text.is_empty() && media.is_none() && body.post.is_none() {
        return Err(INVALID);
    }
    if body.round
        && !body
            .mime
            .as_deref()
            .is_some_and(|s| s.starts_with("video/"))
    {
        return Err(INVALID);
    }
    if (body.voice
        && !body
            .mime
            .as_deref()
            .is_some_and(|s| s.starts_with("audio/")))
        || body.waveform.len() > 48
        || body.waveform.iter().any(|&value| value > 100)
        || (!body.waveform.is_empty() && !body.voice)
        || body.duration_ms.is_some_and(|duration| {
            duration == 0 || duration > 120_000 || (!body.voice && !body.round)
        })
    {
        return Err(INVALID);
    }
    let row = Row {
        id: 0,
        sender: me,
        recipient: peer,
        request: request.ok_or(INVALID)?,
        sent: 0,
        seen: false,
        payload: vec![],
    };
    let payload = row.seal(
        &app,
        "content",
        serde_json::to_vec(&body).map_err(|_| FAILURE)?,
    )?;
    let mut file = media
        .map(|data| row.seal(&app, "media", data))
        .transpose()?;
    let mut tx = app.0.db.begin().await?;
    if group {
        groups::lock(&mut tx, peer, me).await?;
    } else {
        sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind(format!("dm:{}:{}", me.min(peer), me.max(peer)))
            .execute(&mut *tx)
            .await?;
    }
    let deleted: bool = sqlx::query_scalar(
        "select exists(select 1 from chat_deleted_requests where request_key=$1)",
    )
    .bind(row.deleted_key(&app))
    .fetch_one(&mut *tx)
    .await?;
    if deleted {
        return Err(MISSING);
    }
    if group {
        if let Some(saved) = groups::validate(&app, &mut tx, &row, &body).await? {
            return Ok(Json(saved));
        }
    } else {
        let previous=sqlx::query_as::<_,Row>(&format!("select {ROW} from live_direct_messages where sender=$1 and recipient=$2 and request=$3 and not sender_hidden"))
        .bind(me).bind(peer).bind(row.request).fetch_optional(&mut *tx).await?;
        if let Some(previous) = previous {
            tx.commit().await?;
            let mut view = previous.view(&app, me)?;
            actions::replies(&app, me, peer, std::slice::from_mut(&mut view)).await?;
            return Ok(Json(view));
        }
        if let Some(id) = body.reply {
            let parent = sqlx::query_as::<_, Row>(&format!(
                "select {ROW} from live_direct_messages where ({PAIR}) and id=$3 for share"
            ))
            .bind(me)
            .bind(peer)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(MISSING)?;
            if !parent.content(&app)?.text.contains(&body.quote) {
                return Err(INVALID);
            }
        } else if !body.quote.is_empty() {
            return Err(INVALID);
        }
        if let Some(post) = body.post {
            let visible: bool =
                sqlx::query_scalar("select visible_post($1,$2) and visible_post($1,$3)")
                    .bind(post)
                    .bind(me)
                    .bind(peer)
                    .fetch_one(&mut *tx)
                    .await?;
            if !visible {
                return Err(MISSING);
            }
        }
    }
    let object = if file.is_some() && (app.0.secure || app.0.media.is_some()) {
        Some(
            crate::media::stage_bytes(
                &app,
                "application/octet-stream",
                axum::body::Bytes::from(file.take().ok_or(FAILURE)?),
            )
            .await?,
        )
    } else {
        None
    };
    if group {
        if let Some(object) = object {
            crate::media::retain(&mut tx, object).await?;
        }
        let id:i64=sqlx::query_scalar("insert into group_messages(sender,room,request,payload,attachment,attachment_object_id) values($1,$2,$3,$4,$5,$6) returning id")
        .bind(me).bind(peer).bind(row.request).bind(payload).bind(file).bind(object).fetch_one(&mut *tx).await?;
        let saved = groups::one(&app, &mut tx, peer, me, id).await?;
        tx.commit().await?;
        groups::notify(&app, peer).await?;
        return Ok(Json(saved));
    }
    sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("dm-incoming:{peer}"))
        .execute(&mut *tx)
        .await?;
    if let Some(object) = object {
        crate::media::retain(&mut tx, object).await?;
    }
    let saved=sqlx::query_as::<_,Row>(&format!("insert into direct_messages(sender,recipient,request,payload,attachment,attachment_object_id)
        select $1,$2,$3,$4,$5,$7 from accounts a where a.id=$2 and a.deleted_at is null and not accounts_blocked($1,$2)
        and audience_allows($2,$1,a.message_access) and ($6::uuid is null or (visible_post($6,$1) and visible_post($6,$2)))
        on conflict(sender,recipient,request) do nothing returning {ROW}"))
        .bind(me).bind(peer).bind(row.request).bind(payload).bind(file).bind(body.post).bind(object).fetch_optional(&mut *tx).await?.ok_or(MISSING)?;
    tx.commit().await?;
    drop(permit);
    let _ = app.0.changes.send((me, peer));
    let mut view = saved.view(&app, me)?;
    actions::replies(&app, me, peer, std::slice::from_mut(&mut view)).await?;
    Ok(Json(view))
}
async fn media(
    State(app): State<App>,
    jar: CookieJar,
    Path(id): Path<i64>,
    headers: axum::http::HeaderMap,
) -> Result<Response> {
    let me = profile::completed(&app, &jar).await?.id;
    auth::rate(&app, &format!("dm-media-read:{me}"), 240, 60).await?;
    let _slot = app.0.upload_slots.acquire().await.map_err(|_| FAILURE)?;
    let result=sqlx::query(&format!("select {ROW},attachment,attachment_object_id from live_direct_messages m where id=$1 and ((sender=$2 and not sender_hidden) or (recipient=$2 and not recipient_hidden))
        and (attachment is not null or attachment_object_id is not null) and not accounts_blocked(sender,recipient)
        and not exists(select from accounts a where a.id in(m.sender,m.recipient) and a.deleted_at is not null)"))
        .bind(id).bind(me).fetch_optional(&app.0.db).await?.ok_or(MISSING)?;
    media_response(&app, result, headers).await
}
async fn media_response(
    app: &App,
    result: sqlx::postgres::PgRow,
    headers: axum::http::HeaderMap,
) -> Result<Response> {
    use sqlx::{FromRow, Row as _};
    let row = Row::from_row(&result)?;
    let mime = row.content(&app)?.mime.ok_or(MISSING)?;
    let object: Option<Uuid> = result.try_get("attachment_object_id")?;
    let inline: Option<&[u8]> = result.try_get("attachment")?;
    let cache = match object {
        Some(id) => crate::media::MediaCache::object(id),
        None => crate::media::MediaCache::bytes(inline.ok_or(MISSING)?),
    };
    if let Some(hit) = cache.revalidate(&headers) {
        return Ok(hit);
    }
    let sealed = match object {
        Some(id) => crate::media::read_private(app, id, LIMIT + 28).await?,
        None => inline.ok_or(MISSING)?.to_vec(),
    };
    let bytes = row.open(&app, "media", sealed)?;
    let len = bytes.len();
    let mut bytes = axum::body::Bytes::from(bytes);
    let mut status = StatusCode::OK;
    let mut range = None;
    if let Some(value) = cache.range(&headers) {
        let Some((start, end)) = byte_range(value, len) else {
            return Ok((
                StatusCode::RANGE_NOT_SATISFIABLE,
                [(header::CONTENT_RANGE, format!("bytes */{len}"))],
            )
                .into_response());
        };
        range = Some(format!("bytes {start}-{end}/{len}"));
        bytes = bytes.slice(start..=end);
        status = StatusCode::PARTIAL_CONTENT;
    }
    let mut response = (
        status,
        [
            (header::ACCEPT_RANGES, "bytes"),
            (header::CONTENT_TYPE, mime.as_str()),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; sandbox",
            ),
            (
                header::HeaderName::from_static("cross-origin-resource-policy"),
                "same-origin",
            ),
        ],
        bytes,
    )
        .into_response();
    if let Some(range) = range {
        response
            .headers_mut()
            .insert(header::CONTENT_RANGE, range.parse().map_err(|_| FAILURE)?);
    }
    Ok(cache.apply(response))
}
fn byte_range(value: &str, len: usize) -> Option<(usize, usize)> {
    let (a, b) = value.strip_prefix("bytes=")?.split_once('-')?;
    let last = len.checked_sub(1)?;
    let start = if a.is_empty() {
        len.saturating_sub(b.parse().ok()?)
    } else {
        a.parse().ok()?
    };
    let end = if b.is_empty() || a.is_empty() {
        last
    } else {
        last.min(b.parse().ok()?)
    };
    (start <= end).then_some((start, end))
}
#[cfg(test)]
mod tests {
    use super::byte_range;
    #[test]
    fn bounded_ranges() {
        assert_eq!(byte_range("bytes=0-1", 20), Some((0, 1)));
        assert_eq!(byte_range("bytes=10-", 20), Some((10, 19)));
        assert_eq!(byte_range("bytes=-5", 20), Some((15, 19)));
        assert_eq!(byte_range("bytes=7-40", 20), Some((7, 19)));
        for value in [
            "bytes=20-",
            "bytes=5-3",
            "bytes=-0",
            "bytes=1-2,4-6",
            "bytes=-",
        ] {
            assert_eq!(byte_range(value, 20), None);
        }
    }
}
#[cfg(test)]
mod integration;

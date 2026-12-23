mod avatar;
use super::*;
use sqlx::{FromRow, PgConnection, Row as _};
const GONE: ApiError = ApiError(StatusCode::NOT_FOUND, "group_missing");
const DENIED: ApiError = ApiError(StatusCode::FORBIDDEN, "group_denied");
const PRIVATE: ApiError = ApiError(StatusCode::FORBIDDEN, "group_privacy");
const GROUP_ROW: &str = "id,sender,room as recipient,request,extract(epoch from sent)::bigint sent,id<=through_id as seen,payload,author,username";
const SUMMARY: &str = "jsonb_build_object('id',g.id,'name',g.name,'verified',g.verified,'aliases',case when g.public then g.aliases else '{}'::text[] end,'slug',g.slug,'avatar',(select version from group_avatars where room=g.id),'description',g.description,'public',g.public,'role',m.role,'approval',g.approval,
 'pending',exists(select from group_members where room=g.id and account=$1 and role='pending'),
 'requests',case when m.role in ('owner','admin') then (select count(*) from group_members where room=g.id and role='pending') else 0 end,'muted',m.muted,'allowed',m.role is not null,'count',(select count(*) from active_members where room=g.id))";
pub(super) fn routes() -> Router<App> {
    Router::new()
        .route(
            "/api/chats/groups",
            get(list)
                .post(create)
                .layer(DefaultBodyLimit::max(avatar::LIMIT)),
        )
        .route("/api/chats/groups/address/{slug}", get(address))
        .route("/api/chats/groups/{room}/avatar", get(avatar::serve))
        .route(
            "/api/chats/groups/{room}",
            get(history)
                .post(send_group)
                .layer(DefaultBodyLimit::max(LIMIT + 32768)),
        )
        .route(
            "/api/chats/groups/{room}/manage",
            post(manage).layer(DefaultBodyLimit::max(avatar::LIMIT)),
        )
        .route("/api/chats/groups/{room}/members", get(members))
        .route("/api/chats/groups/{room}/read", post(read_group))
        .route("/api/chats/groups/{room}/messages/{id}", post(change))
        .route("/api/chats/groups/media/{id}", get(group_media))
}
#[derive(Deserialize)]
struct Settings {
    name: String,
    description: String,
    public: bool,
    slug: Option<String>,
    #[serde(default)]
    approval: bool,
}
impl Settings {
    fn validate(&self) -> Result<Option<String>> {
        if !(1..=64).contains(&self.name.trim().chars().count())
            || self.name.chars().any(char::is_control)
            || self.description.chars().count() > 240
        {
            return Err(INVALID);
        }
        if !self.public {
            return Ok(None);
        }
        Ok(Some(normalize_slug(
            self.slug.as_deref().unwrap_or_default(),
        )?))
    }
}
pub(crate) fn normalize_slug(value: &str) -> Result<String> {
    let slug = value.trim().to_ascii_lowercase();
    if !(3..=32).contains(&slug.len())
        || !slug.as_bytes()[0].is_ascii_alphanumeric()
        || !slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "group_address"));
    }
    Ok(slug)
}
fn conflict(err: sqlx::Error) -> ApiError {
    if err
        .as_database_error()
        .is_some_and(|e| e.is_unique_violation())
    {
        ApiError(StatusCode::CONFLICT, "group_taken")
    } else {
        err.into()
    }
}
async fn address(
    State(app): State<App>,
    jar: CookieJar,
    Path(slug): Path<String>,
) -> Result<Json<Value>> {
    let me = profile::completed(&app, &jar).await?.id;
    auth::rate(&app, &format!("group-link:{me}"), 60, 60).await?;
    let peer:Value=sqlx::query_scalar(&format!("select {SUMMARY} from live_groups g left join active_members m on m.room=g.id and m.account=$1 where g.public and g.id=(select room from group_addresses where address=$2) and not exists(select from group_members where room=g.id and account=$1 and role='banned')")).bind(me).bind(slug.to_ascii_lowercase()).fetch_optional(&app.0.db).await?.ok_or(GONE)?;
    Ok(Json(json!({"peer":peer,"messages":[],"more":false})))
}
#[derive(Deserialize)]
struct Search {
    q: Option<String>,
}
async fn list(
    State(app): State<App>,
    jar: CookieJar,
    Query(search): Query<Search>,
) -> Result<Json<Value>> {
    let me = profile::completed(&app, &jar).await?.id;
    let term = search.q.unwrap_or_default();
    if !term.trim().is_empty() {
        return Ok(Json(json!([])));
    }
    let rows=sqlx::query(&format!("select {SUMMARY} as info,extract(epoch from g.created)::bigint created,
 last_msg.*, (select count(*) from group_visible where viewer=$1 and room=g.id and sender<>$1 and id>through_id) unread
 from live_groups g join active_members m on m.room=g.id and m.account=$1
 left join lateral (select {GROUP_ROW} from group_visible where room=g.id and viewer=$1 order by id desc limit 1) last_msg on true
 order by last_msg.id desc nulls last,g.created desc"))
 .bind(me).fetch_all(&app.0.db).await?;
    let mut result = vec![];
    for row in rows {
        let last = if row.try_get::<Option<i64>, _>("id")?.is_some() {
            let mut message = view(&app, me, &row)?;
            message["body"]["quote"] = Value::Null;
            message
        } else {
            Value::Null
        };
        result.push(json!({"peer":row.try_get::<Value,_>("info")?,"last":last,"created":row.try_get::<i64,_>("created")?,"unread":row.try_get::<i64,_>("unread")?}));
    }
    Ok(Json(Value::Array(result)))
}
async fn create(
    State(app): State<App>,
    jar: CookieJar,
    request: axum::extract::Request,
) -> Result<Json<Value>> {
    let me = profile::completed(&app, &jar).await?.id;
    auth::rate(&app, &format!("create-room:{me}"), 10, 3600).await?;
    let (s, photo) = avatar::parse::<Settings>(&app, me, None, request).await?;
    let slug = s.validate()?;
    let mut tx = app.0.db.begin().await?;
    let id: Uuid = sqlx::query_scalar(
        "with g as (insert into chat_groups(name,description,public,approval,slug) values($1,$2,$3,$5,$6) returning id)
 insert into group_members(room,account,role) select id,$4,'owner' from g returning room",
    )
    .bind(s.name.trim())
    .bind(s.description.trim())
    .bind(s.public)
    .bind(me)
    .bind(s.approval).bind(slug)
    .fetch_one(&mut *tx)
    .await.map_err(conflict)?;
    photo.apply(&mut tx, id).await?;
    tx.commit().await?;
    let _ = app.0.changes.send((me, me));
    Ok(Json(json!({"id":id})))
}
async fn members(
    State(app): State<App>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>> {
    let me = profile::completed(&app, &jar).await?.id;
    let info:Value=sqlx::query_scalar("select jsonb_build_object('invite',case when m.role in ('owner','admin') and not g.public then g.invite end,
 'people',(select jsonb_agg(jsonb_build_object('id',a.id,'name',a.display_name,'username',a.username,'mine',a.id=$1,'role',u.role,
 'avatar',not a.avatar_hidden and (a.avatar is not null or a.avatar_object_id is not null)) order by u.role='owner' desc,u.role='admin' desc,u.joined)
 from group_members u join accounts a on a.id=u.account where u.room=g.id and a.deleted_at is null and (u.role in ('owner','admin','member') or (u.role in ('banned','pending') and m.role in ('owner','admin')))))
 from live_groups g join active_members m on m.room=g.id where g.id=$2 and m.account=$1")
 .bind(me).bind(id).fetch_optional(&app.0.db).await?.ok_or(GONE)?;
    Ok(Json(info))
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Manage {
    Join {
        invite: Option<Uuid>,
        slug: Option<String>,
    },
    Add {
        account: Uuid,
    },
    Approve {
        account: Uuid,
    },
    Decline {
        account: Uuid,
    },
    Cancel,
    Mute {
        enabled: bool,
    },
    Leave,
    Delete,
    Update(Settings),
    Rotate,
    Ban {
        account: Uuid,
    },
    Unban {
        account: Uuid,
    },
    Promote {
        account: Uuid,
    },
    Demote {
        account: Uuid,
    },
    Transfer {
        account: Uuid,
    },
}
async fn manage(
    State(app): State<App>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    request: axum::extract::Request,
) -> Result<StatusCode> {
    let me = profile::completed(&app, &jar).await?.id;
    auth::rate(&app, &format!("group-manage:{me}"), 60, 60).await?;
    let (action, photo) = avatar::parse::<Manage>(&app, me, Some(id), request).await?;
    if matches!(action, Manage::Add { .. }) {
        auth::rate(&app, &format!("group-add:{me}"), 60, 3600).await?;
    }
    if matches!(action, Manage::Join { .. }) {
        auth::rate(&app, &format!("group-join:{me}"), 30, 3600).await?;
    }
    let mut tx = app.0.db.begin().await?;
    let (public, token, approval, address): (bool, Uuid, bool, Option<String>) = sqlx::query_as(
        "select public,invite,approval,slug from chat_groups where id=$1 and deleted_at is null for update",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(GONE)?;
    let role = sqlx::query_scalar::<_, String>(
        "select role from group_members where room=$1 and account=$2",
    )
    .bind(id)
    .bind(me)
    .fetch_optional(&mut *tx)
    .await?
    .unwrap_or_default();
    let owner = role == "owner";
    let admin = owner || role == "admin";
    let active = admin || role == "member";
    let mut affected = me;
    let mut clear_pending = false;
    match action {
        Manage::Join { invite, ref slug }
            if !active
                && matches!(role.as_str(), "" | "left")
                && ((public && slug == &address) || (!public && invite == Some(token))) =>
        {
            if approval {
                let waiting: i64 = sqlx::query_scalar(
                    "select count(*) from group_members where room=$1 and role='pending'",
                )
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
                if waiting >= 200 {
                    return Err(auth::RATE);
                }
                sqlx::query("insert into group_members(room,account,role) values($1,$2,'pending') on conflict(room,account) do update set role='pending',joined=now() where group_members.role='left'").bind(id).bind(me).execute(&mut *tx).await?;
            }
        }
        Manage::Cancel if role == "pending" => {
            sqlx::query("update group_members set role='left' where account=$1 and room=$2")
                .bind(me)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        Manage::Approve { account } | Manage::Decline { account } if admin => {
            let result=sqlx::query("update group_members set role='left' where room=$1 and account=$2 and role='pending'").bind(id).bind(account).execute(&mut *tx).await?;
            if result.rows_affected() != 1 {
                return Err(DENIED);
            }
            affected = account;
        }
        Manage::Add { account } if admin && !public && account != me => {
            affected = account;
        }
        Manage::Leave if active && !owner => {
            sqlx::query("update group_members set role='left' where account=$1 and room=$2")
                .bind(me)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        Manage::Mute { enabled } if active => {
            sqlx::query("update group_members set muted=$3 where account=$1 and room=$2")
                .bind(me)
                .bind(id)
                .bind(enabled)
                .execute(&mut *tx)
                .await?;
        }
        Manage::Update(ref s) if owner => {
            let slug = s.validate()?;
            clear_pending = public != s.public || !s.approval || address != slug;
            sqlx::query("update chat_groups set name=$2,description=$3,public=$4,approval=$5,slug=$6,invite=case when public<>$4 then gen_random_uuid() else invite end where id=$1")
 .bind(id).bind(s.name.trim()).bind(s.description.trim()).bind(s.public).bind(s.approval).bind(slug).execute(&mut *tx).await.map_err(conflict)?;
            photo.apply(&mut tx, id).await?;
        }
        Manage::Rotate if admin && !public => {
            clear_pending = true;
            sqlx::query("update chat_groups set invite=gen_random_uuid() where id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        Manage::Delete if owner => {}
        Manage::Ban { account }
        | Manage::Unban { account }
        | Manage::Promote { account }
        | Manage::Demote { account }
        | Manage::Transfer { account }
            if admin && account != me =>
        {
            let current: String = sqlx::query_scalar(
                "select role from group_members where room=$1 and account=$2 for update",
            )
            .bind(id)
            .bind(account)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(DENIED)?;
            let new_role = match action {
                Manage::Ban { .. } if current == "member" || (owner && current == "admin") => {
                    "banned"
                }
                Manage::Unban { .. } if current == "banned" => "left",
                Manage::Promote { .. } if owner && current == "member" => "admin",
                Manage::Demote { .. } if owner && current == "admin" => "member",
                Manage::Transfer { .. }
                    if owner && matches!(current.as_str(), "member" | "admin") =>
                {
                    let exists:bool=sqlx::query_scalar("select exists(select from accounts where id=$1 and deleted_at is null for share)").bind(account).fetch_one(&mut *tx).await?;
                    if !exists {
                        return Err(DENIED);
                    }
                    sqlx::query(
                        "update group_members set role='admin' where room=$1 and account=$2",
                    )
                    .bind(id)
                    .bind(me)
                    .execute(&mut *tx)
                    .await?;
                    "owner"
                }
                _ => return Err(DENIED),
            };
            sqlx::query("update group_members set role=$3 where room=$1 and account=$2")
                .bind(id)
                .bind(account)
                .bind(new_role)
                .execute(&mut *tx)
                .await?;
            affected = account;
        }
        _ => return Err(DENIED),
    }
    if clear_pending {
        sqlx::query("update group_members set role='left' where room=$1 and role='pending'")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    if matches!(action, Manage::Add { .. } | Manage::Approve { .. })
        || (matches!(action, Manage::Join { .. }) && !approval)
    {
        let count: i64 = sqlx::query_scalar("select count(*) from active_members where room=$1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        if count >= 200 {
            return Err(ApiError(StatusCode::CONFLICT, "group_full"));
        }
        let added=sqlx::query("insert into group_members(room,account,role,through_id)
 select $1,$2,'member',coalesce((select max(id) from group_messages where room=$1),0) from accounts a where a.id=$2 and a.deleted_at is null and a.username is not null
 and ($2=$3 or (not accounts_blocked($2,$3) and (a.group_access='everyone' or (a.group_access='following' and exists(select from follows where follower_id=$2 and followed_id=$3)))))
 on conflict(room,account) do update set role='member',joined=now(),through_id=excluded.through_id where group_members.role='left' and $2=$3")
 .bind(id).bind(affected).bind(if matches!(action,Manage::Approve{..}){affected}else{me}).execute(&mut *tx).await?;
        if added.rows_affected() == 0 {
            return Err(PRIVATE);
        }
    }
    let staff_only = matches!(action, Manage::Cancel | Manage::Decline { .. })
        || (approval && matches!(action, Manage::Join { .. }));
    let notify: Vec<Uuid> = sqlx::query_scalar("select account from active_members where room=$1 and (not $2 or role in ('admin','owner'))")
        .bind(id).bind(staff_only)
        .fetch_all(&mut *tx).await?;
    if matches!(action, Manage::Delete) {
        sqlx::query("delete from chat_groups where id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    for user in notify.into_iter().chain([affected]) {
        let _ = app.0.changes.send((user, user));
    }
    Ok(StatusCode::NO_CONTENT)
}
pub(super) async fn member(db: &mut PgConnection, id: Uuid, me: Uuid) -> Result<String> {
    sqlx::query_scalar(
        "select role from active_members join live_groups on id=room where room=$1 and account=$2",
    )
    .bind(id)
    .bind(me)
    .fetch_optional(db)
    .await?
    .ok_or(GONE)
}
pub(super) async fn lock(db: &mut PgConnection, id: Uuid, me: Uuid) -> Result<String> {
    sqlx::query("select id from chat_groups where id=$1 and deleted_at is null for update")
        .bind(id)
        .fetch_optional(&mut *db)
        .await?
        .ok_or(GONE)?;
    member(db, id, me).await
}
pub(super) async fn notify(app: &App, id: Uuid) -> Result<()> {
    let users: Vec<Uuid> = sqlx::query_scalar("select account from active_members where room=$1")
        .bind(id)
        .fetch_all(&app.0.db)
        .await?;
    for user in users {
        let _ = app.0.changes.send((user, user));
    }
    Ok(())
}
fn view(app: &App, me: Uuid, r: &sqlx::postgres::PgRow) -> Result<Value> {
    let row = Row::from_row(r)?;
    let mut body = row.content(app)?;
    let votes = std::mem::take(&mut body.votes);
    let mut emojis = vec![votes.get(&me).cloned().unwrap_or_default()];
    emojis.extend(
        votes
            .into_iter()
            .filter_map(|(uid, e)| (uid != me).then_some(e)),
    );
    let mut msg = json!({"id":row.id,"sender":row.sender,"author":r.try_get::<String,_>("author")?,"username":r.try_get::<String,_>("username")?,"sent":row.sent,"seen":row.seen && me!=row.sender,"mine":me==row.sender,"request":row.request,"body":body});
    msg["body"]["reactions"] = json!(emojis);
    Ok(msg)
}
pub(super) async fn one(
    app: &App,
    db: &mut PgConnection,
    id: Uuid,
    me: Uuid,
    msg: i64,
) -> Result<Value> {
    let r = sqlx::query(&format!(
        "select {GROUP_ROW} from group_visible where viewer=$1 and room=$2 and id=$3"
    ))
    .bind(me)
    .bind(id)
    .bind(msg)
    .fetch_optional(db)
    .await?
    .ok_or(GONE)?;
    let mut saved = view(app, me, &r)?;
    saved["body"]["quote"] = Value::Null;
    Ok(saved)
}
pub(super) async fn validate(
    app: &App,
    db: &mut PgConnection,
    row: &Row,
    body: &Content,
) -> Result<Option<Value>> {
    let id = row.recipient;
    let me = row.sender;
    let previous: Option<i64> = sqlx::query_scalar(
        "select id from group_messages where sender=$1 and room=$2 and request=$3",
    )
    .bind(me)
    .bind(id)
    .bind(row.request)
    .fetch_optional(&mut *db)
    .await?;
    if let Some(msg) = previous {
        return Ok(Some(one(app, db, id, me, msg).await?));
    }
    if let Some(parent) = body.reply {
        let parent = one(app, db, id, me, parent).await?;
        if !parent["body"]["text"]
            .as_str()
            .unwrap_or_default()
            .contains(&body.quote)
        {
            return Err(INVALID);
        }
    } else if !body.quote.is_empty() {
        return Err(INVALID);
    }
    if let Some(post) = body.post {
        let visible: bool = sqlx::query_scalar("select visible_post($1,$2)")
            .bind(post)
            .bind(me)
            .fetch_one(db)
            .await?;
        if !visible {
            return Err(MISSING);
        }
    }
    Ok(None)
}
async fn send_group(
    State(app): State<App>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    form: Multipart,
) -> Result<Json<Value>> {
    send_to(app, jar, id, form, true).await
}
async fn history(
    State(app): State<App>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Query(q): Query<Cursor>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>> {
    let me = profile::completed(&app, &jar).await?.id;
    let invite = avatar::invite(&headers);
    let peer:Value=sqlx::query_scalar(&format!("select {SUMMARY} from live_groups g left join active_members m on m.room=g.id and m.account=$1 where g.id=$2 and (m.account is not null or (not g.public and g.invite=$3)) and not exists(select from group_members where room=g.id and account=$1 and role='banned')")).bind(me).bind(id).bind(invite).fetch_optional(&app.0.db).await?.ok_or(GONE)?;
    if peer["allowed"] != true {
        return Ok(Json(json!({"peer":peer,"messages":[],"more":false})));
    }
    let count = q.count.unwrap_or(50).clamp(50, 500);
    let rows=sqlx::query(&format!("select {GROUP_ROW} from group_visible where viewer=$1 and room=$2 and id<$3 order by id desc limit $4")).bind(me).bind(id).bind(q.before.unwrap_or(i64::MAX)).bind(count+1).fetch_all(&app.0.db).await?;
    let mut messages = rows
        .iter()
        .take(count as usize)
        .rev()
        .map(|r| view(&app, me, r))
        .collect::<Result<Vec<_>>>()?;
    let ids: Vec<i64> = messages
        .iter()
        .filter_map(|m| m["body"]["reply"].as_i64())
        .collect();
    if !ids.is_empty() {
        let parents = sqlx::query(&format!(
            "select {GROUP_ROW} from group_visible where viewer=$1 and room=$2 and id=any($3)"
        ))
        .bind(me)
        .bind(id)
        .bind(ids)
        .fetch_all(&app.0.db)
        .await?;
        let mut lookup = std::collections::HashMap::new();
        for r in parents {
            lookup.insert(r.try_get::<i64, _>("id")?, view(&app, me, &r)?);
        }
        for m in &mut messages {
            let quote = m["body"]["quote"].take();
            if let Some(p) = m["body"]["reply"].as_i64().and_then(|k| lookup.get(&k)) {
                let text = p["body"]["text"].as_str().unwrap_or_default();
                let excerpt = quote
                    .as_str()
                    .filter(|q| !q.is_empty() && text.contains(q))
                    .map(str::to_owned)
                    .unwrap_or_else(|| text.chars().take(180).collect());
                m["parent"] = json!({"mine":p["mine"],"name":p["author"],"text":excerpt,"post":p["body"]["post"],"round":p["body"]["round"]});
            }
        }
    }
    Ok(Json(
        json!({"peer":peer,"messages":messages,"more":rows.len()>count as usize}),
    ))
}
async fn read_group(
    State(app): State<App>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Json(r): Json<Receipt>,
) -> Result<StatusCode> {
    let me = profile::completed(&app, &jar).await?.id;
    let result=sqlx::query("update group_members set through_id=$3 where room=$1 and account=$2 and through_id<$3 and exists(select from group_visible where room=$1 and viewer=$2 and id=$3)").bind(id).bind(me).bind(r.through).execute(&app.0.db).await?;
    if result.rows_affected() > 0 {
        let _ = app.0.changes.send((me, me));
    }
    Ok(StatusCode::NO_CONTENT)
}
async fn group_media(
    State(app): State<App>,
    jar: CookieJar,
    Path(id): Path<i64>,
    headers: axum::http::HeaderMap,
) -> Result<Response> {
    let me = profile::completed(&app, &jar).await?.id;
    auth::rate(&app, &format!("dm-media-read:{me}"), 240, 60).await?;
    let _slot = app.0.upload_slots.acquire().await.map_err(|_| FAILURE)?;
    let result=sqlx::query(&format!("select {GROUP_ROW},attachment,attachment_object_id from group_visible where id=$1 and viewer=$2")).bind(id).bind(me).fetch_optional(&app.0.db).await?.ok_or(GONE)?;
    media_response(&app, result, headers).await
}
async fn change(
    State(app): State<App>,
    jar: CookieJar,
    Path((id, msg)): Path<(Uuid, i64)>,
    Json(action): Json<actions::Action>,
) -> Result<StatusCode> {
    use actions::Action;
    let me = profile::completed(&app, &jar).await?.id;
    auth::rate(&app, &format!("dm-change:{me}"), 120, 60).await?;
    let mut tx = app.0.db.begin().await?;
    let role = lock(&mut tx, id, me).await?;
    let row: Row = sqlx::query_as(&format!(
        "select {GROUP_ROW} from group_visible where viewer=$1 and room=$2 and id=$3"
    ))
    .bind(me)
    .bind(id)
    .bind(msg)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(GONE)?;
    match action {
        Action::Hide => {
            sqlx::query("insert into group_hidden(account,message) values($1,$2)")
                .bind(me)
                .bind(msg)
                .execute(&mut *tx)
                .await?;
        }
        Action::Delete if row.sender == me || role != "member" => {
            sqlx::query(
                "insert into chat_deleted_requests(request_key) values($1) on conflict do nothing",
            )
            .bind(row.deleted_key(&app))
            .execute(&mut *tx)
            .await?;
            sqlx::query("delete from group_messages where id=$1")
                .bind(msg)
                .execute(&mut *tx)
                .await?;
        }
        other => {
            let mut body = row.content(&app)?;
            match other {
                Action::React { emoji } => {
                    actions::valid_emoji(&emoji)?;
                    if emoji.is_empty() {
                        body.votes.remove(&me);
                    } else {
                        body.votes.insert(me, emoji);
                    }
                }
                Action::Edit { text } if row.sender == me => {
                    let text = text.trim();
                    if text.chars().count() > 4000
                        || (text.is_empty() && body.mime.is_none() && body.post.is_none())
                    {
                        return Err(INVALID);
                    }
                    body.text = text.into();
                    body.edited = true;
                }
                _ => return Err(DENIED),
            }
            let payload = row.seal(
                &app,
                "content",
                serde_json::to_vec(&body).map_err(|_| FAILURE)?,
            )?;
            sqlx::query("update group_messages set payload=$2 where id=$1")
                .bind(msg)
                .bind(payload)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;
    notify(&app, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

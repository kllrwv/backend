use super::*;
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(super) enum Action {
    Hide,
    Delete,
    Edit { text: String },
    React { emoji: String },
}
async fn change(
    State(app): State<App>,
    jar: CookieJar,
    Path((peer, id)): Path<(Uuid, i64)>,
    Json(action): Json<Action>,
) -> Result<StatusCode> {
    let me = profile::completed(&app, &jar).await?.id;
    auth::rate(&app, &format!("dm-change:{me}"), 120, 60).await?;
    let allowed = person(&app, me, peer).await?["allowed"] == true;
    let mut tx = app.0.db.begin().await?;
    sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("dm:{}:{}", me.min(peer), me.max(peer)))
        .execute(&mut *tx)
        .await?;
    let row = sqlx::query_as::<_, Row>(&format!(
        "select {ROW} from live_direct_messages where id=$3 and ({PAIR}) for update"
    ))
    .bind(me)
    .bind(peer)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(MISSING)?;
    match action {
        Action::Hide | Action::Delete => {
            let query = if matches!(action, Action::Delete) {
                "delete from live_direct_messages where id=$1 and $2 in(sender,recipient)"
            } else {
                "update direct_messages set sender_hidden=sender_hidden or sender=$2,recipient_hidden=recipient_hidden or recipient=$2 where id=$1"
            };
            sqlx::query(query)
                .bind(id)
                .bind(me)
                .execute(&mut *tx)
                .await?;
            let removed = sqlx::query(
                "delete from live_direct_messages where id=$1 and sender_hidden and recipient_hidden",
            )
            .bind(id)
            .execute(&mut *tx)
            .await?;
            if matches!(action, Action::Delete) || removed.rows_affected() > 0 {
                sqlx::query("insert into chat_deleted_requests(request_key) values($1) on conflict do nothing")
                    .bind(row.deleted_key(&app)).execute(&mut *tx).await?;
            }
        }
        other => {
            if !allowed {
                return Err(MISSING);
            }
            let mut body = row.content(&app)?;
            match other {
                Action::Edit { text } if row.sender == me => {
                    let text = text.trim();
                    if text.chars().count() > 4000
                        || (text.is_empty() && body.mime.is_none() && body.post.is_none())
                    {
                        return Err(INVALID);
                    }
                    body.text = text.to_owned();
                    body.edited = true;
                }
                Action::React { emoji } => {
                    valid_emoji(&emoji)?;
                    body.reactions[usize::from(row.recipient == me)] = emoji;
                }
                _ => return Err(MISSING),
            }
            let payload = row.seal(
                &app,
                "content",
                serde_json::to_vec(&body).map_err(|_| FAILURE)?,
            )?;
            sqlx::query("update direct_messages set payload=$2 where id=$1")
                .bind(id)
                .bind(payload)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;
    let _ = app.0.changes.send((me, peer));
    Ok(StatusCode::NO_CONTENT)
}
pub(super) fn routes() -> Router<App> {
    Router::new().route("/api/chats/{peer}/messages/{id}", post(change))
}
pub(super) async fn replies(app: &App, me: Uuid, peer: Uuid, messages: &mut [Value]) -> Result<()> {
    let ids: Vec<_> = messages
        .iter()
        .filter_map(|m| m["body"]["reply"].as_i64())
        .collect();
    if ids.is_empty() {
        return Ok(());
    }
    let rows = sqlx::query_as::<_, Row>(&format!(
        "select {ROW} from live_direct_messages where ({PAIR}) and id=any($3)"
    ))
    .bind(me)
    .bind(peer)
    .bind(ids)
    .fetch_all(&app.0.db)
    .await?;
    let mut parents = std::collections::HashMap::new();
    for row in rows {
        parents.insert(row.id, (row.sender == me, row.content(app)?));
    }
    for message in messages {
        let Some(id) = message["body"]["reply"].as_i64() else {
            continue;
        };
        let quote = message["body"]["quote"].take();
        if let Some((mine, parent)) = parents.get(&id) {
            let text = match quote.as_str() {
                Some(q) if !q.is_empty() && parent.text.contains(q) => q.to_owned(),
                _ => parent.text.chars().take(180).collect(),
            };
            message["parent"] = json!({"mine":mine,"text":text,"mime":parent.mime,"round":parent.round,"post":parent.post});
        }
    }
    Ok(())
}
pub(super) fn valid_emoji(emoji: &str) -> Result<()> {
    if ![
        "", "❤️", "👍", "🔥", "😂", "🥰", "😮", "😢", "👏", "👎", "🤝", "💯", "🤔",
    ]
    .contains(&emoji)
    {
        return Err(INVALID);
    }
    Ok(())
}

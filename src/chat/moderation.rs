use super::*;
use axum::http::HeaderMap;
use sqlx::{FromRow, Row as _};
pub(crate) async fn preview(app: &App, item: &mut Value) -> Result<()> {
    let id: Uuid = serde_json::from_value(item["target"].clone()).map_err(|_| INVALID)?;
    let row=sqlx::query("select m.id,m.sender,m.recipient,m.request,m.sent,m.seen,m.payload,m.deleted_at is not null as removed,a.username,g.name as room_name
        from reported_messages m join accounts a on a.id=m.sender
        left join chat_groups g on m.kind='group_message' and g.id=m.recipient
        where m.kind=$1 and m.moderation_id=$2")
        .bind(item["kind"].as_str()).bind(id).fetch_optional(&app.0.db).await?;
    let Some(row) = row else {
        item["target_deleted"] = json!(true);
        return Ok(());
    };
    let message = Row::from_row(&row)?;
    let body = message.content(app)?;
    item["target_deleted"] = json!(row.try_get::<bool, _>("removed")?);
    item["author"] = json!(row.try_get::<Option<String>, _>("username")?);
    item["room_name"] = json!(row.try_get::<Option<String>, _>("room_name")?);
    if item["kind"] == "group_message" {
        item["room_id"] = json!(message.recipient);
    }
    item["body"] = json!(body.text);
    item["post"] = json!(body.post);
    item["sent"] = json!(message.sent);
    item["edited"] = json!(body.edited);
    if let Some(mime) = body.mime {
        item["media"] = json!([{"part":0,"kind":mime.split('/').next(),"title":body.title}]);
    }
    Ok(())
}
pub(crate) async fn attachment(
    app: &App,
    kind: &str,
    id: Uuid,
    headers: HeaderMap,
) -> Result<Response> {
    let _slot = app.0.upload_slots.acquire().await.map_err(|_| FAILURE)?;
    let row = sqlx::query("select * from reported_messages where kind=$1 and moderation_id=$2")
        .bind(kind)
        .bind(id)
        .fetch_optional(&app.0.db)
        .await?
        .ok_or(MISSING)?;
    media_response(app, row, headers).await
}
pub(crate) async fn notify(app: &App, kind: &str, target: Uuid) {
    let people=match kind {
        "group"=>sqlx::query_scalar::<_,Uuid>("select account from active_members where room=$1").bind(target).fetch_all(&app.0.db).await,
        "group_message"=>sqlx::query_scalar("select account from active_members where room=(select room from group_messages where moderation_id=$1)").bind(target).fetch_all(&app.0.db).await,
        "direct_message"=>sqlx::query_scalar("select unnest(array[sender,recipient]) from direct_messages where moderation_id=$1").bind(target).fetch_all(&app.0.db).await,
        _=>return,
    };
    if let Ok(people) = people {
        for id in people {
            let _ = app.0.changes.send((id, id));
        }
    }
}

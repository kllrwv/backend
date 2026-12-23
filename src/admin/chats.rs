use super::{
    audit::{self, Entity, Undo},
    *,
};
use crate::{auth::INVALID, chat, media};
use axum::{
    extract::{Path, Query},
    http::HeaderMap,
    response::Response,
};
use serde_json::{Value, json};
#[derive(Deserialize)]
pub struct Search {
    q: Option<String>,
    offset: Option<i64>,
}
fn browse(actor: &Actor) -> Result<()> {
    if ["chats.read", "chats.manage", "chats.badge", "chats.aliases"]
        .iter()
        .any(|p| actor.allows(p))
    {
        Ok(())
    } else {
        Err(DENIED)
    }
}
pub async fn list(
    State(app): State<App>,
    jar: CookieJar,
    Query(input): Query<Search>,
) -> Result<Json<Vec<Value>>> {
    browse(&panel_actor(&app, &jar, None).await?)?;
    let term = input.q.unwrap_or_default();
    if term.len() > 512 {
        return Err(INVALID);
    }
    let rows=sqlx::query_scalar("select jsonb_build_object('id',g.id,'name',g.name,'description',g.description,'slug',g.slug,'aliases',g.aliases,'public',g.public,'verified',g.verified,'deleted',g.deleted_at is not null,'owner',a.username,'created',extract(epoch from g.created)::bigint,
        'avatar',(select version from group_avatars where room=g.id),
        'members',(select count(*) from active_members where room=g.id),
        'messages',(select count(*) from group_messages where room=g.id and deleted_at is null))
        from chat_groups g left join group_members m on m.room=g.id and m.role='owner' left join accounts a on a.id=m.account
        where $1='' or g.id::text=$1 or strpos(lower(g.name),lower($1))>0 or strpos(lower(a.username),lower($1))>0
        or exists(select from group_addresses where room=g.id and strpos(address,lower($1))>0)
        order by g.created desc,g.id limit 51 offset $2")
        .bind(term.trim().trim_start_matches('@')).bind(input.offset.unwrap_or_default().clamp(0,1_000_000))
        .fetch_all(&app.0.db).await?;
    Ok(Json(rows))
}
pub async fn avatar(
    State(app): State<App>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response> {
    browse(&panel_actor(&app, &jar, None).await?)?;
    photo(&app, id, &headers).await
}
pub(super) async fn photo(app: &App, id: Uuid, headers: &HeaderMap) -> Result<Response> {
    let (object, bytes): (Option<Uuid>, Option<Vec<u8>>) =
        sqlx::query_as("select attachment_object_id,image from group_avatars where room=$1")
            .bind(id)
            .fetch_optional(&app.0.db)
            .await?
            .ok_or(MISSING)?;
    match object {
        Some(key) => media::serve(app, key, "image/webp", headers).await,
        None => Ok(media::legacy_image(bytes.ok_or(MISSING)?, headers)),
    }
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Edit {
    Profile { name: String, description: String },
    Badge { verified: bool },
    Alias { address: String, add: bool },
}
pub async fn edit(
    State(app): State<App>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Json(input): Json<Edit>,
) -> Result<StatusCode> {
    let (permission, action) = match input {
        Edit::Profile { .. } => ("chats.manage", "group_edit"),
        Edit::Badge { .. } => ("chats.badge", "group_badge"),
        Edit::Alias { add, .. } => (
            "chats.aliases",
            if add {
                "group_alias_add"
            } else {
                "group_alias_remove"
            },
        ),
    };
    let actor = panel_actor(&app, &jar, Some(permission)).await?;
    let (mut tx, actor) = mutate(&app.0.db, &actor, permission).await?;
    let (public, mut aliases): (bool, Vec<String>) = sqlx::query_as(
        "select public,aliases from chat_groups where id=$1 and deleted_at is null for update",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(MISSING)?;
    let mut details = json!({"kind":"group"});
    let values = match input {
        Edit::Profile { name, description } => {
            if !(1..=64).contains(&name.trim().chars().count())
                || name.chars().any(char::is_control)
                || description.chars().count() > 240
                || description.contains('\0')
            {
                return Err(INVALID);
            }
            json!({"name":name.trim(),"description":description.trim()})
        }
        Edit::Badge { verified } => {
            details["verified"] = json!(verified);
            json!({"verified":verified})
        }
        Edit::Alias { address, add } => {
            let address = chat::groups::normalize_slug(&address)?;
            details["address"] = json!(address);
            if add {
                if !public {
                    return Err(DENIED);
                }
                if aliases.len() >= 72 {
                    return Err(ApiError(StatusCode::CONFLICT, "aliases_limit"));
                }
                aliases.push(address);
            } else {
                aliases.retain(|s| s != &address);
            }
            json!({"aliases":aliases})
        }
    };
    let change = audit::change(&mut tx, Entity::Group, id, -1, permission, values)
        .await
        .map_err(|err| {
            if action == "group_alias_add" && err.0 == StatusCode::CONFLICT {
                ApiError(StatusCode::CONFLICT, "group_taken")
            } else {
                err
            }
        })?;
    if change.before == change.after {
        return Err(CONFLICT);
    }
    audit::append(
        &mut tx,
        &app,
        &actor,
        action,
        Some(id),
        details,
        Some(Undo::Changes(vec![change])),
    )
    .await?;
    tx.commit().await?;
    chat::moderation::notify(&app, "group", id).await;
    Ok(StatusCode::NO_CONTENT)
}

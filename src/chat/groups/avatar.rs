use super::*;
use crate::media as storage;
use axum::{
    extract::{FromRequest, Request},
    http::HeaderMap,
};
use serde::de::DeserializeOwned;
pub(super) const LIMIT: usize = storage::IMAGE_LIMIT + 32768;
const BAD_PHOTO: ApiError = ApiError(StatusCode::BAD_REQUEST, "avatar_invalid");
pub(super) enum Photo {
    Keep,
    Remove,
    Store(Option<Uuid>, Option<Vec<u8>>),
}
impl Photo {
    pub(super) async fn apply(self, db: &mut PgConnection, room: Uuid) -> Result<()> {
        if matches!(self, Self::Keep) {
            return Ok(());
        }
        sqlx::query("delete from group_avatars where room=$1")
            .bind(room)
            .execute(&mut *db)
            .await?;
        if let Self::Store(object, image) = self {
            if let Some(id) = object {
                storage::retain(db, id).await?;
            }
            sqlx::query(
                "insert into group_avatars(room,attachment_object_id,image) values($1,$2,$3)",
            )
            .bind(room)
            .bind(object)
            .bind(image)
            .execute(db)
            .await?;
        }
        Ok(())
    }
}
pub(super) async fn parse<T: DeserializeOwned>(
    app: &App,
    me: Uuid,
    room: Option<Uuid>,
    request: Request,
) -> Result<(T, Photo)> {
    if !request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("multipart/form-data"))
    {
        let bytes = axum::body::to_bytes(request.into_body(), 16384)
            .await
            .map_err(|_| INVALID)?;
        return Ok((
            serde_json::from_slice(&bytes).map_err(|_| INVALID)?,
            Photo::Keep,
        ));
    }
    if let Some(id) = room {
        if member(&mut *app.0.db.acquire().await?, id, me).await? != "owner" {
            return Err(DENIED);
        }
    }
    let mut fields = Multipart::from_request(request, app)
        .await
        .map_err(|_| INVALID)?;
    let mut data = None;
    let mut photo = Photo::Keep;
    while let Some(field) = fields.next_field().await.map_err(|_| INVALID)? {
        match field.name() {
            Some("data") if data.is_none() => {
                data = Some(
                    serde_json::from_slice(&storage::read(field, 16384, INVALID).await?)
                        .map_err(|_| INVALID)?,
                )
            }
            Some("remove_avatar") if matches!(photo, Photo::Keep) => photo = Photo::Remove,
            Some("avatar") if matches!(photo, Photo::Keep) => {
                let _permit = app.0.upload_slots.try_acquire().map_err(|_| auth::RATE)?;
                auth::rate(app, &format!("group-avatar:{me}"), 30, 3600).await?;
                let bytes = storage::read(field, storage::IMAGE_LIMIT, BAD_PHOTO).await?;
                let upload = storage::photo(app, bytes, true, BAD_PHOTO).await?;
                photo = if app.0.secure || app.0.media.is_some() {
                    Photo::Store(Some(storage::stage(app, &upload).await?), None)
                } else {
                    Photo::Store(None, Some(upload.bytes.to_vec()))
                };
            }
            _ => return Err(INVALID),
        }
    }
    Ok((data.ok_or(INVALID)?, photo))
}
pub(super) fn invite(headers: &HeaderMap) -> Option<Uuid> {
    headers
        .get("x-group-invite")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| Uuid::parse_str(v).ok())
}
#[derive(Deserialize)]
pub(super) struct Version {
    v: Uuid,
    slug: Option<String>,
}
pub(super) async fn serve(
    State(app): State<App>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Query(q): Query<Version>,
    headers: HeaderMap,
) -> Result<Response> {
    let me = profile::completed(&app, &jar).await?.id;
    let (object,bytes):(Option<Uuid>,Option<Vec<u8>>)=sqlx::query_as("select p.attachment_object_id,p.image from group_avatars p join live_groups g on g.id=p.room
 left join active_members m on m.room=g.id and m.account=$1
 where g.id=$2 and p.version=$3 and (m.account is not null or (g.public and g.slug=$4) or (not g.public and g.invite=$5))
 and not exists(select from group_members where room=g.id and account=$1 and role='banned')")
 .bind(me).bind(id).bind(q.v).bind(q.slug).bind(invite(&headers)).fetch_optional(&app.0.db).await?.ok_or(GONE)?;
    match object {
        Some(key) => storage::serve(&app, key, "image/webp", &headers).await,
        None => Ok(storage::legacy_image(bytes.ok_or(GONE)?, &headers)),
    }
}

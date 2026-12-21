use super::{audit, panel_actor};
use crate::{
    App, Result,
    mailbox::{self, Mailbox, PERMISSION},
};
use axum::{
    Json,
    extract::{Path, State},
};
use axum_extra::extract::CookieJar;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;
pub async fn list(
    State(app): State<App>,
    jar: CookieJar,
    Path(account): Path<Uuid>,
) -> Result<Json<Vec<Mailbox>>> {
    panel_actor(&app, &jar, Some(PERMISSION)).await?;
    Ok(Json(mailbox::list(&app.0.db, account).await?))
}
#[derive(Deserialize)]
pub struct Create {
    local_part: String,
}
pub async fn create(
    State(app): State<App>,
    jar: CookieJar,
    Path(account): Path<Uuid>,
    Json(input): Json<Create>,
) -> Result<Json<Mailbox>> {
    let actor = panel_actor(&app, &jar, Some(PERMISSION)).await?;
    let row =
        mailbox::provision(&app, account, &input.local_part.trim().to_ascii_lowercase()).await?;
    let mut conn = app.0.db.acquire().await?;
    audit::append(
        &mut conn,
        &app,
        &actor,
        "mailbox_create",
        Some(account),
        json!({"mailbox":format!("{}@killerwave.xyz",row.local_part)}),
        None,
    )
    .await?;
    Ok(Json(row))
}

use crate::{auth, telegram::tests::fixture};
use reqwest::{Client, StatusCode, header, multipart};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;
#[sqlx::test(migrations = "./migrations")]
async fn messages_are_private_and_retries_are_idempotent(db: PgPool) {
    let origin = fixture(&db, None).await.origin;
    let client = Client::new();
    let mut users = Vec::new();
    for name in ["river", "wave", "ocean"] {
        let id = Uuid::new_v4();
        let token = Uuid::new_v4().to_string();
        sqlx::query("insert into accounts(id,username,display_name,password_hash,review_account) values($1,$2,$2,'test',true)").bind(id).bind(name).execute(&db).await.unwrap();
        sqlx::query("insert into sessions(id,account_id) values($1,$2)")
            .bind(auth::digest(&token))
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        users.push((id, format!("{}={token}", auth::SESSION)));
    }
    let sender = &users[0];
    let recipient = &users[1];
    sqlx::query("insert into web_push_preferences(account_id) values($1)")
        .bind(recipient.0)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("insert into web_push_subscriptions(session_id,account_id,endpoint,p256dh,auth,lang) select id,account_id,'https://example.invalid/test','test','test','ru' from sessions where account_id=$1").bind(recipient.0).execute(&db).await.unwrap();
    let request = Uuid::new_v4();
    let url = format!("{origin}/api/chats/{}", recipient.0);
    let send = || {
        client
            .post(&url)
            .header(header::ORIGIN, &origin)
            .header(header::COOKIE, &sender.1)
            .multipart(
                multipart::Form::new()
                    .text("request", request.to_string())
                    .text("text", "private note")
                    .text("voice", "true")
                    .text("duration_ms", "1400")
                    .text("waveform", "[12,42,90,28]")
                    .part(
                        "file",
                        multipart::Part::bytes(b"OggSprivate audio".to_vec())
                            .file_name("note.ogg")
                            .mime_str("audio/ogg")
                            .unwrap(),
                    ),
            )
            .send()
    };
    let first = send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let second = send().await.unwrap().json::<Value>().await.unwrap();
    assert_eq!(first["id"], second["id"]);
    assert_eq!(first["body"]["voice"], true);
    assert_eq!(first["body"]["duration_ms"], 1400);
    assert_eq!(
        first["body"]["waveform"],
        serde_json::json!([12, 42, 90, 28])
    );
    let (payload, file): (Vec<u8>, Vec<u8>) =
        sqlx::query_as("select payload,attachment from direct_messages")
            .fetch_one(&db)
            .await
            .unwrap();
    assert!(
        !payload
            .windows(7)
            .chain(file.windows(7))
            .any(|bytes| bytes == b"private")
    );
    let media = format!("{origin}/api/chats/media/{}", first["id"]);
    let get = |index: usize| {
        client
            .get(&media)
            .header(header::COOKIE, &users[index].1)
            .send()
    };
    assert_eq!(
        get(1).await.unwrap().bytes().await.unwrap().as_ref(),
        b"OggSprivate audio"
    );
    assert_eq!(get(2).await.unwrap().status(), StatusCode::NOT_FOUND);
    let history = client
        .get(&url)
        .header(header::COOKIE, &users[2].1)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(history["messages"], serde_json::json!([]));
    let job: i64 = sqlx::query_scalar("select id from web_push_jobs where kind='message'")
        .fetch_one(&db)
        .await
        .unwrap();
    let delivery = || {
        sqlx::query(include_str!("../push/delivery.sql"))
            .bind(job)
            .fetch_optional(&db)
    };
    assert!(delivery().await.unwrap().is_some());
    let id = first["id"].as_i64().unwrap();
    let action = |actor: usize, peer: usize, data: Value| {
        client
            .post(format!(
                "{origin}/api/chats/{}/messages/{id}",
                users[peer].0
            ))
            .header(header::COOKIE, &users[actor].1)
            .header(header::ORIGIN, &origin)
            .json(&data)
            .send()
    };
    let edit = serde_json::json!({"action":"edit","text":"edited note"});
    assert_eq!(
        action(1, 0, edit.clone()).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        action(2, 0, serde_json::json!({"action":"delete"}))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        action(0, 1, edit).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        action(1, 0, serde_json::json!({"action":"react","emoji":"❤️"}))
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    let reply = |quote: &str| {
        client
            .post(&url)
            .header(header::COOKIE, &sender.1)
            .header(header::ORIGIN, &origin)
            .multipart(
                multipart::Form::new()
                    .text("request", Uuid::new_v4().to_string())
                    .text("reply", id.to_string())
                    .text("quote", quote.to_owned())
                    .text("text", "reply"),
            )
            .send()
    };
    assert_eq!(
        reply("bogus").await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let result = reply("edited")
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(result["parent"]["text"], "edited");
    assert_eq!(
        action(1, 0, serde_json::json!({"action":"hide"}))
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    assert!(delivery().await.unwrap().is_none());
    assert_eq!(get(1).await.unwrap().status(), StatusCode::NOT_FOUND);
    assert_eq!(get(0).await.unwrap().status(), StatusCode::OK);
    let result = client
        .get(format!("{origin}/api/chats/{}", sender.0))
        .header(header::COOKIE, &recipient.1)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(result["messages"].as_array().unwrap().len(), 1);
    assert!(!result.to_string().contains("edited note"));
    assert!(result["messages"][0]["parent"].is_null());
    assert_eq!(
        action(0, 1, serde_json::json!({"action":"delete"}))
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(get(0).await.unwrap().status(), StatusCode::NOT_FOUND);
    assert_eq!(send().await.unwrap().status(), StatusCode::NOT_FOUND);
    sqlx::query("update accounts set message_access='nobody' where id=$1")
        .bind(recipient.0)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(send().await.unwrap().status(), StatusCode::NOT_FOUND);
    sqlx::query("insert into account_blocks(blocker,blocked) values ($1,$2)")
        .bind(recipient.0)
        .bind(sender.0)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(get(0).await.unwrap().status(), StatusCode::NOT_FOUND);
}

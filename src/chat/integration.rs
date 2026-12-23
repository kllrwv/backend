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
    let audio = get(1).await.unwrap();
    assert_eq!(
        audio.headers()[header::CACHE_CONTROL],
        "private, no-cache, must-revalidate"
    );
    let tag = audio.headers()[header::ETAG].clone();
    assert_eq!(audio.bytes().await.unwrap().as_ref(), b"OggSprivate audio");
    let validate = |index: usize| {
        client
            .get(&media)
            .header(header::COOKIE, &users[index].1)
            .header(header::IF_NONE_MATCH, &tag)
            .send()
    };
    let hit = validate(1).await.unwrap();
    assert_eq!(hit.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(hit.headers()[header::ETAG], tag);
    assert!(hit.bytes().await.unwrap().is_empty());
    let denied = validate(2).await.unwrap();
    assert_eq!(denied.status(), StatusCode::NOT_FOUND);
    assert_eq!(denied.headers()[header::CACHE_CONTROL], "no-store");
    let range = |validator: &str| {
        client
            .get(&media)
            .header(header::COOKIE, &users[1].1)
            .header(header::RANGE, "bytes=0-3")
            .header(header::IF_RANGE, validator)
            .send()
    };
    let part = range(tag.to_str().unwrap()).await.unwrap();
    assert_eq!(part.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(part.headers()[header::ETAG], tag);
    assert_eq!(part.bytes().await.unwrap().as_ref(), b"OggS");
    assert_eq!(range("\"old\"").await.unwrap().status(), StatusCode::OK);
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
    assert_eq!(validate(0).await.unwrap().status(), StatusCode::NOT_FOUND);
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
    assert_eq!(validate(0).await.unwrap().status(), StatusCode::NOT_FOUND);
}
#[sqlx::test(migrations = "./migrations")]
async fn group_privacy_and_roles(db: PgPool) {
    use serde_json::json;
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
    let req = |i: usize, path: &str, body: Value| {
        client
            .post(format!("{origin}/api/{path}"))
            .header(header::COOKIE, &users[i].1)
            .header(header::ORIGIN, &origin)
            .json(&body)
            .send()
    };
    let get = |i: usize, path: &str| {
        client
            .get(format!("{origin}/api/chats/groups{path}"))
            .header(header::COOKIE, &users[i].1)
            .send()
    };
    let mut png = std::io::Cursor::new(Vec::new());
    image::DynamicImage::new_rgb8(50, 30)
        .write_to(&mut png, image::ImageFormat::Png)
        .unwrap();
    let create = |bytes: Vec<u8>| {
        client
            .post(format!("{origin}/api/chats/groups"))
            .header(header::COOKIE, &users[0].1)
            .header(header::ORIGIN, &origin)
            .multipart(
                multipart::Form::new()
                    .text(
                        "data",
                        json!({"name":"summer","public":false,"description":"test"}).to_string(),
                    )
                    .part(
                        "avatar",
                        multipart::Part::bytes(bytes).file_name("avatar.png"),
                    ),
            )
            .send()
    };
    assert_eq!(
        create(vec![0; 10]).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let created = create(png.into_inner())
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let room = format!("/{}", created["id"].as_str().unwrap());
    let path = format!("chats/groups{room}/manage");
    let manage = |i: usize, data: Value| req(i, &path, data);
    let add = json!({"action":"add","account":users[1].0});
    assert_eq!(
        get(1, "?q=summer")
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap(),
        json!([])
    );
    assert_eq!(get(1, &room).await.unwrap().status(), StatusCode::NOT_FOUND);
    assert_eq!(
        manage(0, add.clone()).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    req(
        1,
        "settings/preferences",
        json!({"key":"group_access","value":"everyone"}),
    )
    .await
    .unwrap()
    .error_for_status()
    .unwrap();
    manage(0, add.clone())
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let invite = get(0, &format!("{room}/members"))
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["invite"]
        .clone();
    assert!(invite.is_string());
    let info = get(0, &room).await.unwrap().json::<Value>().await.unwrap();
    let avatar = format!(
        "{room}/avatar?v={}",
        info["peer"]["avatar"].as_str().unwrap()
    );
    let photo = get(1, &avatar)
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let decoded = image::load_from_memory(&photo).unwrap();
    assert_eq!(decoded.height(), decoded.width());
    assert_eq!(
        get(2, &avatar).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    let preview = || {
        client
            .get(format!("{origin}/api/chats/groups{avatar}"))
            .header(header::COOKIE, &users[2].1)
            .header("x-group-invite", invite.as_str().unwrap())
            .send()
    };
    assert_eq!(preview().await.unwrap().status(), StatusCode::OK);
    assert!(
        get(1, &format!("{room}/members"))
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["invite"]
            .is_null()
    );
    assert_eq!(
        manage(1, json!({"action":"rotate"}))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    manage(0, json!({"action":"rotate"}))
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        manage(2, json!({"action":"join","invite":invite}))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(preview().await.unwrap().status(), StatusCode::NOT_FOUND);
    let send = |i: usize, form: multipart::Form| {
        client
            .post(format!("{origin}/api/chats/groups{room}"))
            .header(header::COOKIE, &users[i].1)
            .header(header::ORIGIN, &origin)
            .multipart(form)
            .send()
    };
    let request = Uuid::new_v4();
    let form = || {
        multipart::Form::new()
            .text("request", request.to_string())
            .text("text", "hello")
            .part(
                "file",
                multipart::Part::bytes(b"OggSgroup".to_vec())
                    .file_name("sound.ogg")
                    .mime_str("audio/ogg")
                    .unwrap(),
            )
    };
    assert_eq!(
        send(2, form()).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    let msg = send(0, form())
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(
        send(0, form())
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["id"],
        msg["id"]
    );
    let media = format!("/media/{}", msg["id"]);
    let change = format!("chats/groups{room}/messages/{}", msg["id"]);
    let tag = get(1, &media).await.unwrap().headers()[header::ETAG].clone();
    let recheck = || {
        client
            .get(format!("{origin}/api/chats/groups{media}"))
            .header(header::COOKIE, &users[1].1)
            .header(header::IF_NONE_MATCH, &tag)
            .send()
    };
    assert_eq!(recheck().await.unwrap().status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        get(1, &media)
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap()
            .as_ref(),
        b"OggSgroup"
    );
    assert_eq!(
        get(2, &media).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        req(1, &change, json!({"action":"delete"}))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    req(1, &change, json!({"action":"react","emoji":"🔥"}))
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        get(1, "").await.unwrap().json::<Value>().await.unwrap()[0]["unread"],
        1
    );
    req(
        1,
        &format!("chats/groups{room}/read"),
        json!({"through":msg["id"]}),
    )
    .await
    .unwrap()
    .error_for_status()
    .unwrap();
    assert_eq!(
        get(1, "").await.unwrap().json::<Value>().await.unwrap()[0]["unread"],
        0
    );
    send(
        1,
        multipart::Form::new()
            .text("text", "reply")
            .text("request", Uuid::new_v4().to_string())
            .text("reply", msg["id"].to_string())
            .text("quote", "hell"),
    )
    .await
    .unwrap()
    .error_for_status()
    .unwrap();
    let history = get(0, &room).await.unwrap().json::<Value>().await.unwrap();
    assert_eq!(history["messages"][1]["parent"]["text"], "hell");
    assert_eq!(history["messages"][0]["body"]["reactions"][1], "🔥");
    manage(1, json!({"action":"leave"}))
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        manage(0, add).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(1, &media).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(recheck().await.unwrap().status(), StatusCode::NOT_FOUND);
    let public = json!({"action":"update","public":true,"name":"summer","description":""});
    assert_eq!(
        manage(0, public.clone()).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let mut settings = public;
    settings["slug"] = json!("summer");
    manage(0, settings.clone())
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        req(2, "chats/groups", settings).await.unwrap().status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        get(1, "?q=summer")
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap(),
        json!([])
    );
    assert_eq!(get(1, &room).await.unwrap().status(), StatusCode::NOT_FOUND);
    assert_eq!(
        get(1, &avatar).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(1, &format!("{avatar}&slug=summer"))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        get(1, "/address/summer")
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["messages"],
        json!([])
    );
    assert_eq!(
        manage(1, json!({"action":"join"})).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        manage(0, json!({"action":"add","account":users[1].0}))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    manage(1, json!({"action":"join","slug":"summer"}))
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    manage(0, json!({"action":"ban","account":users[1].0}))
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        manage(1, json!({"action":"join","slug":"summer"}))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(1, &media).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    manage(
        0,
        json!({"action":"update","name":"summer","public":true,"slug":"summer","description":"","approval":true}),
    )
    .await
    .unwrap()
    .error_for_status()
    .unwrap();
    manage(2, json!({"action":"join","slug":"summer"}))
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        get(2, &media).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    let accept = json!({"action":"approve","account":users[2].0});
    assert_eq!(
        manage(2, accept.clone()).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    manage(2, json!({"action":"cancel"}))
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        manage(0, accept.clone()).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    manage(2, json!({"action":"join","slug":"summer"}))
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        get(0, &room).await.unwrap().json::<Value>().await.unwrap()["peer"]["requests"],
        1
    );
    manage(0, accept).await.unwrap().error_for_status().unwrap();
    assert_eq!(get(2, &media).await.unwrap().status(), StatusCode::OK);
    manage(0, json!({"action":"transfer","account":users[2].0}))
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        manage(0, json!({"action":"delete"}))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    manage(2, json!({"action":"delete"}))
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(get(0, &room).await.unwrap().status(), StatusCode::NOT_FOUND);
}
#[sqlx::test(migrations = "./migrations")]
async fn chat_reports_links_permissions_and_undo(db: PgPool) {
    use serde_json::json;
    let origin = fixture(&db, None).await.origin;
    let client = Client::new();
    let mut users = Vec::new();
    let contacts = auth::contacts::Store::new(&[7; 32], "integration-test-key");
    for (index, name) in ["waves", "ocean", "outsider"].iter().enumerate() {
        let id = Uuid::new_v4();
        let email = format!("{name}@example.test");
        let lookup = contacts.email_lookup(&email);
        let cipher = contacts.seal_email(&email, &lookup).unwrap();
        sqlx::query("insert into accounts(id,email_lookup,email_ciphertext,password_hash,telegram_id,phone_key,username,display_name) values($1,$2,$3,'test',$4,$5,$6,$6)").bind(id).bind(lookup).bind(cipher).bind(100+index as i64).bind(contacts.phone_lookup(name)).bind(name).execute(&db).await.unwrap();
        sqlx::query("insert into sessions(id,account_id) values($1,$2)")
            .bind(auth::digest(name))
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        users.push((id, format!("{}={name}", auth::SESSION)));
    }
    sqlx::query(
        "insert into admin_roles(account_id,permissions) values($1,ARRAY['reports.review'])",
    )
    .bind(users[2].0)
    .execute(&db)
    .await
    .unwrap();
    sqlx::query("insert into admin_sessions(digest,session_id) values($1,$2)")
        .bind(auth::digest("panel"))
        .bind(auth::digest("outsider"))
        .execute(&db)
        .await
        .unwrap();
    let post = |i: usize, path: &str, body: Value| {
        client
            .post(format!("{origin}/api/{path}"))
            .header(header::COOKIE, &users[i].1)
            .header(header::ORIGIN, &origin)
            .json(&body)
            .send()
    };
    let panel = |path: &str| {
        client
            .get(format!("{origin}/api/admin/{path}"))
            .header(header::COOKIE, "kw_admin=panel")
            .send()
    };
    let command = |path: &str, body: Value| {
        client
            .post(format!("{origin}/api/admin/{path}"))
            .header(header::ORIGIN, "http://localhost:3001")
            .header(header::COOKIE, "kw_admin=panel")
            .json(&body)
            .send()
    };
    let room = post(
        0,
        "chats/groups",
        json!({"name":"test","public":true,"slug":"waves","description":"about"}),
    )
    .await
    .unwrap()
    .json::<Value>()
    .await
    .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = format!("chats/groups/{room}");
    let room_admin = format!("chats/{room}");
    post(
        1,
        &format!("{path}/manage"),
        json!({"action":"join","slug":"waves"}),
    )
    .await
    .unwrap()
    .error_for_status()
    .unwrap();
    let file = |i: usize, kind: &str, id: &str| {
        post(
            i,
            "reports",
            json!({"kind":kind,"id":id,"reason":"spam","description":"test"}),
        )
    };
    assert_eq!(
        file(0, "group", &room).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        file(2, "group", &room).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    file(1, "group", &room)
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    for (target, kind) in [
        (path.clone(), "group_message"),
        (format!("chats/{}", users[1].0), "direct_message"),
    ] {
        let send = |text: &str| {
            client
                .post(format!("{origin}/api/{target}"))
                .header(header::COOKIE, &users[0].1)
                .header(header::ORIGIN, &origin)
                .multipart(
                    multipart::Form::new()
                        .text("request", Uuid::new_v4().to_string())
                        .text("text", text.to_owned())
                        .part(
                            "file",
                            multipart::Part::bytes(b"OggSnote".to_vec())
                                .file_name("voice.ogg")
                                .mime_str("audio/ogg")
                                .unwrap(),
                        ),
                )
                .send()
        };
        send("unreported")
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let msg = send("review me")
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["id"]
            .to_string();
        assert_eq!(
            file(2, kind, &msg).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
        file(1, kind, &msg)
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    file(1, "direct_chat", &users[0].0.to_string())
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        panel("reports?chats=true").await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        panel("reports")
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap(),
        json!([])
    );
    let badge = json!({"action":"badge","verified":true});
    assert_eq!(
        command(&room_admin, badge.clone()).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    sqlx::query("update admin_roles set permissions=ARRAY['chats.review','chats.aliases','chats.badge','audit.undo']").execute(&db).await.unwrap();
    command(&room_admin, badge)
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let alias = |address: &str| {
        command(
            &room_admin,
            json!({"action":"alias","address":address,"add":true}),
        )
    };
    assert_eq!(alias("waves").await.unwrap().status(), StatusCode::CONFLICT);
    alias("another").await.unwrap().error_for_status().unwrap();
    let read = |path: &str| {
        client
            .get(format!("{origin}/api/{path}"))
            .header(header::COOKIE, &users[1].1)
            .send()
    };
    let peer = read("chats/groups/address/another")
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(peer["peer"]["verified"], true);
    assert_eq!(peer["peer"]["slug"], "waves");
    let list = panel("chats?q=another")
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(list[0]["id"], room);
    assert!(!list.to_string().contains("review me"));
    let queue = panel("reports?chats=true")
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Vec<Value>>()
        .await
        .unwrap();
    assert_eq!(queue.len(), 4);
    assert!(!json!(queue).to_string().contains("unreported"));
    let remove = json!({"accept":true,"remove":true});
    let first = queue[1]["id"].as_str().unwrap();
    assert_eq!(
        command(&format!("reports/{first}/review"), remove.clone())
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    sqlx::query(
        "update admin_roles set permissions=permissions||ARRAY['chats.moderate','chats.manage']",
    )
    .execute(&db)
    .await
    .unwrap();
    for item in queue
        .iter()
        .filter(|entry| entry["kind"].as_str().unwrap().ends_with("_message"))
    {
        assert_eq!(item["body"], "review me");
        if item["kind"] == "group_message" {
            assert_eq!(item["room_id"], room);
        } else {
            assert!(item["room_id"].is_null());
        }
        let report = item["id"].as_str().unwrap();
        assert_eq!(
            panel(&format!("reports/{report}/media/0"))
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap()
                .as_ref(),
            b"OggSnote"
        );
        command(&format!("reports/{report}/review"), remove.clone())
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let route = if item["kind"] == "group_message" {
            path.clone()
        } else {
            format!("chats/{}", users[0].0)
        };
        let messages = read(&route).await.unwrap().text().await.unwrap();
        assert!(!messages.contains("review me") && messages.contains("unreported"));
        let event: Uuid = sqlx::query_scalar("select id from admin_events where target_id=$1")
            .bind(Uuid::parse_str(report).unwrap())
            .fetch_one(&db)
            .await
            .unwrap();
        command(&format!("audit/{event}/undo"), json!({}))
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert!(
            read(&route)
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
                .contains("review me")
        );
    }
    let peer = read(&format!("chats/{}", users[0].0))
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(peer["peer"]["can_report"], true);
    for public in [false, true] {
        post(0,&format!("{path}/manage"),json!({"action":"update","public":public,"slug":"waves","description":"about","name":"test"})).await.unwrap().error_for_status().unwrap();
        let aliases =
            read(&path).await.unwrap().json::<Value>().await.unwrap()["peer"]["aliases"].clone();
        assert_eq!(
            aliases,
            if public {
                json!(["another"])
            } else {
                json!([])
            }
        );
        assert_eq!(
            read("chats/groups/address/another").await.unwrap().status(),
            if public {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            }
        );
    }
    command(&format!("targets/group/{room}/delete"), json!({}))
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(read(&path).await.unwrap().status(), StatusCode::NOT_FOUND);
    assert_eq!(
        read("chats/groups/address/another").await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        read("chats/groups")
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap(),
        json!([])
    );
}

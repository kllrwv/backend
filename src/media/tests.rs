use super::*;
use crate::{auth, telegram::tests::fixture};
use axum::{Router, extract::Path, routing::delete};
use std::{
    collections::HashSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
#[sqlx::test(migrations = "./migrations")]
async fn owners_delete_permanently_and_admin_deletion_expires(db: PgPool) {
    let origin = fixture(&db, None).await.origin;
    let owner = Uuid::new_v4();
    let retained = Uuid::new_v4();
    let avatar = Uuid::new_v4();
    let old_avatar = Uuid::new_v4();
    let banner = Uuid::new_v4();
    let post = Uuid::new_v4();
    let comment = Uuid::new_v4();
    let post_file = Uuid::new_v4();
    let comment_file = Uuid::new_v4();
    let chat_file = Uuid::new_v4();
    let token = Uuid::new_v4().to_string();
    let password = "a private test password";
    let hash = auth::hash_password(password.as_bytes()).unwrap();
    sqlx::query("INSERT INTO accounts(id,username,display_name,password_hash,review_account,avatar_object_id,banner_object_id) VALUES($1,'owner_test','owner',$2,true,$3,$4)").bind(owner).bind(&hash).bind(avatar).bind(banner).execute(&db).await.unwrap();
    sqlx::query("INSERT INTO accounts(id,username,display_name,password_hash,review_account) VALUES($1,'retained_test','retained',$2,true)").bind(retained).bind(&hash).execute(&db).await.unwrap();
    sqlx::query("INSERT INTO sessions(id,account_id) VALUES($1,$2)")
        .bind(auth::digest(&token))
        .bind(owner)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO media_gc(object_id,delete_after,owner_id) VALUES($1,now()+interval '20 days',$2)").bind(old_avatar).bind(owner).execute(&db).await.unwrap();
    sqlx::query("INSERT INTO posts(id,author_id,body) VALUES($1,$2,'post')")
        .bind(post)
        .bind(owner)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO posts(id,author_id,body,reply_to) VALUES($1,$2,'comment',$3)")
        .bind(comment)
        .bind(retained)
        .bind(post)
        .execute(&db)
        .await
        .unwrap();
    for (id, object) in [(post, post_file), (comment, comment_file)] {
        sqlx::query("INSERT INTO post_media(post_id,position,object_id,kind,mime) VALUES($1,0,$2,'image','image/webp')").bind(id).bind(object).execute(&db).await.unwrap();
    }
    sqlx::query("INSERT INTO direct_messages(sender,recipient,request,payload,attachment_object_id) VALUES($1,$2,gen_random_uuid(),'test'::bytea,$3)").bind(owner).bind(retained).bind(chat_file).execute(&db).await.unwrap();
    let client = Client::new();
    let cookie = format!("{}={token}", auth::SESSION);
    let result = client
        .post(format!("{origin}/api/posts/{post}/delete"))
        .header(header::ORIGIN, &origin)
        .header(header::COOKIE, &cookie)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(result.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM posts WHERE id IN ($1,$2)")
            .bind(post)
            .bind(comment)
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    let result = client
        .post(format!("{origin}/api/settings/account/delete"))
        .header(header::ORIGIN, &origin)
        .header(header::COOKIE, &cookie)
        .json(&serde_json::json!({"password":password}))
        .send()
        .await
        .unwrap();
    assert_eq!(result.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM accounts WHERE id=$1")
            .bind(owner)
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM direct_messages WHERE sender=$1")
            .bind(owner)
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM media_gc WHERE object_id=ANY($1) AND delete_after<=now()"
        )
        .bind(vec![
            avatar,
            banner,
            old_avatar,
            post_file,
            comment_file,
            chat_file
        ])
        .fetch_one(&db)
        .await
        .unwrap(),
        6
    );
    let moderated = Uuid::new_v4();
    let moderated_file = Uuid::new_v4();
    let moderated_avatar = Uuid::new_v4();
    sqlx::query("INSERT INTO posts(id,author_id,body,deleted_at) VALUES($1,$2,'moderated',now())")
        .bind(moderated)
        .bind(retained)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO post_media(post_id,position,object_id,kind,mime) VALUES($1,0,$2,'image','image/webp')").bind(moderated).bind(moderated_file).execute(&db).await.unwrap();
    sqlx::query("UPDATE accounts SET avatar_object_id=$2,avatar_hidden=true WHERE id=$1")
        .bind(retained)
        .bind(moderated_avatar)
        .execute(&db)
        .await
        .unwrap();
    purge_expired(&db).await.unwrap();
    assert!(sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM posts WHERE id=$1 AND purge_after>now()+interval '29 days')").bind(moderated).fetch_one(&db).await.unwrap());
    assert_eq!(
        sqlx::query_scalar::<_, Option<Uuid>>("SELECT avatar_object_id FROM accounts WHERE id=$1")
            .bind(retained)
            .fetch_one(&db)
            .await
            .unwrap(),
        Some(moderated_avatar)
    );
    sqlx::query("UPDATE posts SET deleted_at=now()-interval '31 days' WHERE id=$1")
        .bind(moderated)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("UPDATE accounts SET avatar_hidden_at=now()-interval '31 days' WHERE id=$1")
        .bind(retained)
        .execute(&db)
        .await
        .unwrap();
    purge_expired(&db).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM media_gc WHERE object_id=ANY($1) AND delete_after<=now()"
        )
        .bind(vec![moderated_file, moderated_avatar])
        .fetch_one(&db)
        .await
        .unwrap(),
        2
    );
    assert_eq!(
        sqlx::query_scalar::<_, Option<Uuid>>("SELECT avatar_object_id FROM accounts WHERE id=$1")
            .bind(retained)
            .fetch_one(&db)
            .await
            .unwrap(),
        None
    );
}
#[sqlx::test(migrations = "./migrations")]
async fn storage_deletion_retries_and_never_removes_referenced_objects(db: PgPool) {
    fixture(&db, None).await;
    let id = Uuid::new_v4();
    let referenced = Uuid::new_v4();
    let owner = Uuid::new_v4();
    let objects = Arc::new(Mutex::new(HashSet::from([id, referenced])));
    let fail = Arc::new(AtomicBool::new(true));
    let router = Router::new().route(
        "/bucket/media/{id}",
        delete({
            let objects = objects.clone();
            let fail = fail.clone();
            move |Path(id): Path<Uuid>| {
                let objects = objects.clone();
                let fail = fail.clone();
                async move {
                    if fail.swap(false, Ordering::SeqCst) {
                        return StatusCode::SERVICE_UNAVAILABLE;
                    }
                    objects.lock().unwrap().remove(&id);
                    StatusCode::NO_CONTENT
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let store = Store {
        client: Client::new(),
        bucket: Url::parse(&format!("http://{}/bucket", listener.local_addr().unwrap())).unwrap(),
        region: "us-east-1".into(),
        credentials: Credentials::new("test-key", "test-secret", None, None, "test"),
    };
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    sqlx::query("INSERT INTO accounts(id,username,display_name,password_hash,review_account,avatar_object_id) VALUES($1,'reference_test','test','test',true,$2)").bind(owner).bind(referenced).execute(&db).await.unwrap();
    for file in [id, referenced] {
        sqlx::query("INSERT INTO media_gc(object_id,delete_after) VALUES($1,now())")
            .bind(file)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO media_sizes(object_id,bytes) VALUES($1,42)")
            .bind(file)
            .execute(&db)
            .await
            .unwrap();
    }
    collect_due(&store, &db).await.unwrap();
    assert!(objects.lock().unwrap().contains(&id));
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM media_gc WHERE object_id=$1 AND delete_after>now())"
        )
        .bind(id)
        .fetch_one(&db)
        .await
        .unwrap()
    );
    sqlx::query("UPDATE media_gc SET delete_after=now() WHERE object_id=$1")
        .bind(id)
        .execute(&db)
        .await
        .unwrap();
    collect_due(&store, &db).await.unwrap();
    assert!(!objects.lock().unwrap().contains(&id));
    assert!(objects.lock().unwrap().contains(&referenced));
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM media_sizes WHERE object_id=$1)"
        )
        .bind(id)
        .fetch_one(&db)
        .await
        .unwrap()
    );
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM media_sizes WHERE object_id=$1)"
        )
        .bind(referenced)
        .fetch_one(&db)
        .await
        .unwrap()
    );
    server.abort();
}
#[test]
fn image_revalidation_tracks_the_content() {
    let mut headers = HeaderMap::new();
    let image = legacy_image(vec![1, 2], &headers);
    let tag = image.headers()[header::ETAG].to_str().unwrap();
    headers.insert(
        header::IF_NONE_MATCH,
        format!("\"old\", W/{tag}").parse().unwrap(),
    );
    assert_eq!(
        legacy_image(vec![1, 2], &headers).status(),
        StatusCode::NOT_MODIFIED
    );
    let updated = legacy_image(vec![3, 4], &headers);
    assert_eq!(updated.status(), StatusCode::OK);
    assert_ne!(updated.headers()[header::ETAG], tag);
}

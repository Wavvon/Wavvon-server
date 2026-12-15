//! `GET /info` carries `created_at`, recorded once by schema step 39.

use wavvon_hub::db::migrations::record_created_at;

use crate::common;

async fn info(server: &common::TestHarness) -> serde_json::Value {
    server.get("/info").await.json()
}

#[tokio::test]
async fn info_carries_a_plausible_created_at_stable_across_reads() {
    let server = common::setup().await;

    let first = info(&server).await["created_at"]
        .as_i64()
        .expect("created_at must be on /info");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(first > 1_700_000_000 && first <= now + 5, "got {first}");

    let second = info(&server).await["created_at"].as_i64().unwrap();
    assert_eq!(first, second);
}

#[tokio::test]
async fn backfill_takes_the_oldest_row_and_never_overwrites() {
    let server = common::setup().await;
    let db = &server.state().db;

    sqlx::query("DELETE FROM hub_settings WHERE key = 'created_at'")
        .execute(db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO users(public_key, first_seen_at, last_seen_at) VALUES('old-user', 1600000000, 0)",
    )
    .execute(db)
    .await
    .unwrap();

    let mut conn = db.acquire().await.unwrap();
    record_created_at(&mut conn).await.unwrap();
    drop(conn);
    assert_eq!(info(&server).await["created_at"], 1_600_000_000);

    sqlx::query("UPDATE users SET first_seen_at = 1500000000 WHERE public_key = 'old-user'")
        .execute(db)
        .await
        .unwrap();
    let mut conn = db.acquire().await.unwrap();
    record_created_at(&mut conn).await.unwrap();
    drop(conn);
    assert_eq!(info(&server).await["created_at"], 1_600_000_000);
}

#[tokio::test]
async fn created_at_is_omitted_when_the_setting_is_absent() {
    let server = common::setup().await;
    sqlx::query("DELETE FROM hub_settings WHERE key = 'created_at'")
        .execute(&server.state().db)
        .await
        .unwrap();

    assert!(info(&server).await.get("created_at").is_none());
}

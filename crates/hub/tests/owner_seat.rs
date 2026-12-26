use crate::common;
use sqlx::PgPool;
use wavvon_hub::owner::{seat_configured, set_by_hand};

async fn owners(db: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT user_public_key FROM user_roles WHERE role_id = 'builtin-owner'")
        .fetch_all(db)
        .await
        .unwrap()
}

#[tokio::test]
async fn an_owner_set_by_hand_outlives_restarts() {
    let (db, _guard) = common::create_test_db().await;
    let (first, second, third) = ("a1".repeat(32), "b2".repeat(32), "c3".repeat(32));

    seat_configured(&db, &first.to_uppercase()).await.unwrap();
    assert_eq!(owners(&db).await, [first.as_str()]);

    let previous = set_by_hand(&db, &second, Some(&first)).await.unwrap();
    assert_eq!(previous, Some(first.clone()));
    seat_configured(&db, &first).await.unwrap();
    assert_eq!(owners(&db).await, [second.as_str()]);

    // The operator changing the setting is a new choice.
    seat_configured(&db, &third).await.unwrap();
    assert_eq!(owners(&db).await, [third.as_str()]);
    seat_configured(&db, &first).await.unwrap();
    assert_eq!(owners(&db).await, [first.as_str()]);

    // Nobody owns the hub: the configured key does, changed or not.
    sqlx::query("DELETE FROM user_roles WHERE role_id = 'builtin-owner'")
        .execute(&db)
        .await
        .unwrap();
    seat_configured(&db, &first).await.unwrap();
    assert_eq!(owners(&db).await, [first.as_str()]);

    seat_configured(&db, "not a key").await.unwrap();
    assert!(set_by_hand(&db, "not a key", None).await.is_err());
    assert_eq!(owners(&db).await, [first]);
}

#[tokio::test]
async fn an_owner_set_before_the_first_start_stays() {
    let (db, _guard) = common::create_test_db().await;
    let (configured, by_hand) = ("a1".repeat(32), "b2".repeat(32));
    set_by_hand(&db, &by_hand, Some(&configured)).await.unwrap();
    seat_configured(&db, &configured).await.unwrap();
    assert_eq!(owners(&db).await, [by_hand]);
}

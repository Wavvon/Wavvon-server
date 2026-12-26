//! A write a user sends is stored once, however many times it arrives.
//!
//! The client makes the id and the hub adopts it, so a request sent again after
//! a lost answer names the row the first one made.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, Weak};

use axum::http::StatusCode;
use uuid::Uuid;

type Refusal = (StatusCode, String);
type Turn = tokio::sync::Mutex<()>;

/// The ids being stored right now, each with the lock its copies wait on.
#[derive(Default)]
pub struct Sends(Mutex<HashMap<String, Weak<Turn>>>);

impl Sends {
    fn turn(&self, id: &str) -> Arc<Turn> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= 1_000 {
            map.retain(|_, t| t.strong_count() > 0);
        }
        if let Some(turn) = map.get(id).and_then(Weak::upgrade) {
            return turn;
        }
        let turn = Arc::new(Turn::default());
        map.insert(id.to_string(), Arc::downgrade(&turn));
        turn
    }
}

/// The id the client made, or a new one for a client that sends none.
pub fn id_or_new(given: Option<&str>) -> Result<String, Refusal> {
    match given {
        None => Ok(Uuid::new_v4().to_string()),
        Some(id) => Uuid::parse_str(id)
            .map(|id| id.to_string())
            .map_err(|_| (StatusCode::BAD_REQUEST, "id must be a UUID".to_string())),
    }
}

/// Runs `store` for `id`, one at a time, so that a copy arriving while the
/// first is still at work finds it stored. It runs to its end even when the
/// client goes away: a row stored without its broadcast would stay unseen, and
/// the copy that follows would not send it either.
pub async fn once<T, Fut>(sends: &Sends, id: &str, store: Fut) -> Result<T, Refusal>
where
    T: Send + 'static,
    Fut: Future<Output = Result<T, Refusal>> + Send + 'static,
{
    let turn = sends.turn(id);
    tokio::spawn(async move {
        let _held = turn.lock().await;
        store.await
    })
    .await
    .unwrap_or_else(|e| {
        Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Store failed: {e}"),
        ))
    })
}

/// Whether `id` is already stored, given the `(author, place)` of its row. An
/// id that is another author's, or in another place, is refused.
pub fn is_repeat(
    stored: Option<(String, String)>,
    author: &str,
    place: &str,
) -> Result<bool, Refusal> {
    match stored {
        None => Ok(false),
        Some((a, p)) if a == author && p == place => Ok(true),
        Some(_) => Err((StatusCode::CONFLICT, "id_taken".to_string())),
    }
}

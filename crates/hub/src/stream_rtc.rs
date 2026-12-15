//! Screen shares through the hub as a selective forwarding unit
//! (screen-share-sfu.md).
//!
//! A sharer publishes each stream over its own peer connection; every viewer
//! opens one receive-only connection per stream it watches. The hub forwards
//! media frames from the publisher to the viewers without decoding them and
//! asks the publisher for a keyframe whenever a viewer needs one. The peers
//! live in the WebRTC run loop of `voice_rtc`, on the voice UDP socket; this
//! module holds what is specific to streams.

use std::time::{Duration, Instant};

use str0m::change::SdpOffer;
use str0m::media::{Direction, KeyframeRequestKind, MediaData, MediaKind, Mid};
use str0m::{Candidate, Rtc};

use crate::state::AppState;

/// How many seconds of the cap a stream may send at once: a keyframe is far
/// larger than the frames around it.
pub(crate) const BITRATE_BURST_SECS: f64 = 4.0;

/// Keyframe requests for one stream are merged to one per this interval, so
/// a lossy room cannot make the sharer send nothing but keyframes.
const KEYFRAME_INTERVAL: Duration = Duration::from_millis(500);

/// A stream as the hub holds it, read when an offer arrives.
#[derive(Clone, Debug)]
pub struct StreamTarget {
    pub stream_id: String,
    pub channel_id: String,
    pub sharer_pubkey: String,
    pub has_audio: bool,
    pub max_kbps: Option<u32>,
}

/// Finds a live stream by id, wherever it is shared.
pub async fn find_stream(state: &AppState, stream_id: &str) -> Option<StreamTarget> {
    let shares = state.screen_shares.read().await;
    shares.iter().find_map(|((channel_id, sharer), active)| {
        active.streams.get(stream_id).map(|meta| StreamTarget {
            stream_id: stream_id.to_string(),
            channel_id: channel_id.clone(),
            sharer_pubkey: sharer.clone(),
            has_audio: meta.has_audio,
            max_kbps: meta.max_kbps,
        })
    })
}

/// The session that started a stream, which alone may publish its media.
pub async fn stream_session(state: &AppState, stream_id: &str) -> Option<String> {
    let shares = state.screen_shares.read().await;
    shares
        .values()
        .find_map(|active| active.streams.get(stream_id))
        .map(|meta| meta.session_id.clone())
}

pub enum Side {
    Publisher {
        target: StreamTarget,
        /// Token bucket over forwarded bytes.
        allowance: (f64, Instant),
        last_keyframe_request: Option<Instant>,
        /// Media has arrived: until then the hub does not know the
        /// publisher's stream and cannot address a keyframe request to it.
        ready: bool,
        /// A keyframe was asked for before the publisher was ready; it is
        /// sent as soon as it is.
        keyframe_wanted: bool,
    },
    Viewer {
        stream_id: String,
        member: String,
        session_id: String,
    },
}

pub struct StreamPeer {
    pub side: Side,
    /// The media lines this connection carries, by kind, once str0m has
    /// announced them.
    pub mids: Vec<(Mid, MediaKind)>,
}

impl StreamPeer {
    pub fn stream_id(&self) -> &str {
        match &self.side {
            Side::Publisher { target, .. } => &target.stream_id,
            Side::Viewer { stream_id, .. } => stream_id,
        }
    }

    pub fn is_publisher_of(&self, stream_id: &str) -> bool {
        matches!(&self.side, Side::Publisher { target, .. } if target.stream_id == stream_id)
    }

    pub fn is_viewer_of(&self, stream_id: &str) -> bool {
        matches!(&self.side, Side::Viewer { stream_id: s, .. } if s == stream_id)
    }

    /// Records a media line the offer brought, if it runs the way this side
    /// needs (into the hub for a publisher, out of it for a viewer) and is
    /// the first of its kind. A publisher's audio counts only on a stream
    /// that declared audio.
    pub fn media_added(&mut self, mid: Mid, kind: MediaKind, direction: Direction) {
        let wanted = match &self.side {
            Side::Publisher { target, .. } => {
                direction == Direction::RecvOnly && (kind == MediaKind::Video || target.has_audio)
            }
            Side::Viewer { .. } => direction == Direction::SendOnly,
        };
        if wanted && !self.mids.iter().any(|(_, k)| *k == kind) {
            self.mids.push((mid, kind));
        }
    }

    pub fn mid_of(&self, kind: MediaKind) -> Option<Mid> {
        self.mids.iter().find(|(_, k)| *k == kind).map(|(m, _)| *m)
    }

    /// Whether a frame from the publisher fits under its stream's cap.
    pub fn admit(&mut self, data: &MediaData) -> bool {
        let Side::Publisher {
            target, allowance, ..
        } = &mut self.side
        else {
            return false;
        };
        if !self.mids.iter().any(|(m, _)| *m == data.mid) {
            return false;
        }
        match target.max_kbps {
            Some(kbps) => within_bitrate(allowance, kbps, data.data.len(), Instant::now()),
            None => true,
        }
    }

    /// Asks the publisher for a keyframe, at most once per interval.
    pub fn request_keyframe(&mut self, rtc: &mut Rtc, kind: KeyframeRequestKind) {
        // str0m announces a publisher's media lines only once it has
        // connected, which a viewer can beat: the request waits either way.
        let mid = self.mid_of(MediaKind::Video);
        let Side::Publisher {
            last_keyframe_request,
            ready,
            keyframe_wanted,
            ..
        } = &mut self.side
        else {
            return;
        };
        *keyframe_wanted = true;
        let Some(mid) = mid else {
            return;
        };
        if !*ready || last_keyframe_request.is_some_and(|t| t.elapsed() < KEYFRAME_INTERVAL) {
            return;
        }
        if let Some(mut writer) = rtc.writer(mid) {
            if writer.request_keyframe(None, kind).is_ok() {
                *last_keyframe_request = Some(Instant::now());
                *keyframe_wanted = false;
            }
        }
    }

    /// Called on each frame from the publisher: marks it ready and sends a
    /// keyframe request that is still waiting (not yet sendable, or merged
    /// into the interval of an earlier one).
    pub fn publisher_frame(&mut self, rtc: &mut Rtc) {
        let Side::Publisher {
            ready,
            keyframe_wanted,
            ..
        } = &mut self.side
        else {
            return;
        };
        *ready = true;
        if *keyframe_wanted {
            self.request_keyframe(rtc, KeyframeRequestKind::Pli);
        }
    }

    /// Writes a publisher's frame to this viewer, on its line of that kind.
    /// False when the connection failed and should be dropped.
    pub fn forward(&self, rtc: &mut Rtc, kind: MediaKind, data: &MediaData) -> bool {
        let Some(mid) = self.mid_of(kind) else {
            return true;
        };
        let Some(writer) = rtc.writer(mid) else {
            return true;
        };
        let Some(pt) = writer.match_params(data.params) else {
            return true;
        };
        writer
            .write(pt, data.network_time, data.time, data.data.clone())
            .is_ok()
    }
}

/// A peer connection for one side of a stream, answering `sdp`. Video is VP8
/// and audio Opus only: the hub never transcodes, so every viewer has to
/// decode what the publisher sends.
pub fn new_peer(
    side: Side,
    sdp: &str,
    candidates: &[std::net::SocketAddr],
) -> Result<(Rtc, StreamPeer, String), String> {
    let offer = SdpOffer::from_sdp_string(sdp).map_err(|e| format!("invalid offer: {e}"))?;
    let mut rtc = Rtc::builder()
        .set_ice_lite(true)
        .clear_codecs()
        .enable_vp8(true)
        .enable_opus(true, false)
        .build(Instant::now());
    for addr in candidates {
        let candidate = Candidate::host(*addr, "udp").map_err(|e| e.to_string())?;
        rtc.add_local_candidate(candidate);
    }
    let answer = rtc
        .sdp_api()
        .accept_offer(offer)
        .map_err(|e| format!("offer refused: {e}"))?;
    Ok((
        rtc,
        StreamPeer {
            side,
            mids: Vec::new(),
        },
        answer.to_sdp_string(),
    ))
}

/// Token bucket over forwarded bytes. The cap a stream declared used to be
/// checked only as a number at start, so a modified client could then send at
/// any rate; past the allowance a frame is dropped instead of forwarded.
pub(crate) fn within_bitrate(
    allowance: &mut (f64, Instant),
    kbps: u32,
    len: usize,
    now: Instant,
) -> bool {
    let bytes_per_sec = f64::from(kbps) * 125.0;
    let (tokens, last) = allowance;
    let elapsed = now.saturating_duration_since(*last).as_secs_f64();
    *tokens = (*tokens + elapsed * bytes_per_sec).min(bytes_per_sec * BITRATE_BURST_SECS);
    *last = now;
    if *tokens < len as f64 {
        return false;
    }
    *tokens -= len as f64;
    true
}

/// A full bucket for a publisher that has not sent anything yet.
pub fn full_allowance(max_kbps: Option<u32>) -> (f64, Instant) {
    let tokens = max_kbps.map_or(0.0, |k| f64::from(k) * 125.0 * BITRATE_BURST_SECS);
    (tokens, Instant::now())
}

/// Whether a stream peer still has a stream to serve: the stream is live, and
/// a viewer may still see it (a room-only stream stops for a viewer who left
/// the room).
pub async fn still_wanted(state: &AppState, peer: &StreamPeer) -> bool {
    let shares = state.screen_shares.read().await;
    let Some((channel_id, meta)) = shares.iter().find_map(|((ch, _), active)| {
        active
            .streams
            .get(peer.stream_id())
            .map(|meta| (ch.clone(), meta))
    }) else {
        return false;
    };
    match &peer.side {
        Side::Publisher { .. } => true,
        Side::Viewer { member, .. } => {
            crate::state::may_see_stream(state, &channel_id, meta, member).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_publisher_is_held_to_its_bitrate() {
        let start = Instant::now();
        // 8 kbps = 1000 bytes a second, 4000 of burst.
        let mut allowance = (4000.0, start);
        assert!(within_bitrate(&mut allowance, 8, 4000, start));
        assert!(!within_bitrate(&mut allowance, 8, 1, start), "burst spent");
        let later = start + Duration::from_secs(1);
        assert!(within_bitrate(&mut allowance, 8, 1000, later));
        assert!(!within_bitrate(&mut allowance, 8, 1, later));
        let much_later = start + Duration::from_secs(60);
        assert!(within_bitrate(&mut allowance, 8, 4000, much_later));
        assert!(
            !within_bitrate(&mut allowance, 8, 1, much_later),
            "refill stops at the burst"
        );
    }
}

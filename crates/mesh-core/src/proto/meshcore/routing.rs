//! Packet-forwarding policy.
//!
//! Forwarding is disabled by default when `repeat_enabled` is false.
//! Repeaters enable it and
//! configure hop limits, loop detection, and region scoping.
//!
//! FLOOD forwarding applies checks in order: `flood_max_unscoped` for plain FLOOD and wildcard-code
//! TRANSPORT_FLOOD, a matching region key for other TRANSPORT_FLOOD packets, loop detection using
//! the local node's hash, and finally the hop limits.
//! If all checks pass, the local node's hash is
//! appended. [`Path`](super::header::Path) operations support multi-byte hashes through `hash_size`.

use alloc::vec::Vec;

use super::NodeSetting;
use super::header::{Frame, Path, PayloadType, RouteType};
use super::transport::{transport_code_input, transport_code_of};

/// Loop-detection strictness for FLOOD: drop a packet whose path contains the local node's hash >= the
/// threshold.
#[derive(Clone, Copy, Eq, PartialEq, Debug, Default)]
pub enum LoopDetect {
    /// Never drop on loop grounds (rely on payload dedup only)
    Off,
    /// Loosest: drop only after the local node's hash has repeated in the path 4 times
    Minimal,
    /// Drop after the local node's hash has repeated in the path 2 times
    Moderate,
    /// Strictest: drop as soon as the local node's hash appears once (the default)
    #[default]
    Strict,
}

impl LoopDetect {
    /// Occurrence count at/above which the path is a loop, or `None` for [`Off`](Self::Off).
    /// Flat per-mode, independent of `hash_size`: the hash-size-awareness is in the counting, not the
    /// threshold.
    ///
    /// Intentional divergence: the firmware repeater indexes these thresholds by `hash_size`
    /// (fewer repeats for wider hashes), this implementation uses one flat per-mode threshold, so at the default
    /// 2-byte hashes the looser modes tolerate more self-repeats than a stock repeater.
    fn max_counter(self) -> Option<usize> {
        Some(match self {
            LoopDetect::Off => return None,
            LoopDetect::Minimal => 4,
            LoopDetect::Moderate => 2,
            LoopDetect::Strict => 1,
        })
    }
}

/// Node-configurable forwarding settings, separate from the role-derived `repeat_enabled`.
/// Stored on [`Identity`](super::identity::Identity), folded into [`ForwardPolicy`] by the handler.
/// A hop limit of 64 (the default for every limit except `flood_max_advert`) never takes effect, since
/// the 6-bit hop field ([`MAX_HOP_COUNT`](super::header::MAX_HOP_COUNT) = 63) caps first.
#[derive(Clone, Debug)]
pub struct ForwardSettings {
    pub loop_detect: LoopDetect,
    /// Hop cap for every flood, scoped or not (`set flood.max`)
    pub flood_max: u8,
    /// Hop cap for unscoped FLOOD and the wildcard code 0, where 0 repeats only region-scoped
    /// TRANSPORT_FLOOD.
    pub flood_max_unscoped: u8,
    /// Hop cap for ADVERT FLOOD, a tighter secondary cap. Default 8, 0 drops all advert flood
    pub flood_max_advert: u8,
    /// Distant-node restriction (opt-in): once a packet's hop count exceeds this, an unscoped
    /// flood (plain FLOOD or TRANSPORT_FLOOD under the wildcard code 0) is dropped, as is any
    /// packet whose path hash is narrower than
    /// [`repeat_restrict_path_hash_size`](Self::repeat_restrict_path_hash_size).
    pub repeat_unrestricted_hops: u8,
    /// Minimum path-hash width (bytes) a distant packet must use once past
    /// [`repeat_unrestricted_hops`](Self::repeat_unrestricted_hops).
    /// Default 1 is a no-op (hashes are 1..=3), and at 2 or 3 distant narrow-hash traffic is not repeated.
    pub repeat_restrict_path_hash_size: u8,
    /// Region keys this node repeats TRANSPORT_FLOOD for (see [`transport`](super::transport))
    pub transport_keys: Vec<[u8; 16]>,
}

impl Default for ForwardSettings {
    fn default() -> Self {
        ForwardSettings {
            loop_detect: LoopDetect::Strict,
            flood_max: 64,
            flood_max_unscoped: 64,
            flood_max_advert: 8,
            repeat_unrestricted_hops: 64,
            repeat_restrict_path_hash_size: 1,
            transport_keys: Vec::new(),
        }
    }
}

/// Per-node forwarding policy. The default disables all forwarding, and only repeaters opt in.
/// Region keys are borrowed (read-only), so building a fresh policy per packet never copies them.
/// Hop limits follow [`ForwardSettings`].
#[derive(Debug)]
pub struct ForwardPolicy<'a> {
    /// When `false` this node never repeats any packet (transport disabled, default)
    pub repeat_enabled: bool,
    /// Maximum hop count for flood packets across all payload types
    pub flood_max: u8,
    /// Maximum hop count for ADVERT flood packets: a tighter secondary cap
    pub flood_max_advert: u8,
    /// Loop-detection strictness (own-hash-in-path)
    pub loop_detect: LoopDetect,
    /// Hop cap for plain FLOOD and TRANSPORT_FLOOD under the wildcard code 0, where 0 drops all
    pub flood_max_unscoped: u8,
    /// Distant-node restriction (see [`ForwardSettings::repeat_unrestricted_hops`])
    pub repeat_unrestricted_hops: u8,
    /// Minimum path-hash width (see [`ForwardSettings::repeat_restrict_path_hash_size`])
    pub repeat_restrict_path_hash_size: u8,
    /// Region keys eligible to be repeated as TRANSPORT_FLOOD
    pub transport_keys: &'a [[u8; 16]],
    /// Repeat a scoped TRANSPORT_FLOOD whether or not its code matches one of `transport_keys`
    pub any_scope: bool,
}

/// Role and settings that determine whether a node relays unscoped floods, listed as `*` in its region names
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnscopedRelay {
    /// Whether the node has a role that relays
    pub capable: bool,
    /// The `repeat` setting
    pub repeat: bool,
    /// Hop cap for unscoped floods, where 0 drops all
    pub max_hops: u8,
}

impl UnscopedRelay {
    #[must_use]
    pub const fn relays(self) -> bool {
        self.capable && self.repeat && self.max_hops > 0
    }

    /// Store the `repeat` or `flood.max.unscoped` setting, returning `false` for any other setting
    pub fn note_setting(&mut self, setting: &NodeSetting) -> bool {
        match setting {
            NodeSetting::Repeat(on) => self.repeat = *on,
            NodeSetting::FloodMaxUnscoped(hops) => self.max_hops = *hops,
            _ => return false,
        }
        true
    }
}

impl Default for ForwardPolicy<'_> {
    fn default() -> Self {
        Self {
            repeat_enabled: false,
            flood_max: 64,
            flood_max_advert: 8,
            loop_detect: LoopDetect::Off,
            flood_max_unscoped: 64,
            repeat_unrestricted_hops: 64,
            repeat_restrict_path_hash_size: 1,
            transport_keys: &[],
            any_scope: false,
        }
    }
}

/// Payload types a repeater re-FLOODS: the routable set.
/// Every other type (CONTROL, RAW_CUSTOM, TRACE, MULTIPART, unknown/reserved nibbles) is dropped, not amplified.
/// This applies to floods only, and DIRECT next-hop forwarding applies its own rules in [`forward`].
fn is_forwardable(payload_type: u8) -> bool {
    matches!(
        PayloadType::from_u8(payload_type),
        Some(
            PayloadType::Req
                | PayloadType::Response
                | PayloadType::TxtMsg
                | PayloadType::Ack
                | PayloadType::Advert
                | PayloadType::GrpTxt
                | PayloadType::GrpData
                | PayloadType::AnonReq
                | PayloadType::Path
        )
    )
}

/// Return the frame to rebroadcast, or `None` if this node should not forward it.
///
/// The engine calls this only for first-seen payloads, so flood loops are also bounded by payload dedup.
/// The path-based loop detection here handles delayed echoes whose keys have expired from the dedup window.
#[must_use]
pub fn forward(policy: &ForwardPolicy<'_>, pkt: Frame, our_pubkey: &[u8; 32]) -> Option<Frame> {
    if !policy.repeat_enabled {
        return None;
    }
    if pkt.path.hop_count() > policy.repeat_unrestricted_hops {
        let wildcard = pkt.route == RouteType::TransportFlood && pkt.transport_codes.is_some_and(|codes| codes[0] == 0);
        if pkt.route == RouteType::Flood || wildcard {
            return None;
        }
        if (pkt.path.hash_size() as usize) < policy.repeat_restrict_path_hash_size as usize {
            return None;
        }
    }
    match pkt.route {
        // DIRECT is forwarded by next-hop path match regardless of payload type, except that TRACE
        // holds SNR bytes instead of pubkey hashes and isn't matched here, and a decodable MULTIPART is
        // never relayed whole but has its ACK re-sent as a plain ACK.
        RouteType::Direct | RouteType::TransportDirect => {
            if pkt.payload_type == PayloadType::Trace as u8 {
                return None;
            }
            if pkt.path.matches_self(our_pubkey) {
                let decodable = pkt.is_decodable();
                if decodable && pkt.payload_type == PayloadType::Multipart as u8 {
                    return forward_multipart_direct(pkt);
                }
                let mut fwd = pkt;
                fwd.path.remove_self();
                // A relayed ACK is sent as plain DIRECT, and other payload types keep their transport codes
                if decodable && fwd.payload_type == PayloadType::Ack as u8 {
                    fwd.route = RouteType::Direct;
                    fwd.transport_codes = None;
                }
                Some(fwd)
            } else {
                None // not the next hop, drop
            }
        }
        RouteType::Flood => {
            // plain (unscoped) flood: tighter hop cap than flood_max, 0 drops all
            if pkt.path.hop_count() >= policy.flood_max_unscoped {
                return None;
            }
            flood_append(policy, pkt, our_pubkey)
        }
        RouteType::TransportFlood => {
            // forward under the wildcard code within the unscoped cap, or a configured region key
            if !transport_code_allowed(policy, &pkt) {
                return None;
            }
            flood_append(policy, pkt, our_pubkey)
        }
    }
}

/// A MULTIPART frame at a DIRECT next hop: the wrapper is not relayed, an ACK inner is re-sent as
/// a fresh plain DIRECT ACK along the remaining path, any other inner dropped.
/// All wrapped copies of an ACK share a [`seen_key`](Frame::seen_key), so only the first copy received is relayed.
fn forward_multipart_direct(pkt: Frame) -> Option<Frame> {
    let (&ctrl, inner) = pkt.payload.split_first()?;
    if ctrl & 0x0F != PayloadType::Ack as u8 || inner.len() < 4 {
        return None;
    }
    // The unwrapped ACK inner is the payload past the MULTIPART control byte, reusing the buffer
    let mut payload = pkt.payload;
    payload.remove(0);
    let mut path = pkt.path;
    path.remove_self();
    Some(Frame {
        route: RouteType::Direct,
        payload_type: PayloadType::Ack as u8,
        version: pkt.version,
        transport_codes: None,
        path,
        payload,
    })
}

/// A MULTIPART-wrapped copy of a DIRECT ACK for `multi_acks` redundancy, same route and path,
/// with its wrapper nibble indicating the count of remaining copies.
/// A receiver tracks the wrapped copies and the plain ACK under separate seen keys, so it handles one of each.
#[must_use]
pub fn multipart_ack_duplicate(ack: &Frame, remaining: u8) -> Option<Frame> {
    if ack.payload.len() < 4 {
        return None;
    }
    let mut wrapped = Vec::with_capacity(1 + ack.payload.len());
    wrapped.push(((remaining & 0x0F) << 4) | PayloadType::Ack as u8);
    wrapped.extend_from_slice(&ack.payload);
    Some(Frame {
        route: ack.route,
        payload_type: PayloadType::Multipart as u8,
        version: ack.version,
        transport_codes: ack.transport_codes,
        path: ack.path.clone(),
        payload: wrapped,
    })
}

/// FLOOD forwarding pipeline (plain and transport): payload type validation, loop detection, hop
/// limit checks, and local path hash addition.
fn flood_append(policy: &ForwardPolicy<'_>, pkt: Frame, our_pubkey: &[u8; 32]) -> Option<Frame> {
    // Only known routable types are flooded, never CONTROL/RAW_CUSTOM/TRACE/unknown
    if !is_forwardable(pkt.payload_type) {
        return None;
    }
    if is_flood_looped(policy.loop_detect, &pkt.path, our_pubkey) {
        return None;
    }
    // Policy limit, applicable when flood_max < 63
    if pkt.path.hop_count() >= policy.flood_max {
        return None;
    }
    // advert-specific tighter hop cap
    if pkt.payload_type == (PayloadType::Advert as u8) && pkt.path.hop_count() >= policy.flood_max_advert {
        return None;
    }
    // Do not retransmit once the path reaches MAX_HOP_COUNT or MAX_PATH_SIZE.
    // Divergence from stock before fb0aab44, which checks only the 64-byte buffer, so a 64th 1-byte hop overflows the
    // 6-bit hop count.
    let mut fwd = pkt;
    fwd.path.append_self(our_pubkey).ok()?;
    Some(fwd)
}

/// True if `path` already contains the local node's hash at least the mode's threshold number of times
#[must_use]
pub fn is_flood_looped(mode: LoopDetect, path: &Path, our_pubkey: &[u8; 32]) -> bool {
    let Some(max_counter) = mode.max_counter() else {
        return false;
    };
    let hash_size = path.hash_size() as usize;
    let ours = &our_pubkey[..hash_size];
    let count = path.hops().chunks_exact(hash_size).filter(|hop| *hop == ours).count();
    count >= max_counter
}

/// True if a TRANSPORT_FLOOD packet's first transport code matches a configured region key, or is
/// the wildcard 0 with the path still under `flood_max_unscoped`, as the wildcard is unscoped.
fn transport_code_allowed(policy: &ForwardPolicy<'_>, pkt: &Frame) -> bool {
    let Some(codes) = pkt.transport_codes else {
        return false; // a transport-routed packet with no codes can't be scoped
    };
    let code0 = codes[0];
    if code0 == 0 {
        return pkt.path.hop_count() < policy.flood_max_unscoped;
    }
    if policy.any_scope {
        return true;
    }
    let input = transport_code_input(pkt.payload_type, &pkt.payload);
    policy
        .transport_keys
        .iter()
        .any(|key| transport_code_of(key, &input) == code0)
}

#[cfg(test)]
mod tests;

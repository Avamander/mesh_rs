//! Relay-filter integration.
//!
//! The filter checks packets before forwarding and serves admin commands against the node tables
//! modified by those commands.

use super::packet_filter::{FilterAction, NodeTables, PacketView, RxContent, ScopeView};
use super::*;

impl<F: PacketFilter> MeshCoreProto<F> {
    /// Run the relay filter over a packet facing the forward step: whether it is dropped, and a
    /// flood ADVERT's origin.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn filter_check(
        &mut self,
        pkt: &Frame,
        meta: Option<&RxMeta>,
        scope: transport::RxScope,
        key: DedupKey,
        wire_len: usize,
        content: Option<&RxContent>,
        now: Instant,
    ) -> (bool, Option<[u8; 32]>) {
        let air_ms = self.modeled_airtime_us(wire_len) / 1000;
        let group = pkt.payload_type == PayloadType::GrpTxt as u8 || pkt.payload_type == PayloadType::GrpData as u8;
        let scope = match scope {
            transport::RxScope::Unscoped => ScopeView::Unscoped,
            transport::RxScope::Known { region: Some(i) } => self
                .cfg
                .regions
                .get(usize::from(i))
                .map_or(ScopeView::Unknown, |r| ScopeView::Region(&r.name)),
            // An unmatched code and a pinned channel scope do not specify a region
            _ => ScopeView::Unknown,
        };
        let view = PacketView {
            payload_type: pkt.payload_type,
            flood: pkt.route.is_flood(),
            hops: pkt.path.hop_count(),
            hash_size: pkt.path.hash_size(),
            path: pkt.path.hops(),
            payload_len: pkt.payload.len(),
            snr_qdb: meta.and_then(|m| m.snr_db).map(|db| (db * 4.0) as i16),
            chan_hash: pkt.payload.first().copied().filter(|_| group),
            scope,
            // An advert opens with the advertiser's public key
            advert_origin: pkt.payload.first_chunk::<32>(),
            dedup_key: key.0,
            air_ms,
        };
        let action = self.filter.check(&view, content, now);
        (action == FilterAction::Drop, view.flood_advert_origin().copied())
    }

    /// Parse an admin line, passing one the node CLI does not recognize to the relay filter when
    /// the filter serves it.
    pub(super) fn parse_admin(&self, line: &str) -> cli::AdminCommand {
        match cli::parse(line) {
            cli::AdminCommand::Unknown if self.filter.serves_cli(line) => {
                cli::AdminCommand::Extension(String::from(line))
            }
            cmd => cmd,
        }
    }

    /// Run an admin line against the relay filter and the node tables, announcing what it changed
    /// for the driver to persist.
    pub(super) fn apply_filter_cli(&mut self, line: &str, st: &mut State, out: &mut Vec<Action<Event>>) -> String {
        if !self.filter.serves_cli(line) {
            return String::from(cli::UNKNOWN_COMMAND);
        }
        let mut tables = NodeTables::new(&self.cfg.regions, &mut st.channels);
        let mut changes = Vec::new();
        let reply = self.filter.run_cli(line, &mut tables, &mut changes);
        out.extend(
            changes
                .into_iter()
                .map(|change| Action::Deliver(Event::Extension(change))),
        );
        reply
    }
}

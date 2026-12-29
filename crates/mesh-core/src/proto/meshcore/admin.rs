//! Node admin CLI: executes commands received over the mesh or local link and formats their
//! readback responses.

use super::requests::{ORDER_NEWEST_FIRST, sort_neighbours};
use super::*;
use crate::DfuPhy;
use core::num::NonZeroU32;

/// FNV-1a hashes of the last [`ReplyEchoes::SLOTS`] CLI replies sent, newest first.
/// Each hash is over the reply's TXT_MSG plaintext `timestamp || control || text`.
#[derive(Debug, Default)]
pub(super) struct ReplyEchoes([Option<NonZeroU32>; ReplyEchoes::SLOTS]);

impl ReplyEchoes {
    const SLOTS: usize = 16;

    fn hash(plain: &[u8]) -> NonZeroU32 {
        let h = plain
            .iter()
            .fold(0x811c_9dc5u32, |h, &b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193));
        NonZeroU32::new(h).unwrap_or(NonZeroU32::MIN)
    }

    fn note(&mut self, plain: &[u8]) {
        self.0.copy_within(..Self::SLOTS - 1, 1);
        self.0[0] = Some(Self::hash(plain));
    }

    /// Whether `plain` is the plaintext of a noted reply.
    /// The sender of a CLI_DATA text with this plaintext is the local node, whatever its src hash byte is.
    pub(super) fn contains(&self, plain: &[u8]) -> bool {
        self.0.contains(&Some(Self::hash(plain)))
    }
}

impl<F: PacketFilter> MeshCoreProto<F> {
    /// Apply a CLI line received over the mesh and return the reply text.
    /// A setting that the node CLI does not recognize is passed to the board.
    fn apply_remote_line(
        &mut self,
        line: &str,
        sender_ts: u32,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> String {
        let command = self.parse_admin(line);
        let is_value = line.starts_with("get ")
            && matches!(command, cli::AdminCommand::Get(_) | cli::AdminCommand::UnknownSetting);
        let board_reply = match command {
            cli::AdminCommand::UnknownSetting => self.cfg.board_settings.and_then(|handler| handler(line)),
            _ => None,
        };
        let mut reply = board_reply.unwrap_or_else(|| self.apply_admin_cli(command, sender_ts, st, now, out));
        if is_value && !reply.starts_with("Error") {
            // Prefix for upstream compatibility
            reply.insert_str(0, "> ");
        }
        reply
    }

    /// Unique timestamp for a CLI reply, stepped one second past `sender_ts` on collision.
    /// Avoids a collision in the companion app's CLI view, which keys rows by timestamp.
    fn cli_reply_stamp(&mut self, sender_ts: u32) -> u32 {
        let stamp = self.unique_time();
        if stamp == sender_ts {
            stamp.wrapping_add(1)
        } else {
            stamp
        }
    }

    /// Run a CLI command DM from an authenticated admin or a contact granted remote CLI access, and send the reply as
    /// a CLI_DATA DM.
    /// Any correlation prefix is stripped before dispatch and prepended to the reply (e.g., `xx|Unknown command`).
    /// A flooded reply is sent under `scope`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the fields of one CLI command DM, arriving together"
    )]
    pub(super) fn handle_remote_cli(
        &mut self,
        from: &[u8; 32],
        line: &str,
        sender_ts: u32,
        scope: Option<[u8; 16]>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) {
        let (prefix, bare) = cli::split_reply_prefix(line);
        let mut reply = String::from(prefix);
        reply.push_str(&self.apply_remote_line(bare, sender_ts, st, now, out));
        let stamp = self.cli_reply_stamp(sender_ts);
        self.send_cli_reply(st, from, stamp, reply.as_bytes(), scope, out);
    }

    /// Send a CLI reply as a CLI_DATA text DM under `stamp`, DIRECT if a return path is known,
    /// else flooded under `scope`.
    fn send_cli_reply(
        &mut self,
        st: &State,
        to: &[u8; 32],
        stamp: u32,
        reply: &[u8],
        scope: Option<[u8; 16]>,
        out: &mut Vec<Action<Event>>,
    ) {
        let Ok(secret) = self.shared_with(st, to) else {
            return;
        };
        let inner = txt::build(stamp, txt::TxtType::CliData, 0, reply);
        let Ok(mut frame) = self.build_dm(st, to, PayloadType::TxtMsg, &secret, &inner, false) else {
            return;
        };
        Self::apply_scope(&mut frame, scope);
        if let Ok(bytes) = frame.serialize() {
            self.reply_echoes.note(&inner);
            out.push(Action::Reply(OutFrame::new(bytes, TxPriority::Data)));
        }
    }

    /// Apply a parsed admin command in-RAM and return the reply text.
    /// `advert` pushes its frame into `out`, and reads report the live value.
    /// `sender_ts` is the timestamp of the command message, used by `clock sync`, and 0 on the local link.
    pub(super) fn apply_admin_cli(
        &mut self,
        cmd: cli::AdminCommand,
        sender_ts: u32,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> String {
        match cmd {
            // Radio retuning is restricted to the local link (sender_ts == 0)
            cli::AdminCommand::Set(NodeSetting::RadioParams { .. } | NodeSetting::TxPower(_))
            | cli::AdminCommand::SetFreq(_)
                if sender_ts != 0 =>
            {
                String::from("Error: not settable over the mesh")
            }
            // The repeat mode of a companion also changes its carrier
            #[cfg(feature = "client-repeat")]
            cli::AdminCommand::Set(NodeSetting::Repeat(_)) if sender_ts != 0 && self.identity.role == Role::Chat => {
                String::from("Error: not settable over the mesh")
            }
            cli::AdminCommand::SetFreq(freq_khz) => {
                let (sf, bw_hz, cr) = self.radio_modulation();
                self.apply_announced(
                    NodeSetting::RadioParams {
                        freq_khz,
                        spreading_factor: sf,
                        bandwidth_khz: bw_hz / 1000,
                        coding_rate: cr,
                    },
                    out,
                )
            }
            cli::AdminCommand::Set(NodeSetting::Repeat(on)) => {
                let reply = self.apply_announced(NodeSetting::Repeat(on), out);
                if reply != "OK" {
                    return reply;
                }
                String::from(if on {
                    "OK - repeat is now on"
                } else {
                    "OK - repeat is now off"
                })
            }
            cli::AdminCommand::Set(setting) => self.apply_announced(setting, out),
            cli::AdminCommand::SetLbt { mode, rssi_threshold } => {
                let rssi_threshold = rssi_threshold.unwrap_or(self.cfg.lbt_rssi_threshold);
                self.set_lbt(mode, rssi_threshold, out)
            }
            // Upstream's threshold is a height above the noise floor, so the absolute value is
            // settled now and echoed, and later floor drift does not move it.
            cli::AdminCommand::SetLbtRelative(above) => {
                let Some(readback) = self.channel_readback() else {
                    return String::from(cli::UNSUPPORTED);
                };
                let Some(floor) = readback.noise_floor_dbm else {
                    return String::from("Error: noise floor not measured");
                };
                let rssi_threshold = floor
                    .saturating_add(i16::from(above))
                    .clamp(LBT_RSSI_MIN_DBM, LBT_RSSI_MAX_DBM);
                let reply = self.set_lbt(LbtMode::Rssi, rssi_threshold, out);
                if reply == "OK" {
                    alloc::format!("OK - rssi {} dBm", i32::from(rssi_threshold))
                } else {
                    reply
                }
            }
            cli::AdminCommand::CadTune(tune) => match self.channel_readback().and_then(|r| r.hardware_cad) {
                None => String::from(cli::UNSUPPORTED),
                Some(false) => String::from("Error: no hardware CAD on this build"),
                Some(true) => {
                    out.push(Action::Deliver(Event::CadTune(tune)));
                    String::from("OK")
                }
            },
            cli::AdminCommand::Rejected(reason) => String::from(reason),
            cli::AdminCommand::Invalid(invalid) => alloc::format!("{invalid}"),
            cli::AdminCommand::Get(key) => self.get_admin_value(key),
            cli::AdminCommand::GetConfig { start } => self.get_config_diff(start),
            cli::AdminCommand::SetPerm { key, perms } => {
                st.set_acl(key, perms);
                String::from("OK")
            }
            cli::AdminCommand::Advert { zero_hop } => {
                let built = if zero_hop {
                    self.build_local_advert()
                } else {
                    self.build_self_advert()
                };
                match built {
                    Ok(frame) => {
                        out.push(Action::Reply(frame));
                        String::from(if zero_hop {
                            "OK - zero-hop advert sent"
                        } else {
                            "OK - Advert sent"
                        })
                    }
                    Err(_) => String::from("Error: advert failed"),
                }
            }
            cli::AdminCommand::DiscoverNeighbours => match self.originate_node_discover(st, now, out) {
                Ok(()) => String::from("OK - Discovering neighbours"),
                Err(_) => String::from("Error: discover failed"),
            },
            cli::AdminCommand::Neighbours => self.format_neighbours(st),
            cli::AdminCommand::NeighbourRemove(prefix) => {
                alloc::format!("OK - removed {}", st.remove_neighbour_prefix(&prefix))
            }
            // Set or clear the clock-tower flag on a contact matched by public-key prefix.
            // A tower must be a favourite to be kept resident and queried.
            // On nodes without a companion app (repeater, room, sensor), this command also sets or clears the favourite
            // bit.
            cli::AdminCommand::ContactTimeSource { prefix, on } => {
                let admin_only = matches!(self.identity.role, Role::Repeater | Role::Room | Role::Sensor);
                let bits = if admin_only {
                    companion::CONTACT_FLAG_TIME_TOWER | companion::CONTACT_FLAG_FAVOURITE
                } else {
                    companion::CONTACT_FLAG_TIME_TOWER
                };
                let Some(c) = st.set_contact_flag(&prefix, bits, on, self.unix_time) else {
                    return String::from("Error: no contact starts with that prefix");
                };
                let public_key = c.public_key;
                let favourite = c.flags & companion::CONTACT_FLAG_FAVOURITE != 0;
                out.push(Action::Deliver(Event::ContactStored { public_key }));
                let reply = match (on, admin_only, favourite) {
                    (true, true, _) => "OK - used for time requests and kept as a favourite",
                    (true, false, true) => "OK - used for time requests",
                    (true, false, false) => "OK - used for time requests once favourited",
                    (false, true, _) => "OK - no longer used for time requests and no longer a favourite",
                    (false, false, _) => "OK - no longer used for time requests",
                };
                String::from(reply)
            }
            cli::AdminCommand::SetClock(secs) => self.admin_set_clock(secs, false, out),
            // A local command has no message timestamp to adopt
            cli::AdminCommand::SyncClock if sender_ts == 0 && self.cfg.clock_settable => {
                String::from(CLOCK_NO_TIMESTAMP)
            }
            cli::AdminCommand::SyncClock => self.admin_set_clock(sender_ts, true, out),
            cli::AdminCommand::GetClock => {
                let (year, month, day, hour, minute, _) = crate::civil::utc_fields_from_unix(i64::from(self.unix_time));
                alloc::format!("{hour:02}:{minute:02} - {day}/{month}/{year} UTC")
            }
            // Reply before emitting the reboot event so the caller receives confirmation
            cli::AdminCommand::Reboot => {
                if self.cfg.reboot_served.is_some_and(|served| served()) {
                    out.push(Action::Deliver(Event::Reboot));
                    String::from("OK")
                } else {
                    String::from("Error: this node cannot reboot")
                }
            }
            // Request a clock reset to build time and a reboot from the host, replying first
            cli::AdminCommand::ClockResetReboot => {
                if !self.cfg.clock_settable {
                    return String::from(CLOCK_HOST_MANAGED);
                }
                if !self.cfg.reboot_served.is_some_and(|served| served()) {
                    return String::from("Error: this node cannot reboot");
                }
                out.push(Action::Deliver(Event::ClockReset));
                out.push(Action::Deliver(Event::Reboot));
                String::from("OK")
            }
            cli::AdminCommand::OtaCoded => self.reboot_into_dfu(DfuPhy::Coded, out),
            // Intentional divergence: upstream opens a Wi-Fi access point with an upload page on ESP32
            cli::AdminCommand::StartOta => match self.cfg.start_ota {
                Some(start) => start(),
                None => self.reboot_into_dfu(DfuPhy::OneM, out),
            },
            // Local-link reports, since a remote admin reads the binary status instead
            cli::AdminCommand::Stats(report) => {
                if sender_ts != 0 {
                    return String::from("Error: local only");
                }
                self.format_stats(report, st, now)
            }
            cli::AdminCommand::SetPassword { kind, value } => self.set_login_password(kind, value, out),
            // A post by the room itself, pushed to members like any other
            cli::AdminCommand::RoomPost(text) => {
                if self.identity.role != Role::Room {
                    return String::from(cli::UNSUPPORTED);
                }
                st.add_post(self.identity.public_key(), &text, self.unix_time, now);
                String::from("OK")
            }
            cli::AdminCommand::PowerOff => self.admin_power_off(Event::PowerOff, sender_ts, out),
            #[cfg(feature = "rtc-wake")]
            cli::AdminCommand::PowerOffFor(minutes) => {
                // Setting the clock does not help on a board without a power-off path
                let served = self.cfg.power_off_served.is_some_and(|served| served());
                if served && !self.cfg.wake_alarm_ready.is_some_and(|ready| ready()) {
                    return String::from(cli::RTC_TIME_LOST);
                }
                self.admin_power_off(Event::PowerOffFor(minutes), sender_ts, out)
            }
            // Read back the board's power supply state, falling back to the self-telemetry battery
            // voltage (with sense lines reported as `n/a`).
            cli::AdminCommand::Power => {
                let supply = self.cfg.supply_readback.map_or_else(
                    || crate::SupplyReadback {
                        battery_mv: self
                            .cfg
                            .self_telemetry
                            .as_ref()
                            .map(|t| t.battery_mv)
                            .filter(|&mv| mv != 0),
                        ..Default::default()
                    },
                    |read| read(),
                );
                let sense = |s: Option<bool>| match s {
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "n/a",
                };
                alloc::format!(
                    "batt:{} mV usb:{} solar_chg:{} ext:{} charger:{}",
                    supply.battery_mv.map_or(0, u32::from),
                    sense(supply.usb),
                    sense(supply.solar_charger),
                    sense(supply.external),
                    sense(supply.charger),
                )
            }
            // Dumping the ACL is a local-link privilege (sender timestamp 0): a remote admin reads
            // the list through the binary-request path instead.
            cli::AdminCommand::GetAcl => {
                if sender_ts == 0 {
                    Self::format_acl(st)
                } else {
                    String::from("Error: local only")
                }
            }
            cli::AdminCommand::ClearStats => {
                st.stats.reset();
                String::from("OK - stats reset")
            }
            cli::AdminCommand::RegionAllow(name) => {
                let Ok(name) = core::str::from_utf8(&name) else {
                    return String::from(BAD_REGION_NAME);
                };
                if let Err(e) = self.set_region_flag(name, false) {
                    return String::from(e);
                }
                out.push(Action::Deliver(Event::RegionsChanged(self.cfg.regions.clone())));
                String::from("OK")
            }
            cli::AdminCommand::RegionDeny(name) => {
                let Ok(name) = core::str::from_utf8(&name) else {
                    return String::from(BAD_REGION_NAME);
                };
                if let Err(e) = self.set_region_flag(name, true) {
                    return String::from(e);
                }
                out.push(Action::Deliver(Event::RegionsChanged(self.cfg.regions.clone())));
                String::from("OK")
            }
            cli::AdminCommand::RegionRemove(name) => {
                let Ok(name) = core::str::from_utf8(&name) else {
                    return String::from(BAD_REGION_NAME);
                };
                let Some(bare) = transport::normalize_region_name(name) else {
                    return String::from(BAD_REGION_NAME);
                };
                let mut regions = core::mem::take(&mut self.cfg.regions);
                regions.retain(|r| r.name != bare.as_bytes());
                let _ = self.apply_setting(NodeSetting::Regions(regions));
                out.push(Action::Deliver(Event::RegionsChanged(self.cfg.regions.clone())));
                String::from("OK")
            }
            cli::AdminCommand::RegionGet(name) => self.region_get(&name),
            cli::AdminCommand::RegionTree => self.region_tree(),
            cli::AdminCommand::RegionList { denied } => self.region_list(denied),
            // Stock's creating verb, which also sets an existing entry serving, so a replayed
            // `put` then `denyf` pair restores a known-but-held region in either order of history.
            cli::AdminCommand::RegionPut(name) => {
                let Ok(name) = core::str::from_utf8(&name) else {
                    return String::from(BAD_REGION_NAME);
                };
                if let Err(e) = self.set_region_flag(name, false) {
                    return String::from(e);
                }
                out.push(Action::Deliver(Event::RegionsChanged(self.cfg.regions.clone())));
                String::from("OK - flood allowed")
            }
            cli::AdminCommand::RegionSaved => String::from("OK"),
            // Validate and cap advertised channel names
            cli::AdminCommand::ChannelAdvertise(name) => match self.cfg.add_advertised_channel(name) {
                Ok(()) => {
                    out.push(Action::Deliver(Event::AdvertisedChannelsChanged(
                        self.cfg.advertised_channels.clone(),
                    )));
                    String::from("OK")
                }
                Err(e) => alloc::format!("Error: {e}"),
            },
            cli::AdminCommand::ChannelRemove(name) => {
                if self.cfg.remove_advertised_channel(&name) {
                    out.push(Action::Deliver(Event::AdvertisedChannelsChanged(
                        self.cfg.advertised_channels.clone(),
                    )));
                }
                String::from("OK")
            }
            // Format the comma-separated advertised channel list, or `-none-` when empty
            cli::AdminCommand::ChannelList => {
                let list = transport::export_channel_names(&self.cfg.advertised_channels);
                if list.is_empty() {
                    String::from("-none-")
                } else {
                    String::from_utf8(list).unwrap_or_default()
                }
            }
            cli::AdminCommand::SetScope(name) => match &name {
                None => {
                    self.set_default_scope(b"", None, out);
                    String::from("OK - default scope is now <null>")
                }
                Some(bytes) => {
                    let Ok(name_str) = core::str::from_utf8(bytes) else {
                        return String::from(BAD_REGION_NAME);
                    };
                    let Some(region) = transport::Region::from_name(name_str) else {
                        return String::from(BAD_REGION_NAME);
                    };
                    self.set_default_scope(bytes, Some(region.key), out);
                    alloc::format!("OK - default scope is now {}", String::from_utf8_lossy(&region.name))
                }
            },
            // Unlike `region default`, the region must already be in the table
            cli::AdminCommand::SetHomeRegion(name) => {
                let (key, bare) = match &name {
                    None => (None, "*"),
                    Some(bytes) => {
                        let Ok(name_str) = core::str::from_utf8(bytes) else {
                            return String::from(BAD_REGION_NAME);
                        };
                        let Some(bare) = transport::normalize_region_name(name_str) else {
                            return String::from(BAD_REGION_NAME);
                        };
                        // Exact match like the other region verbs, where upstream matches a prefix
                        let Some(r) = self.cfg.regions.iter().find(|r| r.name == bare.as_bytes()) else {
                            return String::from(UNKNOWN_REGION);
                        };
                        (Some(r.key), bare)
                    }
                };
                let _ = self.apply_setting(NodeSetting::HomeRegion(key));
                out.push(Action::Deliver(Event::HomeRegionChanged(key)));
                alloc::format!("OK - home is now {bare}")
            }
            cli::AdminCommand::SetFemRxGain(on) => {
                if self.cfg.fem_rxgain.is_none() {
                    return String::from(cli::UNSUPPORTED);
                }
                self.cfg.fem_rxgain = Some(on);
                out.push(Action::Deliver(Event::FemRxGainChanged(on)));
                String::from(if on {
                    "OK - LoRa FEM RX gain on"
                } else {
                    "OK - LoRa FEM RX gain off"
                })
            }
            cli::AdminCommand::Ver if self.cfg.build_epoch == 0 => String::from(FIRMWARE_VERSION),
            cli::AdminCommand::Ver => {
                let (year, month, day, ..) = crate::civil::utc_fields_from_unix(i64::from(self.cfg.build_epoch));
                alloc::format!("{FIRMWARE_VERSION} (Build: {day}/{month}/{year})")
            }
            cli::AdminCommand::Board => match self.cfg.board_readback {
                Some(read) => String::from(read()),
                None => String::from(cli::UNSUPPORTED),
            },
            cli::AdminCommand::Identify => match self.cfg.identify_readback {
                Some(read) => String::from(read()),
                None => String::from(cli::UNSUPPORTED),
            },
            cli::AdminCommand::SetLat(lat) => self.set_advert_coord(Some(lat), None, out),
            cli::AdminCommand::SetLon(lon) => self.set_advert_coord(None, Some(lon), out),
            cli::AdminCommand::SetTelemetryMode { class, mode } => {
                let modes = self.cfg.telemetry_modes.with_mode(class, mode);
                self.apply_announced(NodeSetting::TelemetryModes(modes), out)
            }
            cli::AdminCommand::GpsSetLoc => match self.cfg.sensed_location {
                Some((lat, lon)) => self.set_advert_coord(Some(lat), Some(lon), out),
                None => String::from("Error: no GPS fix"),
            },
            cli::AdminCommand::GpsStatus => gnss_report(self.cfg.gnss_readback, format_gnss_status),
            cli::AdminCommand::GpsDiag => gnss_report(self.cfg.gnss_readback, format_gnss_diag),
            cli::AdminCommand::GpsFix => gnss_report(self.cfg.gnss_readback, format_gnss_fix),
            // Delegate hardware control commands to the board callback
            cli::AdminCommand::GnssHw(command) => match self.cfg.gnss_control {
                Some(control) => control(command),
                None => String::from(cli::UNSUPPORTED),
            },
            cli::AdminCommand::GpsFixStats => gnss_report(self.cfg.gnss_readback, format_gnss_fix_stats),
            #[cfg(feature = "repeater")]
            cli::AdminCommand::Qos(qos_cmd) => {
                let (reply, changed) = mesh_qos::cli::run(qos_cmd, &mut self.qos, now);
                if changed.mode {
                    out.push(Action::Deliver(Event::SettingChanged(NodeSetting::QosMode(
                        self.qos.mode(),
                    ))));
                }
                if changed.flags {
                    out.push(Action::Deliver(Event::SettingChanged(NodeSetting::QosFlags(
                        self.qos.flags(),
                    ))));
                }
                if changed.overrides {
                    out.push(Action::Deliver(Event::SettingChanged(NodeSetting::QosOverrides(
                        self.qos.overrides(),
                    ))));
                }
                if changed.any() {
                    out.push(Action::Deliver(Event::QosRadioChanged(self.qos.radio_config())));
                }
                reply
            }
            cli::AdminCommand::Unsupported => String::from(cli::UNSUPPORTED),
            cli::AdminCommand::Extension(line) => self.apply_filter_cli(&line, st, out),
            cli::AdminCommand::UnknownSetting => String::from(cli::UNKNOWN_SETTING),
            cli::AdminCommand::Unknown => String::from(cli::UNKNOWN_COMMAND),
        }
    }

    /// Deliver the power-off `event` where the board has a power-off path, and return the reply
    fn admin_power_off(&self, event: Event, sender_ts: u32, out: &mut Vec<Action<Event>>) -> String {
        if !self.cfg.power_off_served.is_some_and(|served| served()) {
            return String::from(cli::POWER_OFF_UNSUPPORTED);
        }
        out.push(Action::Deliver(event));
        // Stock firmware does not reply before power-off, so return an empty string on the local link
        if sender_ts == 0 {
            String::new()
        } else {
            String::from("OK")
        }
    }

    /// Request a reboot into BLE DFU where the board supports it, and return the reply.
    /// The driver resets once the reply has been sent.
    fn reboot_into_dfu(&self, phy: DfuPhy, out: &mut Vec<Action<Event>>) -> String {
        let (done, unsupported) = match phy {
            DfuPhy::OneM => (cli::START_OTA_OK, cli::START_OTA_UNSUPPORTED),
            DfuPhy::Coded => (cli::OTA_CODED_OK, cli::OTA_CODED_UNSUPPORTED),
        };
        String::from(match self.cfg.ota_dfu.map_or(Err(unsupported), |check| check(phy)) {
            Ok(()) => {
                out.push(Action::Deliver(Event::OtaDfu(phy)));
                done
            }
            Err(reply) => reply,
        })
    }

    /// Run a companion frame CLI line (`CMD_RUN_CLI_COMMAND`) through the node CLI at local trust (sender timestamp 0),
    /// emitting the reply as [`Event::CliReply`].
    /// An unrecognized line reports `handled: false` so the companion can try its platform layer first.
    pub(super) fn run_frame_cli(
        &mut self,
        line: &[u8],
        token: Option<u64>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) {
        let parsed = self.parse_admin(core::str::from_utf8(line).unwrap_or_default());
        let handled = !matches!(parsed, cli::AdminCommand::Unknown | cli::AdminCommand::UnknownSetting);
        let text = if handled {
            self.apply_admin_cli(parsed, 0, st, now, out).into_bytes()
        } else {
            Vec::new()
        };
        out.push(Action::Deliver(Event::CliReply { token, handled, text }));
    }

    /// `time <secs>` / `clock sync`: adopt `value` under the monotonic guard (`clock sync` advances
    /// one second past the message timestamp) and emit [`Event::ClockSet`] so the driver updates
    /// its wall clock. Rejected when the host manages the clock directly.
    fn admin_set_clock(&mut self, value: u32, sync: bool, out: &mut Vec<Action<Event>>) -> String {
        if !self.cfg.clock_settable {
            return String::from(CLOCK_HOST_MANAGED);
        }
        if value <= self.unix_time {
            return String::from("Error: clock cannot go backwards");
        }
        let adopted = if sync { value.saturating_add(1) } else { value };
        self.set_unix_time(adopted);
        out.push(Action::Deliver(Event::ClockSet(adopted)));
        let (year, month, day, hour, minute, _) = crate::civil::utc_fields_from_unix(i64::from(adopted));
        alloc::format!("OK - clock set: {hour:02}:{minute:02} - {day}/{month}/{year} UTC")
    }

    /// `region allowf`/`denyf`: upsert `name` into the table with the given `deny_flood` flag, updating an existing
    /// entry in place (stock retains denied regions in its map).
    /// Applied through [`NodeSetting::Regions`] so `transport_keys` derivation is consistent.
    /// Rejects a new name when the table is at capacity.
    fn set_region_flag(&mut self, name: &str, deny_flood: bool) -> Result<(), &'static str> {
        let region = transport::Region::from_name(name).ok_or(BAD_REGION_NAME)?;
        let known = self.cfg.regions.iter().position(|r| r.name == region.name);
        if known.is_none() && self.cfg.regions.len() >= crate::budget::REGIONS_CAP {
            return Err("Error: region table full");
        }
        // The apply replaces the table whole, so the edit takes it rather than a copy
        let mut regions = core::mem::take(&mut self.cfg.regions);
        match known.and_then(|i| regions.get_mut(i)) {
            Some(existing) => existing.deny_flood = deny_flood,
            None => regions.push(transport::Region { deny_flood, ..region }),
        }
        let _ = self.apply_setting(NodeSetting::Regions(regions));
        Ok(())
    }

    /// `region get <name>`: report the named region and whether it serves flood, `F` marking a
    /// served entry. A name the table does not hold reads back unknown.
    fn region_get(&self, name: &[u8]) -> String {
        let Ok(name) = core::str::from_utf8(name) else {
            return String::from(UNKNOWN_REGION);
        };
        let Some(bare) = transport::normalize_region_name(name) else {
            return String::from(UNKNOWN_REGION);
        };
        match self.cfg.regions.iter().find(|r| r.name == bare.as_bytes()) {
            Some(r) if r.deny_flood => String::from(bare),
            Some(_) => alloc::format!("{bare} F"),
            None => String::from(UNKNOWN_REGION),
        }
    }

    /// `region list allowed|denied`: the comma-separated names that serve flood (`denied` false) or that are held back
    /// (`denied` true), `-none-` when the filter matches nothing.
    /// Cut on a name boundary at the frame budget.
    fn region_list(&self, denied: bool) -> String {
        const BUDGET: usize = 160;
        let mut s = String::new();
        for r in self.cfg.regions.iter().filter(|r| r.deny_flood == denied) {
            let name = core::str::from_utf8(&r.name).unwrap_or("");
            if !s.is_empty() && s.len() + 1 + name.len() > BUDGET {
                break;
            }
            if !s.is_empty() {
                s.push(',');
            }
            s.push_str(name);
        }
        if s.is_empty() { String::from("-none-") } else { s }
    }

    /// Format the region table for `region` using upstream's `exportTo` text format, one line per region.
    /// The wildcard `*` is listed first, followed by each configured region indented by one space.
    /// `^` marks the home region and a trailing ` F` marks a region with flood forwarding enabled.
    /// Output is truncated to 159 bytes to match upstream's reply limit, which can omit the final newline.
    fn region_tree(&self) -> String {
        const BUDGET: usize = 159;
        fn push_line(s: &mut String, indent: &str, name: &str, home: bool, flood: bool) {
            s.push_str(indent);
            s.push_str(name);
            if home {
                s.push('^');
            }
            if flood {
                s.push_str(" F");
            }
            s.push('\n');
        }
        let regions = &self.cfg.regions;
        // A home key that is not in the table reads as unset, which is the wildcard
        let home = self.cfg.home_region.filter(|key| regions.iter().any(|r| r.key == *key));
        let mut s = String::new();
        push_line(
            &mut s,
            "",
            "*",
            home.is_none(),
            self.identity.forward.flood_max_unscoped > 0,
        );
        for r in regions {
            if s.len() >= BUDGET {
                break;
            }
            let name = core::str::from_utf8(&r.name).unwrap_or("");
            push_line(&mut s, " ", name, home == Some(r.key), !r.deny_flood);
        }
        let cut = (0..=BUDGET.min(s.len())).rev().find(|&at| s.is_char_boundary(at));
        s.truncate(cut.unwrap_or(0));
        s
    }

    /// [`Command::SetDefaultScope`]'s handler, shared with the admin CLI's `region default <name>`: set (or clear) the
    /// default flood scope, upserting the named region into the table first when `key` traces back to it, never
    /// touching an existing entry's serving flag.
    /// A `key` that does not derive from `name` (a private key under a label, or an empty name) still sets the scope
    /// raw, skipping the upsert since the name would mislabel it.
    pub(super) fn set_default_scope(&mut self, name: &[u8], key: Option<[u8; 16]>, out: &mut Vec<Action<Event>>) {
        if let Some(k) = key
            && let Ok(name_str) = core::str::from_utf8(name)
            && let Some(region) = transport::Region::from_name(name_str)
            && region.key == k
            && !self.cfg.regions.iter().any(|r| r.name == region.name)
            // A full table cannot retain the name: the scope still applies below, reading back
            // nameless like a private key, instead of the apply truncating the upsert away.
            && self.cfg.regions.len() < crate::budget::REGIONS_CAP
        {
            let mut regions = core::mem::take(&mut self.cfg.regions);
            regions.push(region);
            let _ = self.apply_setting(NodeSetting::Regions(regions));
            out.push(Action::Deliver(Event::RegionsChanged(self.cfg.regions.clone())));
        }
        self.cfg.origin_scope = key;
        out.push(Action::Deliver(Event::OriginScopeChanged(key)));
    }

    fn get_admin_value(&self, key: cli::GetKey) -> String {
        use cli::GetKey;
        match key {
            GetKey::Name => String::from_utf8_lossy(&self.identity.name).into_owned(),
            GetKey::PathHashMode => {
                alloc::format!("{}", u32::from(self.identity.path_hash_size().saturating_sub(1)))
            }
            GetKey::Role => String::from(self.identity.role.word()),
            GetKey::PublicKey => crate::hex::encode(&self.identity.public_key()),
            GetKey::FemRxGain => match self.cfg.fem_rxgain {
                Some(on) => String::from(if on { "on" } else { "off" }),
                None => String::from(cli::UNSUPPORTED),
            },
            GetKey::GuestPassword => {
                String::from_utf8_lossy(self.cfg.login.guest_password.as_deref().unwrap_or_default()).into_owned()
            }
            GetKey::RoPassword => {
                String::from_utf8_lossy(self.cfg.login.ro_password.as_deref().unwrap_or_default()).into_owned()
            }
            GetKey::Lbt => alloc::format!(
                "{} {} dBm",
                lbt_word(self.cfg.lbt_mode),
                i32::from(self.cfg.lbt_rssi_threshold)
            ),
            GetKey::IntThresh => match self.channel_readback() {
                None => String::from(cli::UNSUPPORTED),
                Some(readback) => match readback.noise_floor_dbm {
                    Some(floor) => alloc::format!("{}", i32::from(self.cfg.lbt_rssi_threshold) - i32::from(floor)),
                    None => String::from("Error: noise floor not measured"),
                },
            },
            GetKey::Cad => match self.channel_readback() {
                Some(readback) if readback.hardware_cad.is_some() => format_cad(&readback),
                _ => String::from(cli::UNSUPPORTED),
            },
            GetKey::Freq => fmt_mhz(self.cfg.radio_freq_khz),
            GetKey::Radio => {
                let (sf, bw_hz, cr) = self.radio_modulation();
                alloc::format!(
                    "{},{},{},{}",
                    fmt_mhz(self.cfg.radio_freq_khz),
                    fmt_khz(bw_hz),
                    u32::from(sf),
                    u32::from(cr)
                )
            }
            GetKey::TxPower => alloc::format!("{}", i32::from(self.cfg.tx_power_dbm)),
            GetKey::Lat => fmt_deg(self.cfg.advert_location.map_or(0, |(lat, _)| lat)),
            GetKey::Lon => fmt_deg(self.cfg.advert_location.map_or(0, |(_, lon)| lon)),
            // A byte outside the three policies still shares the stored coordinates, so it reads
            // as invalid rather than as `none`.
            GetKey::AdvertLocPolicy if matches!(self.cfg.advert_loc_policy, AdvertLocPolicy::Unknown(_)) => {
                String::from("Error: invalid policy")
            }
            // A key set but unnamed by the table (its entry evicted) reads back as
            // `<unnamed>`, still scoped but unspellable, like a scope keyed from a private region.
            // Matches the exact phrase returned by upstream's `region default`, which the companion app parses.
            GetKey::DefaultScope => {
                let name = match self.cfg.origin_scope {
                    None => String::from("<null>"),
                    Some(_) => self.default_scope_name().unwrap_or_else(|| String::from("<unnamed>")),
                };
                alloc::format!("default scope is {name}")
            }
            // A home key the table does not name has no function, so it reads as unset
            GetKey::HomeRegion => self.home_region_name().unwrap_or_else(|| String::from("*")),
            // Every parameter with a protocol default reads through the formatter the
            // `get config` diff shares.
            key => Self::format_param(&self.cfg, &self.identity.forward, key).unwrap_or_default(),
        }
    }

    /// Set one advertised coordinate (`set lat` / `set lon`) in 1e-6 degrees against the current
    /// other half, storing and announcing the pair.
    fn set_advert_coord(&mut self, lat: Option<i32>, lon: Option<i32>, out: &mut Vec<Action<Event>>) -> String {
        let (cur_lat, cur_lon) = self.cfg.advert_location.unwrap_or((0, 0));
        let coord = (lat.unwrap_or(cur_lat), lon.unwrap_or(cur_lon));
        self.apply_announced(NodeSetting::AdvertLocation(Some(coord)), out)
    }

    /// Apply an admin `set` and emit [`Event::SettingChanged`] so the driver persists or retunes.
    /// Invalid values are rejected without mutating state.
    fn apply_announced(&mut self, setting: NodeSetting, out: &mut Vec<Action<Event>>) -> String {
        match self.apply_setting(setting.duplicate()) {
            Ok(()) => {
                out.push(Action::Deliver(Event::SettingChanged(setting)));
                String::from("OK")
            }
            Err(_) => String::from(cli::INVALID_VALUE),
        }
    }

    /// `password <pw>` / `set guest.password <pw>` / `set ro.password <pw>`: replace one login password
    /// (an empty value admits a blank login) and emit [`Event::LoginPasswordsChanged`].
    /// A value equal to another password is rejected with the upstream error reply.
    /// The admin reply echoes the new password, matching upstream.
    fn set_login_password(
        &mut self,
        kind: login::PasswordKind,
        value: Vec<u8>,
        out: &mut Vec<Action<Event>>,
    ) -> String {
        if value.len() > login::MAX_PASSWORD_LEN {
            return alloc::format!("{}", cli::PasswordTooLong);
        }
        let mut passwords = self.cfg.login.passwords();
        if let Some(error) = passwords.conflict(kind, &value) {
            return String::from(error);
        }
        // An empty password admits a blank login
        let stored = Some(value);
        match kind {
            login::PasswordKind::Admin => passwords.admin = stored,
            login::PasswordKind::Guest => passwords.guest = stored,
            login::PasswordKind::ReadOnly => passwords.ro = stored,
        }
        self.cfg.login.set_passwords(passwords.clone());
        out.push(Action::Deliver(Event::LoginPasswordsChanged(alloc::boxed::Box::new(
            passwords,
        ))));
        let hold = if self.cfg.login_stored {
            ""
        } else {
            " (not stored on this build, holds until reboot)"
        };
        if kind == login::PasswordKind::Admin {
            alloc::format!(
                "password now: {}{hold}",
                String::from_utf8_lossy(self.cfg.login.admin_password.as_deref().unwrap_or_default())
            )
        } else {
            alloc::format!("OK{hold}")
        }
    }

    /// Format the `stats-*` text reports in upstream's JSON layout.
    /// Queue length, receive errors, and noise floor come from the radio readback (or 0 when unavailable).
    fn format_stats(&self, report: cli::StatsReport, st: &State, now: Instant) -> String {
        let stats = &st.stats;
        let radio = self.channel_readback().unwrap_or_default();
        match report {
            cli::StatsReport::Core => alloc::format!(
                "{{\"battery_mv\":{},\"uptime_secs\":{},\"errors\":{},\"queue_len\":{}}}",
                self.cfg.self_telemetry.as_ref().map_or(0, |t| u32::from(t.battery_mv)),
                stats.uptime_secs(now),
                u32::from(stats.err_flags | stats.boot_flags),
                u32::from(radio.tx_queue_len),
            ),
            cli::StatsReport::Packets => alloc::format!(
                "{{\"recv\":{},\"sent\":{},\"flood_tx\":{},\"direct_tx\":{},\"flood_rx\":{},\
                 \"direct_rx\":{},\"recv_errors\":{}}}",
                stats.n_recv,
                stats.n_sent,
                stats.sent_flood,
                stats.sent_direct,
                stats.recv_flood,
                stats.recv_direct,
                radio.recv_errors,
            ),
            cli::StatsReport::Radio => {
                let floor = i32::from(radio.noise_floor_dbm.unwrap_or(0));
                // Quarter-dB to two decimals, the sign kept on a magnitude under one
                let snr = stats.last_snr_q4;
                let sign = if snr < 0 { "-" } else { "" };
                let mag = u32::from(snr.unsigned_abs());
                alloc::format!(
                    "{{\"noise_floor\":{floor},\"last_rssi\":{},\"last_snr\":{sign}{}.{:02},\
                     \"tx_air_secs\":{},\"rx_air_secs\":{}}}",
                    i32::from(stats.last_rssi),
                    mag / 4,
                    (mag % 4) * 25,
                    stats.tx_airtime_us / 1_000_000,
                    stats.rx_airtime_us / 1_000_000,
                )
            }
        }
    }

    /// Apply a listen-before-talk setting and emit [`Event::LbtChanged`] for the radio loop,
    /// returning the valid range on out-of-range values.
    fn set_lbt(&mut self, mode: LbtMode, rssi_threshold: i16, out: &mut Vec<Action<Event>>) -> String {
        if self.apply_setting(NodeSetting::Lbt { mode, rssi_threshold }).is_err() {
            return alloc::format!("{}", cli::Invalid::new("rssi", cli::LBT_RSSI));
        }
        out.push(Action::Deliver(Event::LbtChanged { mode, rssi_threshold }));
        String::from("OK")
    }

    /// Channel observations of the radio loop, `None` where no driver installed a
    /// reader.
    pub(super) fn channel_readback(&self) -> Option<crate::ChannelReadback> {
        self.cfg.channel_readback.map(|read| read())
    }

    /// Format the direct-neighbour table for `neighbors`: `id:secs_ago:snr` lines (4-byte hex id,
    /// SNR in raw quarter-dB as every MeshCore firmware prints it), newest first, `-none-` when
    /// empty. Cut on a neighbour boundary at the frame budget.
    /// The upstream line format has no text for an unmeasured SNR, so it is printed as 0.
    fn format_neighbours(&self, st: &State) -> String {
        const BUDGET: usize = 134;
        let mut list: Vec<&Neighbour> = st.neighbours().iter().collect();
        sort_neighbours(&mut list, ORDER_NEWEST_FIRST);
        let mut s = String::new();
        for n in list {
            let secs_ago = self.unix_time.saturating_sub(n.heard_ts);
            let line = alloc::format!(
                "{}:{secs_ago}:{}",
                crate::hex::encode(&n.public_key[..4]),
                i32::from(n.snr_qdb.unwrap_or(0))
            );
            if !s.is_empty() && s.len() + 1 + line.len() > BUDGET {
                break;
            }
            if !s.is_empty() {
                s.push('\n');
            }
            s.push_str(&line);
        }
        if s.is_empty() { String::from("-none-") } else { s }
    }

    /// Format the ACL for `get acl`: an `ACL:` header then `perms pubkey` lines (2-hex perms, full
    /// pubkey hex), skipping the zero-permission (guest/cleared) entries, cut at the frame budget.
    fn format_acl(st: &State) -> String {
        const BUDGET: usize = 134;
        let mut s = String::from("ACL:");
        for entry in &st.acl {
            if entry.perms == 0 {
                continue;
            }
            let line = alloc::format!("\n{:02x} {}", u32::from(entry.perms), crate::hex::encode(&entry.pubkey));
            if s.len() + line.len() > BUDGET {
                break;
            }
            s.push_str(&line);
        }
        s
    }

    /// The `get config` roster: every parameter with a protocol default, named as its `set` word
    const CONFIG_PARAMS: &'static [(&'static str, cli::GetKey)] = &[
        #[cfg(feature = "repeater")]
        ("repeat", cli::GetKey::Repeat),
        #[cfg(feature = "repeater")]
        ("loop.detect", cli::GetKey::LoopDetect),
        ("flood.max.unscoped", cli::GetKey::FloodMaxUnscoped),
        ("flood.max.advert", cli::GetKey::FloodMaxAdvert),
        ("flood.max", cli::GetKey::FloodMax),
        #[cfg(feature = "repeater")]
        ("repeat.unrestricted.hops", cli::GetKey::RepeatUnrestrictedHops),
        #[cfg(feature = "repeater")]
        (
            "repeat.restrict.path.hash.size",
            cli::GetKey::RepeatRestrictPathHashSize,
        ),
        ("multi.acks", cli::GetKey::MultiAcks),
        ("manual.add", cli::GetKey::ManualAdd),
        ("owner.info", cli::GetKey::OwnerInfo),
        ("advert.interval", cli::GetKey::LocalAdvertInterval),
        ("flood.advert.interval", cli::GetKey::SelfAdvertInterval),
        ("advert.loc", cli::GetKey::AdvertLocPolicy),
        ("telemetry.base", cli::GetKey::TelemetryMode(TelemetryClass::Base)),
        ("telemetry.loc", cli::GetKey::TelemetryMode(TelemetryClass::Location)),
        ("telemetry.env", cli::GetKey::TelemetryMode(TelemetryClass::Environment)),
        ("clock.tower", cli::GetKey::ClockTower),
        ("clock.tower.interval", cli::GetKey::ClockTowerInterval),
        ("allow.read.only", cli::GetKey::AllowReadOnly),
        ("room.keepalive", cli::GetKey::KeepAliveInterval),
        ("key.import", cli::GetKey::KeyImport),
    ];

    /// One formatter per parameter with a protocol default, shared by `get <key>` and the `get config` diff, so a live
    /// readback and the default it is compared against are always spelled the same way.
    /// `None` for the identity and board-seeded keys, which have no protocol default.
    fn format_param(cfg: &Config, fwd: &routing::ForwardSettings, key: cli::GetKey) -> Option<String> {
        use cli::GetKey;
        let on_off = |b: bool| String::from(if b { "on" } else { "off" });
        Some(match key {
            #[cfg(feature = "repeater")]
            GetKey::Repeat => on_off(!cfg.forwarding_disabled),
            // Lowercase, the spelling `set loop.detect` accepts, so the readback replays
            #[cfg(feature = "repeater")]
            GetKey::LoopDetect => String::from(match fwd.loop_detect {
                routing::LoopDetect::Off => "off",
                routing::LoopDetect::Minimal => "minimal",
                routing::LoopDetect::Moderate => "moderate",
                routing::LoopDetect::Strict => "strict",
            }),
            GetKey::FloodMaxUnscoped => alloc::format!("{}", u32::from(fwd.flood_max_unscoped)),
            GetKey::FloodMaxAdvert => alloc::format!("{}", u32::from(fwd.flood_max_advert)),
            GetKey::FloodMax => alloc::format!("{}", u32::from(fwd.flood_max)),
            GetKey::AllowReadOnly => on_off(cfg.login.allow_read_only),
            GetKey::KeepAliveInterval => alloc::format!("{}", cfg.login.keep_alive_secs),
            GetKey::KeyImport => on_off(cfg.key_import),
            #[cfg(feature = "repeater")]
            GetKey::RepeatUnrestrictedHops => {
                alloc::format!("{}", u32::from(fwd.repeat_unrestricted_hops))
            }
            #[cfg(feature = "repeater")]
            GetKey::RepeatRestrictPathHashSize => {
                alloc::format!("{}", u32::from(fwd.repeat_restrict_path_hash_size))
            }
            GetKey::MultiAcks => alloc::format!("{}", u32::from(cfg.multi_acks)),
            GetKey::ManualAdd => on_off(cfg.autoadd.manual_add),
            GetKey::OwnerInfo => String::from_utf8_lossy(&cfg.owner_info).into_owned(),
            GetKey::LocalAdvertInterval => {
                alloc::format!("{}", cfg.local_advert_interval.map(|ms| ms / (60 * 1000)).unwrap_or(0))
            }
            GetKey::SelfAdvertInterval => alloc::format!(
                "{}",
                cfg.self_advert_interval.map(|ms| ms / (60 * 60 * 1000)).unwrap_or(0)
            ),
            GetKey::ClockTower => on_off(cfg.clock_tower),
            GetKey::ClockTowerInterval => alloc::format!("{}", cfg.clock_tower_interval_secs),
            GetKey::AdvertLocPolicy => String::from(match cfg.advert_loc_policy {
                AdvertLocPolicy::None => "none",
                AdvertLocPolicy::Share => "share",
                AdvertLocPolicy::Prefs => "prefs",
                AdvertLocPolicy::Unknown(_) => return None,
            }),
            GetKey::TelemetryMode(class) => String::from(match cfg.telemetry_modes.mode(class) {
                TelemetryMode::Deny => "never",
                TelemetryMode::AllowFlags => "device",
                TelemetryMode::AllowAll => "always",
            }),
            _ => return None,
        })
    }

    /// Every parameter whose live value differs from its protocol default, each as the exact CLI command that restores
    /// it, so the whole readback replays to reproduce this node.
    /// The default side is computed from a default [`Config`] and forward settings by the same formatter, so a default
    /// moved in code moves the comparison with it.
    pub(crate) fn config_diff_lines(&self) -> Vec<String> {
        let def_cfg = Config {
            forwarding_disabled: cfg!(feature = "client-repeat") && self.identity.role == Role::Chat,
            ..Config::default()
        };
        let def_fwd = routing::ForwardSettings::default();
        let mut lines = Vec::new();
        for &(name, key) in Self::CONFIG_PARAMS {
            let Some(cur) = Self::format_param(&self.cfg, &self.identity.forward, key) else {
                continue;
            };
            if Self::format_param(&def_cfg, &def_fwd, key).as_ref() != Some(&cur) {
                lines.push(alloc::format!("set {name} {cur}"));
            }
        }
        // The region table, origin scope and home region have no scalar default to diff, so each
        // entry is a deviation, written as the stock commands that restore it: `put` adds it as
        // served, and `denyf` then denies flooding for an entry that is known but not served.
        for region in &self.cfg.regions {
            let name = String::from_utf8_lossy(&region.name);
            lines.push(alloc::format!("region put {name}"));
            if region.deny_flood {
                lines.push(alloc::format!("region denyf {name}"));
            }
        }
        if let Some(name) = self.default_scope_name() {
            lines.push(alloc::format!("region default {name}"));
        }
        if let Some(name) = self.home_region_name() {
            lines.push(alloc::format!("region home {name}"));
        }
        self.filter.config_lines(&mut lines);
        #[cfg(feature = "repeater")]
        mesh_qos::cli::config_lines(&self.qos, &mut lines);
        lines
    }

    /// The origin default scope's region name, recovered by matching its key against the region
    /// table, or `None` when unscoped or the naming entry is gone.
    fn default_scope_name(&self) -> Option<String> {
        let key = self.cfg.origin_scope?;
        self.cfg
            .regions
            .iter()
            .find(|r| r.key == key)
            .map(|r| String::from_utf8_lossy(&r.name).into_owned())
    }

    /// The home region's name, recovered by matching its key against the region table, or `None`
    /// when unset or the naming entry is gone.
    fn home_region_name(&self) -> Option<String> {
        let key = self.cfg.home_region?;
        self.cfg
            .regions
            .iter()
            .find(|r| r.key == key)
            .map(|r| String::from_utf8_lossy(&r.name).into_owned())
    }

    /// The live LoRa modulation `(sf, bw_hz, cr)`, falling back to the network default preset on an
    /// interface with no modelled radio.
    fn radio_modulation(&self) -> (u8, u32, u8) {
        match self.cfg.radio {
            Some(crate::airtime::Modem::Lora(rc)) => (rc.sf, rc.bw_hz, rc.cr_denom),
            None => {
                let d = crate::airtime::RadioConfig::default();
                (d.sf, d.bw_hz, d.cr_denom)
            }
        }
    }

    /// `get config`: one restoring command per settable parameter whose live value differs from its default, so the
    /// reply replays to reproduce the node.
    /// Only the parameters with a protocol default participate, so identity and board-seeded reads (name, role, public
    /// key, path-hash mode, radio params, TX power, FEM gain) are out.
    /// A reply longer than one datagram stops on a line boundary and ends `... next:<n>`, resumed by `get config <n>`.
    fn get_config_diff(&self, start: usize) -> String {
        // One datagram's reply budget, leaving room for the paging marker after the cutoff
        const BUDGET: usize = 134;
        let lines = self.config_diff_lines();
        if lines.is_empty() {
            return String::from("All defaults");
        }
        if start >= lines.len() {
            return String::from("(no more)");
        }
        let mut s = String::new();
        let mut i = start;
        while i < lines.len() {
            let line = &lines[i];
            // Always emit the page's first line, so an oversized one still makes forward progress
            if i > start && s.len() + line.len() + 1 > BUDGET {
                break;
            }
            s.push_str(line);
            s.push('\n');
            i += 1;
        }
        if i < lines.len() {
            s.push_str(&alloc::format!("... next:{i}"));
        } else {
            s.pop(); // trailing newline
        }
        s
    }
}

/// Formats a carrier frequency in kHz as decimal MHz with three fractional digits
/// (`869525` -> `869.525`, or `0.000` when `None`).
fn fmt_mhz(freq_khz: Option<core::num::NonZeroU32>) -> String {
    let freq_khz = freq_khz.map_or(0, core::num::NonZeroU32::get);
    alloc::format!("{}.{:03}", freq_khz / 1000, freq_khz % 1000)
}

/// An integer Hz bandwidth as decimal kHz, three fractional digits (`62500` -> `62.500`)
fn fmt_khz(bw_hz: u32) -> String {
    alloc::format!("{}.{:03}", bw_hz / 1000, bw_hz % 1000)
}

/// A listen-before-talk mode as the word `set lbt` takes, so the readback replays
fn lbt_word(mode: LbtMode) -> &'static str {
    match mode {
        LbtMode::None => "none",
        LbtMode::Cad => "cad",
        LbtMode::Rssi => "rssi",
    }
}

/// `get cad`: the calibration and the busy-probe counts on one line,
/// `cad n/a` where the chip has no channel activity detection or its loop has published nothing yet.
/// The reply fits in one datagram with every counter at its maximum.
fn format_cad(readback: &crate::ChannelReadback) -> String {
    let Some(cad) = readback.cad else {
        return String::from("cad n/a");
    };
    alloc::format!(
        "offset {}{} window {}/{} busy rssi {} preamble {} cad {} recovered {} forced {}",
        u32::from(cad.offset),
        if cad.pinned { " pinned" } else { "" },
        u32::from(cad.hits),
        u32::from(cad.count),
        readback.rssi_busy,
        readback.preamble_busy,
        readback.cad_busy,
        readback.recoveries,
        readback.forced,
    )
}

/// One `gps` readback through `format`, unsupported while no receiver driver runs
#[inline(never)]
fn gnss_report(read: Option<crate::GnssReader>, format: fn(&crate::GnssReadback) -> String) -> String {
    match read.and_then(|read| read()) {
        Some(readback) => format(&readback),
        None => String::from(cli::UNSUPPORTED),
    }
}

const BAD_REGION_NAME: &str = "Error: bad region name";
const UNKNOWN_REGION: &str = "Error: unknown region";
const CLOCK_HOST_MANAGED: &str = "Error: clock is host-managed";
/// Refusal of a `clock sync` without a message timestamp
const CLOCK_NO_TIMESTAMP: &str = "Error: command has no timestamp, use time <unix seconds>";

/// Seconds in one unit rounded down, as upstream spells an age or a duration (`45s`, `12m`, `3h`)
struct Dur(u32);

impl core::fmt::Display for Dur {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (n, unit) = match self.0 {
            secs @ 0..60 => (secs, 's'),
            secs @ 60..3600 => (secs / 60, 'm'),
            secs => (secs / 3600, 'h'),
        };
        write!(f, "{n}{unit}")
    }
}

/// Milliseconds as a [`Dur`]
fn dur_ms(ms: u32) -> Dur {
    Dur(ms / 1000)
}

/// The acquisition mode as upstream's status line names it
struct GnssMode(Option<core::num::NonZeroU32>);

impl core::fmt::Display for GnssMode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(secs) => write!(f, "periodic ({secs}s)"),
            None => f.write_str("continuous"),
        }
    }
}

/// Bare `gps`: `on, <activity>, <N sats <age> ago|no fix>, <mode>`, or `off, <mode>` while the operator has the
/// receiver off.
/// A receiver without its supply is `off(hw)` behind a case switch, `waiting` between periodic acquisitions, otherwise
/// `inactive`.
fn format_gnss_status(status: &crate::GnssReadback) -> String {
    let mode = GnssMode(status.period_secs);
    if status.held_off {
        return alloc::format!("off, {mode}");
    }
    let activity = if status.enabled {
        "active"
    } else if status.hw_switch_off {
        "off(hw)"
    } else if status.period_secs.is_some() {
        "waiting"
    } else {
        "inactive"
    };
    match status.fix_age_ms {
        Some(ms) => alloc::format!(
            "on, {activity}, {} sats {} ago, {mode}",
            u32::from(status.fix_sats),
            dur_ms(ms)
        ),
        None => alloc::format!("on, {activity}, no fix, {mode}"),
    }
}

/// `gps fix`: `Fix (N sat): <lat>, <lon>` while the receiver reports it, `Fix <age> ago (N sat), acq <t>: <lat>, <lon>`
/// for the last one, or `No fix, acq <t>`, where `acq` is how long the running receiver has been acquiring.
fn format_gnss_fix(fix: &crate::GnssReadback) -> String {
    let acq = fix
        .acq_age_ms
        .map_or_else(String::new, |ms| alloc::format!(", acq {}", dur_ms(ms)));
    let Some((lat, lon)) = fix.last_fix else {
        return alloc::format!("No fix{acq}");
    };
    let (lat, lon) = (fmt_deg(lat), fmt_deg(lon));
    if fix.fix {
        alloc::format!("Fix ({} sat): {lat}, {lon}", u32::from(fix.fix_sats))
    } else {
        alloc::format!(
            "Fix {} ago ({} sat){acq}: {lat}, {lon}",
            dur_ms(fix.fix_age_ms.unwrap_or(0)),
            u32::from(fix.fix_sats)
        )
    }
}

/// `gps fix_stats`: `ttf:<last>/<max> ok:<n> miss:<n>`, the last and slowest time from a start to
/// its first fix, then the run of starts that reached one or stopped without.
fn format_gnss_fix_stats(stats: &crate::GnssReadback) -> String {
    struct Ttf(Option<u32>);
    impl core::fmt::Display for Ttf {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self.0 {
                Some(ms) => core::fmt::Display::fmt(&Dur(ms.saturating_add(500) / 1000), f),
                None => f.write_str("-"),
            }
        }
    }
    alloc::format!(
        "ttf:{}/{} ok:{} miss:{}",
        Ttf(stats.ttff_last_ms),
        Ttf(stats.ttff_max_ms),
        stats.fixes_in_row,
        stats.misses_in_row,
    )
}

/// Formats the meshcore-rs `gps diag` reply for diagnosing missing fixes.
/// Fields cover power, time since the last valid sentence, link rate and receiver model, verified and failed sentence
/// counts, satellite use and visibility, HDOP, acquisition progress, the last time to first fix, and stored assistance.
/// The output fits in one datagram even when every field has its maximum width.
fn format_gnss_diag(diag: &crate::GnssReadback) -> String {
    use core::fmt::Write;
    let mut line = String::from("pwr:");
    line.push_str(if diag.enabled { "on" } else { "off" });
    let _ = match diag.nmea_age_ms {
        Some(ms) => write!(line, " heard:{}", dur_ms(ms)),
        None => write!(line, " heard:never"),
    };
    if let Some(baud) = diag.baud {
        let _ = write!(line, " {baud}bd");
    }
    if !diag.model.as_str().is_empty() {
        let _ = write!(line, " {}", diag.model.as_str());
    }
    let _ = write!(
        line,
        " rx:{}B nmea:{} bad:{} fix:{} sat:{}/{}",
        diag.uart_bytes,
        diag.nmea_ok,
        diag.nmea_bad,
        match diag.fix_kind {
            3.. => "3D",
            2 => "2D",
            _ => "none",
        },
        u32::from(diag.satellites),
        u32::from(diag.sats_visible),
    );
    if let Some(hdop) = diag.hdop_e2 {
        let _ = write!(line, " hdop:{}.{}", u32::from(hdop / 100), u32::from(hdop % 100 / 10));
    }
    if let Some(ms) = diag.acq_age_ms {
        let _ = write!(line, " acq:{}", dur_ms(ms));
    }
    if let Some(ms) = diag.ttff_last_ms {
        let _ = write!(line, " ttff:{}", Dur(ms.saturating_add(500) / 1000));
    }
    if let Some(svs) = diag.nav_svs {
        let _ = write!(line, " eph:{}", u32::from(svs));
    }
    line
}

/// Signed 1e-6 degrees as decimal degrees, six fractional digits (`51500000` -> `51.500000`)
fn fmt_deg(micro: i32) -> String {
    let sign = if micro < 0 { "-" } else { "" };
    let mag = micro.unsigned_abs();
    alloc::format!("{sign}{}.{:06}", mag / 1_000_000, mag % 1_000_000)
}

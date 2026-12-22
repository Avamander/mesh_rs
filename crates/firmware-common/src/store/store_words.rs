//! Shared storage messages for the console, status row, format prompt and warning banner.
//! Keep descriptions consistent across these views.

use alloc::format;
use alloc::string::String;

use crate::flash_store::{ChipContents, MountState, Quarantine};

/// Format the flash chip ID as space-separated hexadecimal bytes
#[must_use]
pub fn jedec_hex(jedec: [u8; 3]) -> String {
    format!(
        "{:02X} {:02X} {:02X}",
        u32::from(jedec[0]),
        u32::from(jedec[1]),
        u32::from(jedec[2])
    )
}

/// Describe the storage state for the console’s `storage` command
#[must_use]
pub fn mount_line(state: MountState) -> String {
    match state {
        MountState::Mounted => String::from("ready"),
        MountState::NeedsFormat(ChipContents::Blank) => String::from("not formatted, format needed before use"),
        MountState::NeedsFormat(ChipContents::StockLfs1) => {
            String::from("stock MeshCore data, format needed before use")
        }
        MountState::NeedsFormat(ChipContents::Unknown) => String::from("unrecognised data, format needed before use"),
        MountState::NeedsFormat(ChipContents::FormatFailed) => String::from("format failed, can't save data"),
        MountState::Quarantined(Quarantine::UnknownChip { jedec }) => {
            format!("unsupported flash chip {}, can't save data", jedec_hex(jedec))
        }
        MountState::Quarantined(reason) => format!("unavailable: {}", issue(reason)),
    }
}

/// A backup's time as a UTC date and time, since the last one may be days old
#[must_use]
pub fn backup_time(unix: u32) -> String {
    let (year, month, day, hour, minute, _) = mesh_core::civil::utc_fields_from_unix(i64::from(unix));
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} UTC")
}

/// When the last backup was taken, or `never`
#[must_use]
pub fn backup_when(last_backup_unix: Option<u32>) -> String {
    match last_backup_unix {
        Some(unix) => backup_time(unix),
        None => String::from("never"),
    }
}

/// Explain why storage is unavailable
fn issue(reason: Quarantine) -> &'static str {
    match reason {
        Quarantine::LayoutMismatch { .. } => "the storage layout is incompatible with this firmware",
        Quarantine::FutureBuild { .. } => "the saved data requires newer firmware",
        Quarantine::Corrupt => "the storage layout is corrupt",
        Quarantine::UnknownChip { .. } => "the flash chip is not recognised",
    }
}

/// Compact status-page lines and warning banner for a store that is not saving.
/// Every line fits within 24 columns so small status displays do not wrap or scroll.
#[derive(Clone, Copy)]
pub struct PanelWords {
    pub rows: &'static [&'static str],
    /// Empty when storage is mounted and no warning banner is shown
    pub banner: &'static str,
}

/// Confirmation instructions shared by states that can be resolved by formatting
pub const FORMAT_ROWS: [&str; 2] = ["Hold button or use CLI", "to format storage"];

/// [`FORMAT_ROWS`] as one row, for a scrolling display with fewer rows than the storage page
pub const FORMAT_LINE: &str = "Hold button or use CLI to format storage";

/// Title and detail of the status-panel message during a format, up to 21 columns
pub const FORMATTING: [&str; 2] = ["Formatting", "Restarts when done"];

/// Title and detail of the status-panel message after a failed format, up to 21 columns
pub const FORMAT_FAILED: [&str; 2] = ["Format failed", "Flash erase failed"];

/// Status-page lines and warning banner for `state`, or `None` when flash did not respond
#[must_use]
pub fn panel_words(state: Option<MountState>) -> PanelWords {
    match state {
        Some(MountState::Mounted) => PanelWords {
            rows: &["Ready"],
            banner: "",
        },
        Some(MountState::NeedsFormat(ChipContents::Blank)) => PanelWords {
            rows: &["Not formatted", FORMAT_ROWS[0], FORMAT_ROWS[1]],
            banner: "Storage not formatted",
        },
        Some(MountState::NeedsFormat(ChipContents::StockLfs1)) => PanelWords {
            rows: &[
                "Stock MeshCore data",
                "Needs formatting",
                "Data will be deleted",
                FORMAT_ROWS[0],
                FORMAT_ROWS[1],
            ],
            banner: "Storage not formatted",
        },
        Some(MountState::NeedsFormat(ChipContents::Unknown)) => PanelWords {
            rows: &[
                "Unrecognised data",
                "Needs formatting",
                "Data will be deleted",
                FORMAT_ROWS[0],
                FORMAT_ROWS[1],
            ],
            banner: "Storage not formatted",
        },
        Some(MountState::NeedsFormat(ChipContents::FormatFailed)) => PanelWords {
            rows: &["Format failed", "Can't save data", FORMAT_ROWS[0], FORMAT_ROWS[1]],
            banner: "Storage format failed",
        },
        Some(MountState::Quarantined(Quarantine::LayoutMismatch { .. })) => PanelWords {
            rows: &[
                "Layout incompatible",
                "with this firmware",
                "Needs formatting",
                FORMAT_ROWS[0],
                FORMAT_ROWS[1],
            ],
            banner: "Storage layout needs formatting",
        },
        Some(MountState::Quarantined(Quarantine::FutureBuild { .. })) => PanelWords {
            rows: &[
                "Data from newer firmware",
                "Needs formatting",
                FORMAT_ROWS[0],
                FORMAT_ROWS[1],
            ],
            banner: "Newer data needs formatting",
        },
        Some(MountState::Quarantined(Quarantine::Corrupt)) => PanelWords {
            rows: &[
                "Storage layout corrupt",
                "Needs formatting",
                FORMAT_ROWS[0],
                FORMAT_ROWS[1],
            ],
            banner: "Corrupt data needs formatting",
        },
        // Never offered a format: the part's capacity and timing are unknown
        Some(MountState::Quarantined(Quarantine::UnknownChip { .. })) => PanelWords {
            rows: &["Unsupported flash chip", "Can't write"],
            banner: "Unsupported flash chip",
        },
        None => PanelWords {
            rows: &["Flash did not respond", "Can't write"],
            banner: "Flash unavailable; can't write",
        },
    }
}

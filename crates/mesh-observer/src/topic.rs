//! Topic templates and their placeholders

use core::fmt::{self, Write};

/// Default topic template of MeshCore observers
pub const DEFAULT_TEMPLATE: &str = "meshcore/{iata}/{device}/{type}";

/// Whether `value` is valid as one topic level: not empty, and without `/`, NUL or the MQTT wildcards `+` and `#`
#[must_use]
pub fn is_topic_level(value: &[u8]) -> bool {
    !value.is_empty() && !value.iter().any(|b| matches!(b, b'/' | b'+' | b'#' | 0))
}

/// Message type, which sets the `{type}` segment of the topic
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// State of the observer
    Status,
    /// One received or transmitted frame
    Packets,
    /// Repeaters received at zero hops
    Neighbors,
    /// Signed statement of the account that owns the observer, retained
    Owner,
    /// Signed poll result for one repeater
    Telemetry,
    /// Signed list of the repeaters that the observer polls
    Polling,
    /// Signed binding of the polling key to the observer, retained
    PollKey,
    /// Signed firmware version of one polled repeater
    FirmwareInfo,
}

impl MessageType {
    /// Value of the `{type}` placeholder
    #[must_use]
    pub fn suffix(self) -> &'static str {
        match self {
            MessageType::Status => "status",
            MessageType::Packets => "packets",
            MessageType::Neighbors => "neighbors",
            MessageType::Owner => "owner",
            MessageType::Telemetry => "telemetry",
            MessageType::Polling => "polling",
            MessageType::PollKey => "pollkey",
            MessageType::FirmwareInfo => "fwinfo",
        }
    }
}

/// Values of the template placeholders
pub struct TopicVars<'a> {
    /// Location code set by the operator, usually an IATA airport code
    pub iata: &'a str,
    /// Public key of the observer, written as uppercase hex
    pub device_key: &'a [u8],
    /// Token for brokers that authorise by topic, empty for other brokers
    pub token: &'a str,
}

/// Write the topic of a `ty` message from `template`.
///
/// `{iata}`, `{device}`, `{type}` and `{token}` are substituted, and any other `{` is written literally.
///
/// # Errors
/// Returns the error of the sink.
pub fn write_topic<W: Write>(w: &mut W, template: &str, vars: &TopicVars<'_>, ty: MessageType) -> fmt::Result {
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        w.write_str(&rest[..open])?;
        rest = &rest[open..];
        let matched = if let Some(tail) = rest.strip_prefix("{iata}") {
            w.write_str(vars.iata)?;
            tail
        } else if let Some(tail) = rest.strip_prefix("{device}") {
            for &b in vars.device_key {
                write!(w, "{b:02X}")?;
            }
            tail
        } else if let Some(tail) = rest.strip_prefix("{type}") {
            w.write_str(ty.suffix())?;
            tail
        } else if let Some(tail) = rest.strip_prefix("{token}") {
            w.write_str(vars.token)?;
            tail
        } else {
            // Not a placeholder, so write the brace and continue after it
            w.write_char('{')?;
            &rest[1..]
        };
        rest = matched;
    }
    w.write_str(rest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    extern crate alloc;

    fn topic(template: &str, ty: MessageType) -> String {
        let mut out = String::new();
        write_topic(
            &mut out,
            template,
            &TopicVars {
                iata: "TLL",
                device_key: &[0xab, 0xcd],
                token: "tok",
            },
            ty,
        )
        .unwrap();
        out
    }

    /// Placeholders are expanded wherever they occur, and unknown or unclosed braces are literal text
    #[test]
    fn placeholders_expand() {
        let cases = [
            (DEFAULT_TEMPLATE, "meshcore/TLL/ABCD/packets"),
            ("{token}/{device}", "tok/ABCD"),
            ("a/{type}/b/{type}", "a/packets/b/packets"),
            ("{unknown}/x", "{unknown}/x"),
            ("no/placeholders", "no/placeholders"),
            ("{", "{"),
            ("{iata", "{iata"),
            ("{}{iata}", "{}TLL"),
            ("", ""),
        ];
        for (template, want) in cases {
            assert_eq!(topic(template, MessageType::Packets), want, "{template}");
        }
    }
}

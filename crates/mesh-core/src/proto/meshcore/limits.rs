//! Text-length budgets for originated DM and group-text frames.
//!
//! A direct text exceeding its budget is rejected with a command error rather than a delivery
//! event, whereas a group text exceeding its budget is truncated to fit.

use super::dm::BLOCK_LEN;

/// Maximum text body length originated by a node: ten cipher blocks, shared with a group's
/// `"name: "` prefix or a direct message's attempt trailer.
pub const MAX_TEXT_LEN: usize = 10 * BLOCK_LEN;

/// Bytes inserted by the group `"name: text"` format around the name: the `": "` delimiter (see
/// [`super::group::fold_name`]).
const NAME_FOLD_SEP: usize = 2;

/// Maximum text bytes in a direct message sent with an attempt of 3 or less.
/// Attempts above 3 append `[0x00, attempt]` after the text, reducing the text budget by two bytes.
#[must_use]
pub const fn max_dm_text_len() -> usize {
    MAX_TEXT_LEN
}

/// Maximum message bytes in a group text whose sender name is `name_len` bytes.
/// The inner folds `"name: text"` into one [`MAX_TEXT_LEN`] budget, so a longer name leaves less room for the
/// message. Saturates to 0 when the name alone exhausts the budget.
#[must_use]
pub const fn max_group_text_len(name_len: usize) -> usize {
    MAX_TEXT_LEN.saturating_sub(NAME_FOLD_SEP + name_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::meshcore::dm::encrypt_then_mac;
    use crate::proto::meshcore::group::fold_name;
    use crate::proto::meshcore::header::MAX_PAYLOAD;
    use alloc::vec;

    /// TXT_MSG inner header preceding the text: `timestamp(4) || control(1)`
    const TXT_INNER_HDR: usize = 5;

    // Seal an inner of `text_len` message bytes and report the DM payload length (dest + src
    // precede the sealed inner).
    // The group path MACs over the channel PSK but seals to the same
    // length for the same inner.
    fn dm_payload_len(text_len: usize) -> usize {
        let mut inner = vec![0u8; TXT_INNER_HDR];
        inner.extend(vec![b'a'; text_len]);
        2 + encrypt_then_mac(&[7u8; 32], &inner).unwrap().len()
    }

    fn group_payload_len(name_len: usize, text_len: usize) -> usize {
        let folded = fold_name(&vec![b'n'; name_len], &vec![b'x'; text_len]);
        let mut inner = vec![0u8; TXT_INNER_HDR];
        inner.extend_from_slice(&folded);
        1 + encrypt_then_mac(&[9u8; 32], &inner).unwrap().len()
    }

    // The DM budget fits MAX_PAYLOAD
    #[test]
    fn dm_budget_fits_payload() {
        assert!(
            dm_payload_len(max_dm_text_len()) <= MAX_PAYLOAD,
            "the max text must fit"
        );
    }

    // The group budget fits MAX_PAYLOAD whatever the folded sender name
    #[test]
    fn group_budget_fits_payload() {
        for name_len in [0usize, 1, 8, 20] {
            let max = max_group_text_len(name_len);
            assert!(
                group_payload_len(name_len, max) <= MAX_PAYLOAD,
                "the max text must fit for name_len {name_len}"
            );
        }
    }
}

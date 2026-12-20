use lr11xx::update::{Chip, chunks, select};

#[test]
fn select_offers_only_newer_v1_images() {
    let cases: &[(Chip, u16, &[u16], Option<u16>)] = &[
        // Factory image on each chip takes the newest V1 image
        (Chip::Lr1110, 0x0303, &[0x0307, 0x0308, 0x0401], Some(0x0401)),
        (Chip::Lr1120, 0x0101, &[0x0102, 0x0201], Some(0x0201)),
        (Chip::Lr1121, 0x0101, &[0x0102, 0x0103], Some(0x0103)),
        // V2 images are never selected, however new
        (Chip::Lr1110, 0x0307, &[0x0401, 0x0402, 0x0403], Some(0x0401)),
        (Chip::Lr1120, 0x0102, &[0x0202, 0x0203], None),
        (Chip::Lr1121, 0x0103, &[0x0104, 0x0105], None),
        // Installed or newer running images take nothing
        (Chip::Lr1110, 0x0401, &[0x0401], None),
        (Chip::Lr1110, 0x0403, &[0x0401], None),
        // Images listed for another chip
        (Chip::Lr1110, 0x0303, &[0x0103, 0x0201], None),
        (Chip::Lr1121, 0x0101, &[0x0401], None),
        (Chip::Lr1110, 0x0303, &[], None),
    ];
    for &(chip, running, offered, expected) in cases {
        assert_eq!(
            select(chip, running, offered.iter().copied()),
            expected,
            "{chip:?} running {running:#06x} offered {offered:x?}"
        );
    }
    assert!(!Chip::Lr1110.accepts(0x1001, 0x0401), "bootloader V2 is never a target");
    assert_eq!(Chip::from_bootloader(0x1001), Some(Chip::Lr1110));
}

#[test]
fn chunks_cover_the_lr1121_image() {
    let len = 66_592;
    let all: Vec<_> = chunks(len).collect();
    assert_eq!(all.len(), 261);
    assert_eq!(all[0], (0, 256));
    assert_eq!(*all.last().unwrap(), (66_560, 32));
    assert!(all.windows(2).all(|w| w[0].0 + w[0].1 as u32 == w[1].0));
}

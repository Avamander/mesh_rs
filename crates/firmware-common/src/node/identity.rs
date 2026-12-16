//! Node identity: the key record persisted in flash, a 32-byte seed drawn from hardware entropy on
//! first boot or the 64-byte expanded key a connected app imported later.

use alloc::vec::Vec;

use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};
use embedded_storage_async::nor_flash::{NorFlash as AsyncNorFlash, ReadNorFlash as AsyncReadNorFlash};
use mesh_core::proto::meshcore::identity::{ExpandedKey, Identity, SigningKey};

use crate::BoardConfig;
use crate::flash_window::Blocking;
use crate::identity_key::StoredKey;

const MAGIC: [u8; 4] = *b"MCID";
/// The record holds the 32-byte seed the key expands from
const VERSION_SEED: u8 = 1;
/// The record holds the 64-byte expanded key itself, which no seed produces
const VERSION_EXPANDED: u8 = 2;
/// A record's length on flash: magic(4) | version(1) | key | sha256 head(4), padded to the 4-byte
/// write granularity.
const fn record_len(key_len: usize) -> usize {
    (5 + key_len + 4).next_multiple_of(4)
}
/// The longest record, which every read takes so one read settles either version
const RECORD_LEN: usize = record_len(64);

/// The record version that stores `key`
fn version(key: &StoredKey) -> u8 {
    match key {
        StoredKey::Seed(_) => VERSION_SEED,
        StoredKey::Expanded(_) => VERSION_EXPANDED,
    }
}

/// Flash-stored identity record state.
/// `Corrupt` is distinct from `Absent` so a damaged-but-present key is not overwritten, which would permanently
/// replace the node.
#[derive(Debug)]
pub enum Stored {
    /// A valid identity and derived jitter seed
    Valid(Identity, u64),
    /// Blank page or unowned record (genuine first boot)
    Absent,
    /// A meshcore-rs record that is damaged or from an unknown version
    Corrupt,
}

/// Reads the persisted identity
pub fn read_persisted<F: ReadNorFlash>(flash: &mut F, flash_offset: u32, cfg: &BoardConfig) -> Stored {
    embassy_futures::block_on(read_persisted_async(&mut Blocking::new(flash), flash_offset, cfg))
}

/// Derives and persists a fresh identity from entropy `seed`.
/// Returns the identity, jitter seed, and a boolean indicating if the write succeeded.
pub fn persist<F: NorFlash + ReadNorFlash>(
    flash: &mut F,
    flash_offset: u32,
    sector_size: u32,
    cfg: &BoardConfig,
    seed: [u8; 32],
) -> (Identity, u64, bool) {
    embassy_futures::block_on(persist_async(
        &mut Blocking::new(flash),
        flash_offset,
        sector_size,
        cfg,
        seed,
    ))
}

/// Derives a throwaway identity from `seed` without persisting it
pub fn derive_ephemeral(cfg: &BoardConfig, seed: [u8; 32]) -> (Identity, u64) {
    let (identity, seed) = make_identity(cfg, &seed);
    (identity, jitter_seed(&seed))
}

/// Derives a separate transmission jitter seed from the key material the identity came from
fn jitter_seed(key: &[u8]) -> u64 {
    let digest = mesh_core::crypto::sha256(&[key, b"tx-jitter"]);
    // The 64-bit seed comes straight from the digest's leading bytes
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

/// The identity an imported record holds, or `None` where the key fails the import's own checks
/// and so cannot be the one that was written.
fn from_expanded(cfg: &BoardConfig, expanded: &[u8; 64]) -> Option<Identity> {
    Identity::from_key(
        SigningKey::from_expanded(&ExpandedKey(*expanded))?,
        cfg.role,
        Vec::from(cfg.node_name.as_bytes()),
        cfg.path_hash_size.as_u8(),
    )
    .ok()
}

/// Derives the node identity, rehashing the seed until the public key avoids the reserved bytes
/// 0x00 and 0xFF.
fn make_identity(cfg: &BoardConfig, seed: &[u8; 32]) -> (Identity, [u8; 32]) {
    let mut seed = *seed;
    loop {
        match Identity::from_seed(
            &seed,
            cfg.role,
            Vec::from(cfg.node_name.as_bytes()),
            cfg.path_hash_size.as_u8(),
        ) {
            Ok(id) if matches!(id.public_key()[0], 0x00 | 0xFF) => {
                seed = mesh_core::crypto::sha256(&[&seed]);
            }
            // Name is a placeholder.
            // The board replaces it with a persisted or serial-derived name before use.
            Ok(id) => return (id, seed),
            // `PathHashSize` makes an out-of-range width unrepresentable, so this guards a widening
            Err(_) => panic!("node config path_hash_size is not a representable width"),
        }
    }
}

/// Board's advertised name: `base` + 4-hex suffix (e.g. `mesh-rs-t-deck-12be`)
#[must_use]
pub fn suffixed_name(base: &str, rng: [u8; 2]) -> alloc::vec::Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut name = Vec::from(base.as_bytes());
    name.extend_from_slice(&[
        b'-',
        HEX[(rng[0] >> 4) as usize],
        HEX[(rng[0] & 0x0F) as usize],
        HEX[(rng[1] >> 4) as usize],
        HEX[(rng[1] & 0x0F) as usize],
    ]);
    name
}

/// Stable device name from a hashed hardware serial, for boards without a settings store
#[must_use]
pub fn serial_name(base: &str, serial: &[u8]) -> alloc::vec::Vec<u8> {
    suffixed_name(base, serial_suffix(serial))
}

/// The name suffix [`serial_name`] draws from a hardware serial, for a store's first-boot name
#[must_use]
pub fn serial_suffix(serial: &[u8]) -> [u8; 2] {
    let digest = mesh_core::crypto::sha256(&[serial]);
    [digest[0], digest[1]]
}

/// The page contents as read, before any validation
enum Record {
    Valid(StoredKey),
    Absent,
    Corrupt,
}

pub struct NodeIdentity {
    pub identity: Identity,
    pub jitter_seed: u64,
    pub is_newly_provisioned: bool,
    pub is_corrupt: bool,
}

/// Reads the persisted identity asynchronously
pub async fn read_persisted_async<F: AsyncReadNorFlash>(flash: &mut F, flash_offset: u32, cfg: &BoardConfig) -> Stored {
    match read_record_async(flash, flash_offset).await {
        Record::Valid(StoredKey::Seed(seed)) => Stored::Valid(make_identity(cfg, &seed).0, jitter_seed(&seed)),
        Record::Valid(StoredKey::Expanded(expanded)) => match from_expanded(cfg, &expanded) {
            Some(identity) => Stored::Valid(identity, jitter_seed(&expanded)),
            None => Stored::Corrupt,
        },
        Record::Absent => Stored::Absent,
        Record::Corrupt => Stored::Corrupt,
    }
}

/// Derives and persists a fresh identity from entropy `seed` asynchronously.
/// Returns the identity, jitter seed, and a boolean indicating if the write succeeded.
pub async fn persist_async<F: AsyncNorFlash + AsyncReadNorFlash>(
    flash: &mut F,
    flash_offset: u32,
    sector_size: u32,
    cfg: &BoardConfig,
    seed: [u8; 32],
) -> (Identity, u64, bool) {
    let (identity, seed) = make_identity(cfg, &seed);
    let written = write_key_async(flash, flash_offset, sector_size, &StoredKey::Seed(seed)).await;
    (identity, jitter_seed(&seed), written)
}

async fn read_record_async<F: AsyncReadNorFlash>(flash: &mut F, offset: u32) -> Record {
    let mut buf = [0u8; RECORD_LEN];
    if flash.read(offset, &mut buf).await.is_err() {
        return Record::Corrupt;
    }
    if buf[..4] != MAGIC {
        return Record::Absent;
    }
    let key_len = match buf[4] {
        VERSION_SEED => 32,
        VERSION_EXPANDED => 64,
        _ => return Record::Corrupt,
    };
    let key = &buf[5..5 + key_len];
    if mesh_core::crypto::sha256(&[key])[..4] != buf[5 + key_len..9 + key_len] {
        return Record::Corrupt;
    }
    match StoredKey::from_bytes(key) {
        Some(key) => Record::Valid(key),
        None => Record::Corrupt,
    }
}

/// Key stored in a valid record, or `None` for a blank, foreign or damaged page
pub async fn read_key_async<F: AsyncReadNorFlash>(flash: &mut F, offset: u32) -> Option<StoredKey> {
    match read_record_async(flash, offset).await {
        Record::Valid(key) => Some(key),
        Record::Absent | Record::Corrupt => None,
    }
}

/// Erases `sector_size` bytes at `offset` and writes `key` as the record, answering whether the
/// read-back matches.
pub async fn write_key_async<F: AsyncNorFlash + AsyncReadNorFlash>(
    flash: &mut F,
    offset: u32,
    sector_size: u32,
    key: &StoredKey,
) -> bool {
    let bytes = key.as_bytes();
    let len = record_len(bytes.len());
    let mut buf = [0u8; RECORD_LEN];
    buf[..4].copy_from_slice(&MAGIC);
    buf[4] = version(key);
    buf[5..5 + bytes.len()].copy_from_slice(bytes);
    buf[5 + bytes.len()..9 + bytes.len()].copy_from_slice(&mesh_core::crypto::sha256(&[bytes])[..4]);
    let record = &buf[..len];
    if flash.erase(offset, offset + sector_size).await.is_err() || flash.write(offset, record).await.is_err() {
        return false;
    }
    // A write-protected page reports success and keeps its bits, so only the read-back counts
    let mut check = [0u8; RECORD_LEN];
    flash.read(offset, &mut check[..len]).await.is_ok() && check[..len] == *record
}

/// Reads identity from flash asynchronously, deriving a new one, or a throwaway one if corrupt
pub async fn load_or_provision_async<F, Fut>(
    flash: &mut F,
    offset: u32,
    sector_size: u32,
    cfg: &BoardConfig,
    gather_seed: Fut,
) -> NodeIdentity
where
    F: AsyncReadNorFlash + AsyncNorFlash,
    Fut: core::future::Future<Output = [u8; 32]>,
{
    let stored = read_persisted_async(flash, offset, cfg).await;
    match stored {
        Stored::Valid(identity, jitter) => {
            defmt::info!("identity loaded from flash");
            NodeIdentity {
                identity,
                jitter_seed: jitter,
                is_newly_provisioned: false,
                is_corrupt: false,
            }
        }
        Stored::Absent => {
            defmt::info!("generating a new identity");
            let seed = gather_seed.await;
            let (identity, jitter, written) = persist_async(flash, offset, sector_size, cfg, seed).await;
            if written {
                defmt::info!("identity generated and stored");
            } else {
                defmt::warn!("identity persist failed, this boot's identity is ephemeral");
            }
            NodeIdentity {
                identity,
                jitter_seed: jitter,
                is_newly_provisioned: true,
                is_corrupt: false,
            }
        }
        Stored::Corrupt => {
            defmt::error!(
                "identity record is damaged, not overwritten, and the radio is off. Running \
                 on a throwaway key. Erase it with the wipe-identity console command to start over."
            );
            let seed = gather_seed.await;
            let (identity, jitter_seed) = derive_ephemeral(cfg, seed);
            NodeIdentity {
                identity,
                jitter_seed,
                is_newly_provisioned: false,
                is_corrupt: true,
            }
        }
    }
}

/// Reads identity from flash, deriving a new one or a throwaway one (if corrupt) if needed
pub fn load_or_provision<F: ReadNorFlash + NorFlash>(
    flash: &mut F,
    offset: u32,
    sector_size: u32,
    cfg: &BoardConfig,
    mut fill_entropy: impl FnMut(&mut [u8; 32]),
) -> NodeIdentity {
    // The seed future never awaits, so it is ready the moment `load_or_provision_async` polls it,
    // the same "never actually blocks" guarantee `Blocking` gives the flash side.
    embassy_futures::block_on(load_or_provision_async(
        &mut Blocking::new(flash),
        offset,
        sector_size,
        cfg,
        async {
            let mut seed = [0u8; 32];
            fill_entropy(&mut seed);
            seed
        },
    ))
}

/// Everything a boot draws from the entropy source, gathered while the source is still in use.
/// A board passes its hardware RNG to [`provision`] once and drops it after, which releases the peripherals used by
/// the source (an ADC channel on the ESP32-S3, and the RNG peripheral used by the SoftDevice on nRF52).
pub struct BootIdentity {
    pub identity: Identity,
    pub jitter_seed: u64,
    /// The stored record is damaged, so this boot runs on a throwaway key: the radio and the
    /// companion are not started, so the mesh never receives a key that vanishes on recovery.
    pub quarantined: bool,
    /// Nothing was stored, so this identity was generated on this boot
    pub first_boot: bool,
    /// Two bytes the first-boot name is suffixed with, used only when the store replays no name
    pub name_suffix: [u8; 2],
    /// Source material from which the panel generates a private channel's key
    pub ui_entropy: [u8; 32],
}

/// Loads or provisions the identity and draws the two extra values the rest of boot needs.
/// The name suffix is drawn every boot even when stored, since the store is not mounted yet.
pub fn provision<F: ReadNorFlash + NorFlash>(
    flash: &mut F,
    offset: u32,
    sector_size: u32,
    cfg: &BoardConfig,
    mut fill_entropy: impl FnMut(&mut [u8; 32]),
) -> BootIdentity {
    let node = load_or_provision(flash, offset, sector_size, cfg, &mut fill_entropy);

    let mut draw = [0u8; 32];
    fill_entropy(&mut draw);
    let mut ui_entropy = [0u8; 32];
    fill_entropy(&mut ui_entropy);

    BootIdentity {
        identity: node.identity,
        jitter_seed: node.jitter_seed,
        quarantined: node.is_corrupt,
        first_boot: node.is_newly_provisioned,
        name_suffix: [draw[0], draw[1]],
        ui_entropy,
    }
}

/// Holds a quarantined boot with the radio disabled, repeating the reason periodically for a console attached later.
/// Before calling this, the board spawns the maintenance task serving `wipe-identity` for in-band recovery.
pub async fn quarantine_halt(report: impl Fn(&str)) -> ! {
    loop {
        report(
            "identity record is damaged. It has NOT been overwritten, and the radio is not \
             starting, since this node has no valid key to sign with. Type wipe-identity on the \
             console to erase it and start over as a new node.",
        );
        embassy_time::Timer::after(embassy_time::Duration::from_secs(30)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 1-page RAM mock flash (erased reads as 0xFF)
    struct FakeFlash {
        page: [u8; 128],
        readable: bool,
    }

    impl FakeFlash {
        fn blank() -> FakeFlash {
            FakeFlash {
                page: [0xFF; 128],
                readable: true,
            }
        }
    }

    impl embedded_storage::nor_flash::ErrorType for FakeFlash {
        type Error = embedded_storage::nor_flash::NorFlashErrorKind;
    }

    impl ReadNorFlash for FakeFlash {
        const READ_SIZE: usize = 1;
        fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
            if !self.readable {
                return Err(embedded_storage::nor_flash::NorFlashErrorKind::Other);
            }
            let at = offset as usize;
            bytes.copy_from_slice(&self.page[at..at + bytes.len()]);
            Ok(())
        }
        fn capacity(&self) -> usize {
            self.page.len()
        }
    }

    impl NorFlash for FakeFlash {
        const WRITE_SIZE: usize = 4;
        const ERASE_SIZE: usize = 128;
        fn erase(&mut self, _from: u32, _to: u32) -> Result<(), Self::Error> {
            self.page = [0xFF; 128];
            Ok(())
        }
        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
            let at = offset as usize;
            self.page[at..at + bytes.len()].copy_from_slice(bytes);
            Ok(())
        }
    }

    fn cfg() -> BoardConfig {
        BoardConfig {
            node_name: "test",
            role: mesh_core::proto::meshcore::advert::Role::Chat,
            admin_password: None,
            guest_password: None,
            path_hash_size: crate::PathHashSize::Two,
            freq_hz: 869_618_000,
            tx_power_dbm: 22,
            rx_window_symbols: 248,
            max_airtime_per_minute_ms: 3600,
            tx_delay_factor: 1.0,
            direct_tx_delay_factor: 0.3,
            build_epoch: 1_715_731_200,
            boot_advert_secs: 16,
            lbt_mode: mesh_core::proto::meshcore::LbtMode::Rssi,
            lbt_rssi_threshold: -90,
            cad_pin: None,
            sniff_wake_us: 10_000,
        }
    }

    /// Identity page contents at boot
    #[derive(Clone, Copy)]
    enum Page {
        /// Nothing has ever been written here
        Blank,
        /// A record this build wrote, with one byte of it flipped
        Rotted(usize, u8),
        /// A record with a version this build has no reader for
        LaterBuild,
        /// A record this build wrote, on flash that fails the read
        Unreadable,
        /// A page with another firmware's magic
        Foreign,
    }

    fn page(kind: Page) -> FakeFlash {
        let mut flash = FakeFlash::blank();
        if !matches!(kind, Page::Blank | Page::Foreign) {
            let _ = persist(&mut flash, 0, 128, &cfg(), [7u8; 32]);
        }
        match kind {
            Page::Blank => {}
            Page::Rotted(at, mask) => flash.page[at] ^= mask,
            Page::LaterBuild => flash.page[4] = VERSION_EXPANDED + 1,
            Page::Unreadable => flash.readable = false,
            Page::Foreign => flash.page[..4].copy_from_slice(b"XXXX"),
        }
        flash
    }

    /// A blank or foreign page reads as `Absent`.
    /// Any other page that this build cannot read reads as `Corrupt`, so the record is not overwritten.
    #[test]
    fn page_states() {
        let state = |stored| match stored {
            Stored::Valid(..) => "valid",
            Stored::Absent => "absent",
            Stored::Corrupt => "corrupt",
        };
        for (what, kind, want) in [
            ("nothing has ever been written", Page::Blank, "absent"),
            ("another firmware's magic", Page::Foreign, "absent"),
            ("a rotted seed byte", Page::Rotted(5, 0x01), "corrupt"),
            ("a rotted digest", Page::Rotted(37, 0xFF), "corrupt"),
            ("a version this build has no reader for", Page::LaterBuild, "corrupt"),
            ("flash that fails the read", Page::Unreadable, "corrupt"),
        ] {
            let mut flash = page(kind);
            assert_eq!(state(read_persisted(&mut flash, 0, &cfg())), want, "{what}");
        }
    }

    /// A closure returning a different pattern per call, so which draw a field came from is
    /// visible in the field itself.
    fn counted(draws: &core::cell::Cell<u8>) -> impl FnMut(&mut [u8; 32]) {
        move |seed: &mut [u8; 32]| {
            let n = draws.get();
            *seed = [n; 32];
            draws.set(n + 1);
        }
    }

    /// The identity takes the first draw and the name suffix and panel the later ones, since
    /// swapping them would give the panel the material the node's key was derived from.
    #[test]
    fn identity_from_first_draw() {
        let mut flash = FakeFlash::blank();
        let draws = core::cell::Cell::new(0u8);

        let boot = provision(&mut flash, 0, 128, &cfg(), counted(&draws));

        assert!(boot.first_boot, "a blank page is a device never set up");
        assert!(!boot.quarantined);
        assert_eq!(draws.get(), 3, "the identity, the name suffix, the panel");
        assert_eq!(boot.name_suffix, [1, 1], "the draw after the identity's");
        assert_eq!(boot.ui_entropy, [2u8; 32], "the panel gets one of its own");

        let (from_first_draw, _) = derive_ephemeral(&cfg(), [0u8; 32]);
        assert_eq!(
            boot.identity.public_key(),
            from_first_draw.public_key(),
            "the key is derived from the first draw, not a later one"
        );
    }

    /// A stored identity is loaded rather than re-derived, and the two boot draws happen anyway:
    /// the store has not been mounted yet, so whether the suffix is needed is unknown here.
    #[test]
    fn stored_identity_draws_twice() {
        let mut flash = FakeFlash::blank();
        let (stored, _, ok) = persist(&mut flash, 0, 128, &cfg(), [7u8; 32]);
        assert!(ok, "the write reached the flash");

        let draws = core::cell::Cell::new(0u8);
        let boot = provision(&mut flash, 0, 128, &cfg(), counted(&draws));

        assert!(!boot.first_boot && !boot.quarantined);
        assert_eq!(
            boot.identity.public_key(),
            stored.public_key(),
            "the stored key is the one the node runs on"
        );
        assert_eq!(draws.get(), 2, "no identity seed is drawn, but the other two are");
        assert_eq!(boot.name_suffix, [0, 0]);
        assert_eq!(boot.ui_entropy, [1u8; 32]);
    }

    /// A damaged record is left in place so it can be recovered
    #[test]
    fn damaged_record_quarantined() {
        let mut flash = FakeFlash::blank();
        let _ = persist(&mut flash, 0, 128, &cfg(), [7u8; 32]);
        flash.page[5] ^= 0x01;
        let damaged = flash.page[5..37].to_vec();

        let boot = provision(&mut flash, 0, 128, &cfg(), |seed| *seed = [4u8; 32]);

        assert!(
            boot.quarantined,
            "a record that fails its check keeps the radio and the companion down"
        );
        assert!(
            !boot.first_boot,
            "a damaged record is not a device that was never set up"
        );
        assert_eq!(
            flash.page[5..37],
            damaged[..],
            "the seed must be kept to be recoverable"
        );
    }
}

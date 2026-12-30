//! Comparison with the C version, whose output for `data/speech.raw` is in `data/<mode>.bit` and `data/<mode>.raw`

use codec2::{Codec2, Codec2Mode};

fn samples(bytes: &[u8]) -> Vec<i16> {
    bytes.as_chunks().0.iter().copied().map(i16::from_le_bytes).collect()
}

#[test]
fn matches_the_c_version() {
    let speech = samples(include_bytes!("data/speech.raw"));

    // The C implementation computes band edges in double precision.
    // The pitch steps at 3200 bit/s put many edges on a bin boundary, where rounding moves a bin to the next harmonic.
    let modes: [(_, &[u8], &[u8], f64); 2] = [
        (
            Codec2Mode::MODE_1200,
            include_bytes!("data/1200.bit"),
            include_bytes!("data/1200.raw"),
            60.0,
        ),
        (
            Codec2Mode::MODE_3200,
            include_bytes!("data/3200.bit"),
            include_bytes!("data/3200.raw"),
            40.0,
        ),
    ];
    // One codec object runs both modes so leftover state from the first mode would alter the second
    let mut c2 = Codec2::EMPTY;
    for (mode, reference_bits, reference_pcm, min_snr_db) in modes {
        c2.start(mode);
        let mut bits = vec![0; reference_bits.len()];
        let mut pcm = vec![0; speech.len()];
        // Encoder and decoder state are independent, so both directions of a call can share the object
        for (((encoded, input), output), received) in bits
            .chunks_exact_mut(mode.bytes_per_frame())
            .zip(speech.chunks_exact(mode.samples_per_frame()))
            .zip(pcm.chunks_exact_mut(mode.samples_per_frame()))
            .zip(reference_bits.chunks_exact(mode.bytes_per_frame()))
        {
            c2.encode(encoded, input);
            c2.decode(output, received);
        }

        // A rounding difference can select another entry of one codebook, whose index has up to 9 bits
        let differing: u32 = bits.iter().zip(reference_bits).map(|(a, b)| (a ^ b).count_ones()).sum();
        assert!(differing <= 9, "{mode:?}: {differing} encoded bits differ");

        let reference_pcm = samples(reference_pcm);
        assert_eq!(pcm.len(), reference_pcm.len());
        let signal: f64 = reference_pcm.iter().map(|&s| f64::from(s).powi(2)).sum();
        let error: f64 = pcm
            .iter()
            .zip(&reference_pcm)
            .map(|(&a, &b)| (f64::from(a) - f64::from(b)).powi(2))
            .sum();
        let snr_db = 10.0 * (signal / error.max(1.0)).log10();
        assert!(
            snr_db >= min_snr_db,
            "{mode:?}: decoded speech is {snr_db:.1} dB above its difference from C"
        );
    }
}

/// Sum of the squared samples
fn energy(pcm: &[i16]) -> f64 {
    pcm.iter().map(|&s| f64::from(s).powi(2)).sum()
}

/// Build a corrupt frame whose 1200 bit/s start repeats two zero voicing bits and the 8-bit pitch/energy `index`
fn corrupt_frame(index: u8, len: usize) -> Vec<u8> {
    let mut frame = vec![0; len];
    for bit in 0..len * 8 {
        let value = u16::from(index) >> (9 - bit % 10) & 1;
        frame[bit / 8] |= (value as u8) << (7 - bit % 8);
    }
    frame
}

// A corrupt frame that is repeated for 60 frames does not end in a full-scale output, for every energy codebook entry
#[test]
fn repeated_corrupt_frame() {
    for mode in [Codec2Mode::MODE_1200, Codec2Mode::MODE_3200] {
        let mut pcm = vec![0; mode.samples_per_frame()];
        for index in 0..=u8::MAX {
            let frame = corrupt_frame(index, mode.bytes_per_frame());
            let mut c2 = Codec2::EMPTY;
            c2.start(mode);
            for _ in 0..60 {
                c2.decode(&mut pcm, &frame);
            }
            let rms = (energy(&pcm) / pcm.len() as f64).sqrt();
            assert!(rms < 30_000.0, "{mode:?}, index {index}: RMS {rms}");
        }
    }
}

// A constant or alternating full-scale input leaves the encoder able to encode the speech that follows
#[test]
fn speech_after_extreme_input() {
    let speech = samples(include_bytes!("data/speech.raw"));
    let mut c2 = Codec2::EMPTY;
    for mode in [Codec2Mode::MODE_1200, Codec2Mode::MODE_3200] {
        let mut pcm = vec![0; mode.samples_per_frame()];
        let mut bits = vec![0; mode.bytes_per_frame()];
        let mut round_trip = |c2: &mut Codec2, input: &[i16]| -> f64 {
            input
                .chunks_exact(mode.samples_per_frame())
                .map(|frame| {
                    c2.encode(&mut bits, frame);
                    c2.decode(&mut pcm, &bits);
                    energy(&pcm)
                })
                .sum()
        };
        c2.start(mode);
        let expected = round_trip(&mut c2, &speech);
        let constant = vec![i16::MIN; 8_000];
        let alternating: Vec<i16> = (0..8_000)
            .map(|i| if i % 2 == 0 { i16::MAX } else { i16::MIN })
            .collect();
        for extreme in [constant, alternating] {
            c2.start(mode);
            round_trip(&mut c2, &extreme);
            round_trip(&mut c2, &speech);
            let ratio = round_trip(&mut c2, &speech) / expected;
            assert!((0.5..2.0).contains(&ratio), "{mode:?}: energy ratio {ratio}");
        }
    }
}

// The codec state is allocated as a single block in the board's PSRAM
#[test]
fn codec_state_size() {
    assert!(size_of::<Codec2>() <= 26_100, "{} bytes", size_of::<Codec2>());
}

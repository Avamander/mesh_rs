/* THIS IS A GENERATED FILE. Edit generate_codebook.c and its input */

/*
 * This intermediary file and the files that used to create it are under
 * The LGPL. See the file LICENSE-LGPL-2.1.
 */
// Modified on 2026-12-30: identical codebooks refer to one static

/// Steps of 25 Hz (`codebook/dlsp1.txt` to `dlsp3.txt` and `dlsp7.txt` to `dlsp10.txt`)
#[rustfmt::skip]
static steps_25: [f32; 32] = [
    25.0, 50.0, 75.0, 100.0, 125.0, 150.0, 175.0, 200.0, 225.0, 250.0, 275.0, 300.0, 325.0, 350.0,
    375.0, 400.0, 425.0, 450.0, 475.0, 500.0, 525.0, 550.0, 575.0, 600.0, 625.0, 650.0, 675.0,
    700.0, 725.0, 750.0, 775.0, 800.0,
];

/// Steps of 25 Hz up to 200 Hz and of 50 Hz above (`codebook/dlsp4.txt` to `dlsp6.txt`)
#[rustfmt::skip]
static steps_25_50: [f32; 32] = [
    25.0, 50.0, 75.0, 100.0, 125.0, 150.0, 175.0, 200.0, 250.0, 300.0, 350.0, 400.0, 450.0, 500.0,
    550.0, 600.0, 650.0, 700.0, 750.0, 800.0, 850.0, 900.0, 950.0, 1000.0, 1050.0, 1100.0, 1150.0,
    1200.0, 1250.0, 1300.0, 1350.0, 1400.0,
];

/// Codebooks in Hz for the difference of each LSP from the quantised previous LSP in the 3200 bit/s mode
pub static lsp_cbd: [&[f32; 32]; 10] = [
    &steps_25,
    &steps_25,
    &steps_25,
    &steps_25_50,
    &steps_25_50,
    &steps_25_50,
    &steps_25,
    &steps_25,
    &steps_25,
    &steps_25,
];

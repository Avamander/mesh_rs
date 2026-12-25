//! Cell task jobs from the console and the Time settings panel.
//! A stage run or a capture dump runs alone, and a time acquisition request is merged into the acquisition that is
//! running or queued.

use core::cell::Cell;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use portable_atomic::{AtomicBool, Ordering};

use super::acquire::scan::{PRESETS, Preset};

/// Acquisition stage run by one `celltime` request
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Run {
    /// Capture power and clipped samples at each gain index
    Sweep,
    /// Averaged power spectrum of one capture
    Spectrum,
    /// LTE MIB from a capture timed on the subframe 0 PSS
    Mib,
    /// LTE MIB, then SIB1
    Sib1,
    /// LTE SIB1, then each SI message it schedules
    Si,
    /// LTE time acquisition: MIB, SIB1 and the SI window of SIB16
    LteTime,
    /// NR PSS search through the SSB period, then one capture timed on the strongest PSS
    NrPss,
    /// NR MIB, then SIB1
    NrSib1,
    /// NR SIB1, then the SI message carrying SIB9
    NrSi,
    /// NR time acquisition: MIB, SIB1 and the SI window of SIB9
    NrTime,
}

/// Console words of each [`Run`]
const RUNS: [(&[u8], Run); 10] = [
    (b"sweep", Run::Sweep),
    (b"spectrum", Run::Spectrum),
    (b"mib", Run::Mib),
    (b"sib1", Run::Sib1),
    (b"si", Run::Si),
    (b"ltetime", Run::LteTime),
    (b"nrpss", Run::NrPss),
    (b"nrsib1", Run::NrSib1),
    (b"nrsi", Run::NrSi),
    (b"nrtime", Run::NrTime),
];

/// One `celltime <run> <kHz> [gain] [extra]` request.
/// `extra` is the delay in microseconds after the PSS for [`Run::NrPss`] and the SI window count for [`Run::NrSi`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub run: Run,
    pub khz: u32,
    pub gain: Option<u8>,
    pub extra: Option<i64>,
}

impl Request {
    /// Parse the words after `celltime`, `None` for an unknown run or a missing frequency
    pub fn parse<'a>(mut words: impl Iterator<Item = &'a [u8]>) -> Option<Self> {
        let word = words.next()?;
        let run = RUNS.iter().find(|(name, _)| *name == word)?.1;
        let khz = number(words.next()?)?;
        let gain = words
            .next()
            .map(|word| number(word).and_then(|gain| u8::try_from(gain).ok()));
        let extra = words.next().map(number);
        Some(Self {
            run,
            khz: u32::try_from(khz).ok()?,
            gain: gain.unwrap_or(None),
            extra: extra.unwrap_or(None),
        })
    }
}

/// Signed decimal value of `word`
fn number(word: &[u8]) -> Option<i64> {
    core::str::from_utf8(word).ok()?.parse().ok()
}

/// Time acquisition requested from the console or the Time settings panel
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acquisition {
    /// Acquire time at the stored cells, after a scan when no scan has stored cells
    Sync,
    /// Clear the stored cells, scan, then acquire time at the cells found
    Scan,
}

/// Cell band preset set by `celltime bands`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BandsChoice {
    /// Clear the preset chosen by hand, so the preset of the last radio preset applies
    Automatic,
    Preset(&'static Preset),
}

impl BandsChoice {
    /// Choice named by the words after `celltime bands`: `auto` or a preset name, compared without ASCII case
    fn parse<'a>(words: impl Iterator<Item = &'a [u8]>) -> Option<Self> {
        let mut given = heapless::Vec::<&[u8], 4>::new();
        for word in words {
            given.push(word).ok()?;
        }
        if given.as_slice() == [b"auto".as_slice()] {
            return Some(BandsChoice::Automatic);
        }
        PRESETS
            .iter()
            .find(|preset| {
                let mut names = preset.name.split(' ');
                given.iter().all(|word| {
                    names
                        .next()
                        .is_some_and(|name| name.as_bytes().eq_ignore_ascii_case(word))
                }) && names.next().is_none()
            })
            .map(BandsChoice::Preset)
    }
}

/// One `celltime` console command
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// Report the `cell_time` setting, the stored cells and the last time block
    Report,
    /// Set the `cell_time` setting, which gates the boot and scheduled acquisitions
    Enable(bool),
    Acquire(Acquisition),
    /// Stop the running acquisition and drop a queued one
    Stop,
    /// Report the cell band preset and its bands, or set the preset
    Bands(Option<BandsChoice>),
    /// Write one raw capture at `khz` to the console as hex
    #[cfg(feature = "firmware-debug")]
    Dump {
        khz: u32,
        gain: Option<u8>,
    },
    Stage(Request),
}

impl Command {
    /// Parse the words after `celltime`, [`Command::Report`] for none and `None` for words that do not parse
    pub fn parse<'a>(mut words: impl Iterator<Item = &'a [u8]>) -> Option<Self> {
        let Some(word) = words.next() else {
            return Some(Command::Report);
        };
        match word {
            b"on" => Some(Command::Enable(true)),
            b"off" => Some(Command::Enable(false)),
            b"sync" => Some(Command::Acquire(Acquisition::Sync)),
            b"scan" => Some(Command::Acquire(Acquisition::Scan)),
            b"stop" => Some(Command::Stop),
            b"bands" => {
                let mut words = words.peekable();
                if words.peek().is_none() {
                    return Some(Command::Bands(None));
                }
                BandsChoice::parse(words).map(|choice| Command::Bands(Some(choice)))
            }
            #[cfg(feature = "firmware-debug")]
            b"dump" => {
                let khz = u32::try_from(number(words.next()?)?).ok()?;
                let gain = match words.next() {
                    Some(word) => Some(u8::try_from(number(word)?).ok()?),
                    None => None,
                };
                Some(Command::Dump { khz, gain })
            }
            _ => Request::parse(core::iter::once(word).chain(words)).map(Command::Stage),
        }
    }
}

/// Console words accepted after `celltime`
pub const USAGE: &str = "Usage: celltime [on|off|sync|scan|stop], celltime bands [<preset>|auto] or celltime \
                         sweep|spectrum|mib|sib1|si|ltetime|nrpss|nrsib1|nrsi|nrtime <kHz> [gain] \
                         [nrpss delay us | nrsi windows]";

/// Work run by the cell task
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Job {
    Stage(Request),
    #[cfg(feature = "firmware-debug")]
    Dump {
        khz: u32,
        gain: Option<u8>,
    },
    /// Time acquisition, after a scan when `scan` is set.
    /// `console` is set when a console command asked for it, so progress is replied on the console.
    Acquire {
        scan: bool,
        console: bool,
    },
}

/// Result of a submitted job or acquisition request
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submitted {
    /// The job runs when the cell task is free
    Queued,
    /// The acquisition that is running or queued serves the request
    Merged,
    /// Another job is running or queued, so the job was dropped
    Busy,
}

/// Kind of job that the cell task is running
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Running {
    /// A stage run or a capture dump
    Exclusive,
    /// A time acquisition without a scan
    Sync,
    /// A scan and the acquisition after it
    Scan,
}

/// Jobs that are queued and running
#[derive(Clone, Copy)]
struct Queue {
    running: Option<Running>,
    exclusive: Option<Job>,
    sync: bool,
    scan: bool,
    console: bool,
}

impl Queue {
    const fn new() -> Self {
        Self {
            running: None,
            exclusive: None,
            sync: false,
            scan: false,
            console: false,
        }
    }

    fn idle(&self) -> bool {
        self.running.is_none() && self.exclusive.is_none() && !self.sync && !self.scan
    }

    /// Start the next queued job: an exclusive job, then a scan, then a sync
    fn take(&mut self) -> Option<Job> {
        if self.running.is_some() {
            return None;
        }
        if let Some(job) = self.exclusive.take() {
            self.running = Some(Running::Exclusive);
            return Some(job);
        }
        if !self.sync && !self.scan {
            return None;
        }
        let scan = self.scan;
        let job = Job::Acquire {
            scan,
            console: self.console,
        };
        self.running = Some(if scan { Running::Scan } else { Running::Sync });
        self.sync = false;
        self.scan = false;
        self.console = false;
        Some(job)
    }
}

static QUEUE: Mutex<CriticalSectionRawMutex, Cell<Queue>> = Mutex::new(Cell::new(Queue::new()));

/// Raised when a job is queued or the running job finishes
static WAKE: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Run `f` on the queue
fn queue<R>(f: impl FnOnce(&mut Queue) -> R) -> R {
    QUEUE.lock(|cell| {
        let mut queue = cell.get();
        let result = f(&mut queue);
        cell.set(queue);
        result
    })
}

/// Queue a stage run or a capture dump, [`Submitted::Busy`] while any job is running or queued
pub fn submit(job: Job) -> Submitted {
    let submitted = queue(|queue| {
        if !queue.idle() {
            return Submitted::Busy;
        }
        match job {
            Job::Acquire { scan, console } => {
                queue.scan = scan;
                queue.sync = !scan;
                queue.console = console;
            }
            _ => queue.exclusive = Some(job),
        }
        Submitted::Queued
    });
    if submitted == Submitted::Queued {
        WAKE.signal(());
    }
    submitted
}

/// Request a time acquisition, merged into an acquisition that is running or queued and covers it.
/// A sync is covered by any acquisition, and a scan only by a scan.
pub fn request(acquisition: Acquisition, console: bool) -> Submitted {
    let submitted = queue(|queue| {
        let running = queue.running.filter(|&running| running != Running::Exclusive);
        let covered = match acquisition {
            Acquisition::Sync => running.is_some() || queue.sync || queue.scan,
            Acquisition::Scan => running == Some(Running::Scan) || queue.scan,
        };
        if covered {
            queue.console |= console && (queue.sync || queue.scan);
            return Submitted::Merged;
        }
        match acquisition {
            Acquisition::Sync => queue.sync = true,
            Acquisition::Scan => {
                queue.scan = true;
                queue.sync = false;
            }
        }
        queue.console |= console;
        Submitted::Queued
    });
    if submitted == Submitted::Queued {
        WAKE.signal(());
    }
    submitted
}

/// Mark a scheduled acquisition as running, so requests merge into it.
/// Returns false while a job is running or queued.
pub fn begin_scheduled() -> bool {
    queue(|queue| {
        let idle = queue.idle();
        if idle {
            queue.running = Some(Running::Sync);
        }
        idle
    })
}

/// Wait for the next queued job, called by the cell task
pub async fn wait() -> Job {
    loop {
        if let Some(job) = queue(Queue::take) {
            return job;
        }
        WAKE.wait().await;
    }
}

/// Mark the running job as finished
pub fn finished() {
    queue(|queue| queue.running = None);
    STOP.store(false, Ordering::Relaxed);
    WAKE.signal(());
}

/// Raised by [`stop`] for the running acquisition and cleared by [`finished`]
static STOP: AtomicBool = AtomicBool::new(false);

/// Drop a queued acquisition and stop the running acquisition at its next raster point or cell.
/// Returns false when no acquisition is running or queued.
pub fn stop() -> bool {
    let (running, queued) = queue(|queue| {
        let queued = queue.sync || queue.scan;
        queue.sync = false;
        queue.scan = false;
        queue.console = false;
        (matches!(queue.running, Some(Running::Sync | Running::Scan)), queued)
    });
    if running {
        STOP.store(true, Ordering::Relaxed);
    }
    running || queued
}

/// Return true while [`stop`] has been called for the running acquisition
#[must_use]
pub fn stopping() -> bool {
    STOP.load(Ordering::Relaxed)
}

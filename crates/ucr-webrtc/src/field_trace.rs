//! Test-only, content-free SFU observation. Never compiled into default builds.
use std::{
    fs::{File, OpenOptions},
    io::{BufWriter, Write},
    path::Path,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const LIMIT: u64 = 250_000;
const QUEUE: usize = 4096;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Event {
    Ingress,
    Egress,
    EgressPadding,
    RouteDrop,
    RouteRefresh,
    Pacing,
    Transport,
    ReceiverReport,
    ReceiptDispatch,
    FixtureLink,
}

#[derive(Clone, Copy)]
struct Row {
    sequence: u64,
    elapsed_us: u128,
    event: Event,
    file: &'static str,
    line: u32,
    column: u32,
    values: [u64; 3],
    route: [u64; 2],
}

struct Trace {
    start: Instant,
    sender: SyncSender<Row>,
    sequence: AtomicU64,
    endpoint_sequence: AtomicU64,
    dropped: AtomicU64,
    closed: AtomicBool,
}

static TRACE: OnceLock<Trace> = OnceLock::new();

#[derive(Debug)]
pub struct Guard(Option<JoinHandle<()>>);

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(trace) = TRACE.get() {
            trace.closed.store(true, Ordering::Release);
        }
        if let Some(writer) = self.0.take() {
            let _ = writer.join();
        }
    }
}

/// Only a separately launched test runtime may create a new local trace file.
/// No caller may append to or overwrite a preexisting file.
///
/// # Errors
/// Returns an error if explicit test opt-in, an absolute fresh path,
/// or initialization of the local trace writer is unavailable.
pub fn start_from_env() -> Result<Guard, String> {
    if std::env::var("UCR_ENABLE_FIELD_TRACE_TEST").as_deref() != Ok("1") {
        return Err("test-only runtime requires UCR_ENABLE_FIELD_TRACE_TEST=1".into());
    }
    let path = std::env::var_os("UCR_FIELD_TRACE_FILE")
        .ok_or("test-only runtime requires UCR_FIELD_TRACE_FILE")?;
    let path = Path::new(&path);
    if !path.is_absolute() {
        return Err("field trace path must be absolute".into());
    }
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(path)
        .map_err(|_| "cannot create new field trace file")?;
    start(file)
}

fn start(file: File) -> Result<Guard, String> {
    let (sender, receiver) = mpsc::sync_channel::<Row>(QUEUE);
    let unix_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros();
    TRACE
        .set(Trace {
            start: Instant::now(),
            sender,
            sequence: AtomicU64::new(0),
            endpoint_sequence: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        })
        .map_err(|_| "field trace already started")?;
    let writer = thread::Builder::new()
        .name("ucr-field-trace".into())
        .spawn(move || {
            let trace = TRACE.get().expect("trace initialized");
            let mut output = BufWriter::new(file);
            // Fixed schema, event enums and source locations are compiled constants.
            if writeln!(
                output,
                "# ucr-sfu-test-v3 unix_start_us={unix_us} limit={LIMIT} git_head={} source_git_blobs={}", env!("UCR_FIELD_TRACE_GIT_HEAD"), env!("UCR_FIELD_TRACE_SOURCE_BLOBS")
            )
            .is_err()
            {
                trace.closed.store(true, Ordering::Release);
                return;
            }
            let mut last_flush = Instant::now();
            loop {
                let row = if trace.closed.load(Ordering::Acquire) {
                    receiver.try_recv().ok()
                } else {
                    match receiver.recv_timeout(Duration::from_millis(100)) {
                        Ok(row) => Some(row),
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if output.flush().is_err() {
                                break;
                            }
                            continue;
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => None,
                    }
                };
                let Some(row) = row else {
                    break;
                };
                if writeln!(
                    output,
                    "{}\t{}\t{:?}\t{}:{}:{}\t{}\t{}\t{}\t{}\t{}",
                    row.sequence,
                    row.elapsed_us,
                    row.event,
                    row.file,
                    row.line,
                    row.column,
                    row.values[0],
                    row.values[1],
                    row.values[2],
                    row.route[0],
                    row.route[1]
                )
                .is_err()
                {
                    break;
                }
                if last_flush.elapsed() >= Duration::from_millis(100) {
                    if output.flush().is_err() {
                        break;
                    }
                    last_flush = Instant::now();
                }
            }
            trace.closed.store(true, Ordering::Release);
            let _ = writeln!(
                output,
                "# end attempted={} dropped={} limit={LIMIT}",
                trace.sequence.load(Ordering::Relaxed),
                trace.dropped.load(Ordering::Relaxed)
            );
            let _ = output.flush();
        })
        .map_err(|_| "cannot start field trace writer")?;
    Ok(Guard(Some(writer)))
}

/// Never waits for disk, allocates a message, or retains an identifier.
/// Sequence gaps explicitly reveal dropped observations.
pub(crate) fn record(
    event: Event,
    file: &'static str,
    line: u32,
    column: u32,
    a: u64,
    b: u64,
    c: u64,
) {
    record_route(event, (file, line, column), [a, b, c], [0, 0]);
}

/// Process-local, test-only anonymous endpoint ordinal. It does not derive
/// from an account, session identifier, IP address or cryptographic key.
pub(crate) fn endpoint_ordinal() -> u64 {
    TRACE.get().map_or(0, |trace| {
        trace.endpoint_sequence.fetch_add(1, Ordering::Relaxed) + 1
    })
}

pub(crate) fn record_route(
    event: Event,
    site: (&'static str, u32, u32),
    values: [u64; 3],
    route: [u64; 2],
) {
    let Some(trace) = TRACE.get() else {
        return;
    };
    if trace.closed.load(Ordering::Relaxed) {
        return;
    }
    let sequence = trace.sequence.fetch_add(1, Ordering::Relaxed) + 1;
    if sequence > LIMIT {
        trace.closed.store(true, Ordering::Release);
        return;
    }
    let row = Row {
        sequence,
        elapsed_us: trace.start.elapsed().as_micros(),
        event,
        file: site.0,
        line: site.1,
        column: site.2,
        values,
        route,
    };
    if matches!(
        trace.sender.try_send(row),
        Err(TrySendError::Full(_) | TrySendError::Disconnected(_))
    ) {
        trace.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_content_free_trace_and_original_site() {
        let path = std::env::temp_dir().join(format!(
            "ucr-sfu-trace-test-{}-{}.tsv",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .unwrap();
        let guard = start(file).unwrap();
        let expected = line!() + 1;
        record(Event::RouteDrop, file!(), line!(), column!(), 4, 0, 0);
        record(Event::ReceiverReport, file!(), line!(), column!(), 13, 9, 1);
        let source = endpoint_ordinal();
        let receiver = endpoint_ordinal();
        assert_ne!(source, receiver);
        record_route(
            Event::Egress,
            (file!(), line!(), column!()),
            [1, 1, 0],
            [source, receiver],
        );
        drop(guard);
        let trace = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(trace.contains("source_git_blobs="));
        assert!(trace.contains(&format!("RouteDrop\t{}:{}:", file!(), expected)));
        assert!(trace.contains("\t4\t0\t0"));
        assert!(trace.contains("ReceiverReport"));
        assert!(trace.contains("# end attempted=3 dropped=0"));
        assert!(trace.contains("\t1\t1\t0\t1\t2"));
        assert_eq!(trace.lines().count(), 5);
    }
}

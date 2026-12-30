//! Test-only, content-free SFU observation. Never compiled into default builds.
use std::{
    fs::{File, OpenOptions},
    io::{BufWriter, Write},
    path::Path,
    sync::{
        Arc, OnceLock,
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
    AudioIngressEnvelope,
    AudioRepairWrite,
    Egress,
    EgressPadding,
    RouteDrop,
    RouteRefresh,
    Pacing,
    Transport,
    ReceiverReport,
    ReceiptDispatch,
    ReceiptEvidence,
    ReceiptMode,
    PublisherMotionEvidence,
    FixtureLink,
    VideoIngressFrameType,
    VideoEgressFrameType,
    PliOutcome,
    PliReferencePending,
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

#[derive(Debug)]
struct Trace {
    start: Instant,
    sender: SyncSender<Row>,
    sequence: AtomicU64,
    endpoint_sequence: AtomicU64,
    dropped: AtomicU64,
    closed: AtomicBool,
}

static TRACE: OnceLock<Arc<Trace>> = OnceLock::new();

#[derive(Debug)]
pub struct Guard {
    trace: Arc<Trace>,
    writer: Option<JoinHandle<()>>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.trace.closed.store(true, Ordering::Release);
        if let Some(writer) = self.writer.take() {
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
    let guard = start_writer(file)?;
    TRACE
        .set(Arc::clone(&guard.trace))
        .map_err(|_| "field trace already started")?;
    Ok(guard)
}

// The writer owns only its own state; the unit test never activates the
// process-wide tracer while other WebRTC tests create peers.
fn start_writer(file: File) -> Result<Guard, String> {
    let (sender, receiver) = mpsc::sync_channel::<Row>(QUEUE);
    let unix_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros();
    let trace = Arc::new(Trace {
        start: Instant::now(),
        sender,
        sequence: AtomicU64::new(0),
        endpoint_sequence: AtomicU64::new(0),
        dropped: AtomicU64::new(0),
        closed: AtomicBool::new(false),
    });
    let writer_trace = Arc::clone(&trace);
    let writer = thread::Builder::new()
        .name("ucr-field-trace".into())
        .spawn(move || {
            let trace = writer_trace;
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
    Ok(Guard {
        trace,
        writer: Some(writer),
    })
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
    TRACE.get().map_or(0, |trace| next_ordinal(trace))
}

fn next_ordinal(trace: &Trace) -> u64 {
    trace.endpoint_sequence.fetch_add(1, Ordering::Relaxed) + 1
}

pub(crate) fn record_route(
    event: Event,
    site: (&'static str, u32, u32),
    values: [u64; 3],
    route: [u64; 2],
) {
    if let Some(trace) = TRACE.get() {
        record_route_to(trace, event, site, values, route);
    }
}

fn record_route_to(
    trace: &Trace,
    event: Event,
    site: (&'static str, u32, u32),
    values: [u64; 3],
    route: [u64; 2],
) {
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
        let guard = start_writer(file).unwrap();
        assert_eq!(
            endpoint_ordinal(),
            0,
            "test must never activate the global tracer"
        );
        let expected = line!() + 1;
        let site = (file!(), line!(), column!());
        record_route_to(&guard.trace, Event::RouteDrop, site, [4, 0, 0], [0, 0]);
        record_route_to(
            &guard.trace,
            Event::ReceiverReport,
            (file!(), line!(), column!()),
            [13, 9, 1],
            [0, 0],
        );
        let source = next_ordinal(&guard.trace);
        let receiver = next_ordinal(&guard.trace);
        assert_ne!(source, receiver);
        record_route_to(
            &guard.trace,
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

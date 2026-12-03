//! Runs the clean pipeline over one recording (ADR-001 plan step 15, delta D2).
//!
//! Each frame goes to one place. A frame with an error-severity fault goes to `quarantine.pcap`.
//! Every other frame goes to `clean.pcap`, including passthrough frames (not UDP, or a link type
//! that is not sliced). Each output is written as `<name>.partial` and renamed when complete.
//! `run.json` is renamed last, so its presence marks a finished run.
//!
//! Envelopes are written to their files as they are made; nothing is collected per frame.
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::block::{
    decode_block, split_datagram, BlockOutcome, RecordOutcome, RecordStatus, SplitItem,
};
use crate::envelope::{BlockCtx, Envelope, FrameCtx, HealthStatus, Suppressed};
use crate::fault::{Fault, FaultCode, Severity};
use crate::frame::{udp_of, FileHeader, Frame, FrameOutcome, FrameReader, UdpDatagram};
#[cfg(feature = "index")]
use crate::index::{partial_paths, IndexError, IndexOutput, IndexRow, IndexWriter};
use crate::sink::envelopes::{partial_path_of, push_line, EnvelopeWriter};
use crate::sink::faults::is_faults_envelope;
use crate::sink::pcap_out::PcapOut;
use crate::spec::ir::RegisteredSpec;
use crate::spec::overlay::OverlayError;
use crate::spec::SpecRegistry;

const CLEAN_NAME: &str = "clean.pcap";
const QUARANTINE_NAME: &str = "quarantine.pcap";
const FAULTS_NAME: &str = "faults.jsonl";
const SUMMARY_NAME: &str = "summary.json";
const RUN_NAME: &str = "run.json";

/// Read buffer used when hashing files.
const HASH_BUF_BYTES: usize = 1 << 20;

/// Most RECOVERED envelopes, and most QUARANTINED envelopes, that one frame writes to faults.jsonl
/// (ADR-001 addendum 8). Envelopes past the cap are counted, not written.
pub const FRAME_LINE_CAP: u64 = 64;

/// Byte budget of faults.jsonl when no budget is given: 1 GiB.
pub const DEFAULT_MAX_BYTES: u64 = 1_073_741_824;

/// Byte budget of envelopes.ndjson when no budget is given: 8 GiB (ADR-004). A full hour of a
/// real recording is about 2.85 GiB.
pub const DEFAULT_MAX_ENVELOPE_BYTES: u64 = 8_589_934_592;

/// Most worker threads one run starts. A larger `CleanOptions::threads` is treated as this value.
pub const MAX_THREADS: usize = 64;

/// Most frames in one batch of the threaded path.
const BATCH_FRAMES: usize = 512;

/// Frame bytes at which a batch of the threaded path closes.
const BATCH_BYTES: usize = 65_536;

/// Most batches that wait between the reader and the writer of the threaded path.
const ORDER_QUEUE_MAX: usize = 16;

/// Options for [`run_clean`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CleanOptions {
    /// Replace existing outputs instead of refusing to run.
    pub force: bool,
    /// Directory of `*.overlay.json` files to load on top of the built-in specs.
    pub overlay_dir: Option<PathBuf>,
    /// Also write every envelope to this NDJSON file.
    pub envelopes: Option<PathBuf>,
    /// Largest size in bytes of faults.jsonl. None means [`DEFAULT_MAX_BYTES`].
    pub max_fault_bytes: Option<u64>,
    /// Largest size in bytes of envelopes.ndjson. None means [`DEFAULT_MAX_ENVELOPE_BYTES`].
    pub max_envelope_bytes: Option<u64>,
    /// Worker threads that decode frames. 0 or 1 runs on the calling thread. Values above
    /// `MAX_THREADS` (64) are treated as 64. The output is the same for every value.
    pub threads: usize,
    /// Also write the track index to this DuckDB file. Exists only with the `index` feature.
    #[cfg(feature = "index")]
    pub index: Option<PathBuf>,
}

/// The frames to decode in an extract run. Both ends are frame indexes, counted from 0, and both
/// are inclusive. `last` of None means the last frame of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameRange {
    pub first: u64,
    pub last: Option<u64>,
}

/// Why the frame region of an extract run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionEnd {
    /// The frame at `last_frame_requested` was decoded and reading stopped there.
    LastFrame,
    /// The input ended before the requested last frame.
    Eof,
    /// A file-level fault stopped reading before the region ended.
    StopFault,
}

/// What an extract run decoded. Written as the `region` field of `run.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Region {
    pub first_frame_requested: u64,
    pub last_frame_requested: Option<u64>,
    /// Index of the first decoded frame.
    pub first_frame: Option<u64>,
    /// Index of the last decoded frame.
    pub last_frame: Option<u64>,
    /// Frames before `first_frame_requested`, read and not decoded.
    pub frames_skipped: u64,
    /// File offset of the first decoded frame.
    pub start_offset: Option<u64>,
    /// Byte position just after the last decoded frame. The input length at eof, and the stop
    /// fault's file offset on a stop fault.
    pub end_offset: Option<u64>,
    /// `pcap_ts_ns` of the first decoded frame, as a decimal string.
    pub first_ts_ns: Option<String>,
    /// `pcap_ts_ns` of the last decoded frame, as a decimal string.
    pub last_ts_ns: Option<String>,
    pub ended_at: RegionEnd,
    pub input_bytes: u64,
    /// SHA-256 hex of the input bytes from `start_offset` to `end_offset`. None when no frame was
    /// decoded.
    pub sha256: Option<String>,
}

/// The counters of one run, written as `summary.json` and as the top part of `run.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunSummary {
    pub frames_in: u64,
    /// UDP frames with at least one CAT021 record and no error-severity fault.
    pub frames_clean_cat021: u64,
    /// Frames that are not UDP, UDP frames with no CAT021 record, and frames with only an
    /// info-severity fault. Each of these is written to `clean.pcap`.
    pub frames_passthrough: u64,
    pub frames_quarantined: u64,
    pub records_by_status: RecordsByStatus,
    /// Every fault raised, counted once each. Keys are the serde names, such as `ERR_UDP_TRUNCATED`.
    pub faults_by_code: BTreeMap<String, u64>,
    pub spec_rev: String,
    /// Number of overlay files loaded.
    pub overlays: u64,
    pub duration_ms: u64,
    /// False when the run stopped on a file-level fault.
    pub complete: bool,
    pub unframed_tail: Option<Tail>,
    /// The file-level fault that stopped the run, if any.
    pub stop_fault: Option<Fault>,
    /// Frame cap and byte budget counts of faults.jsonl (ADR-001 addendum 8).
    pub faults_output: FaultsOutput,
    /// Byte budget counts of envelopes.ndjson. None when no envelopes file was written.
    pub envelopes_output: Option<EnvelopesOutput>,
    /// The decoded frame region of an extract run. None for a clean run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<Region>,
    /// The track index written by this run. None when no index was asked for. Exists only with
    /// the `index` feature.
    #[cfg(feature = "index")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_output: Option<IndexOutput>,
}

/// What happened to the envelopes sent to faults.jsonl. Every envelope offered is counted once,
/// in `envelopes_written`, `suppressed_by_frame_cap` or `suppressed_by_budget`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultsOutput {
    pub max_bytes: u64,
    pub frame_line_cap: u64,
    /// RECOVERED and QUARANTINED envelopes of the run.
    pub envelopes: u64,
    pub envelopes_written: u64,
    /// Envelopes of a frame past the per-frame cap. They are not written.
    pub suppressed_by_frame_cap: u64,
    /// Envelopes that did not fit the byte budget.
    pub suppressed_by_budget: u64,
    pub cap_lines_written: u64,
    /// Cap lines that did not fit the byte budget.
    pub cap_lines_suppressed: u64,
    /// Envelope lines plus cap lines written.
    pub lines_written: u64,
    pub bytes_written: u64,
    /// True when the byte budget refused at least one line.
    pub budget_reached: bool,
    /// The frame of the first refused line, or None.
    pub budget_reached_at_frame: Option<u64>,
}

/// What happened to the envelopes sent to envelopes.ndjson.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopesOutput {
    pub max_bytes: u64,
    pub envelopes: u64,
    pub envelopes_written: u64,
    pub suppressed_by_budget: u64,
    pub bytes_written: u64,
    /// True when the byte budget refused at least one envelope.
    pub budget_reached: bool,
    /// The frame of the first refused envelope, or None.
    pub budget_reached_at_frame: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordsByStatus {
    #[serde(rename = "OK")]
    pub ok: u64,
    #[serde(rename = "RECOVERED")]
    pub recovered: u64,
    #[serde(rename = "QUARANTINED")]
    pub quarantined: u64,
}

/// The bytes after the last complete record of an input that stopped early.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tail {
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum PipelineError {
    #[error("input {} does not exist", .path.display())]
    InputMissing { path: PathBuf },
    #[error("output {} would overwrite the input file", .path.display())]
    OutputIsInput { path: PathBuf },
    #[error("output {} already exists (use --force to replace it)", .path.display())]
    OutputExists { path: PathBuf },
    #[error("two outputs resolve to the same file: {}", .path.display())]
    OutputClash { path: PathBuf },
    #[error("{}: {message}", .path.display())]
    Index { path: PathBuf, message: String },
    /// Boxed so that `PipelineError` stays under clippy's `result_large_err` size limit.
    #[error(transparent)]
    Overlay(Box<OverlayError>),
    #[error("{}: {source}", .path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("consistency check failed: {0}")]
    Internal(String),
    #[error("--first-frame {first} is after --last-frame {last}")]
    RegionInvalid { first: u64, last: u64 },
    #[error("--first-frame {first} is past the last frame; the input has {frames_in_file} frames")]
    RegionOutOfRange { first: u64, frames_in_file: u64 },
}

impl PipelineError {
    /// The process exit code for this error: 2 for a usage or configuration error, 1 otherwise.
    pub fn exit_code(&self) -> u8 {
        match self {
            PipelineError::InputMissing { .. }
            | PipelineError::OutputIsInput { .. }
            | PipelineError::OutputExists { .. }
            | PipelineError::OutputClash { .. }
            | PipelineError::Overlay(_)
            | PipelineError::RegionInvalid { .. }
            | PipelineError::RegionOutOfRange { .. } => 2,
            PipelineError::Io { .. } | PipelineError::Internal(_) | PipelineError::Index { .. } => {
                1
            }
        }
    }
}

/// Loads the built-in specs, or the built-in specs plus the overlays in `overlay_dir`.
pub fn load_registry(overlay_dir: Option<&Path>) -> Result<SpecRegistry, PipelineError> {
    match overlay_dir {
        Some(dir) => {
            SpecRegistry::with_overlay_dir(dir).map_err(|err| PipelineError::Overlay(Box::new(err)))
        }
        None => SpecRegistry::builtin()
            .map_err(|err| PipelineError::Overlay(Box::new(OverlayError::from(err)))),
    }
}

/// Runs the clean pipeline on `input`, writing the outputs into `out_dir`.
///
/// A run that stops on a file-level fault returns `Ok` with `complete` false. The outputs are
/// still written, and `run.json` records the stop. Errors before any output is renamed leave
/// the `.partial` files in place for inspection, and the next run deletes them.
pub fn run_clean(
    input: &Path,
    out_dir: &Path,
    opts: &CleanOptions,
) -> Result<RunSummary, PipelineError> {
    run(input, out_dir, opts, None)
}

/// Decodes the frames of `range` from `input` and writes the clean outputs for them into `out_dir`.
/// Frames outside the range are read and counted, but not written. A range whose last frame is
/// before its first frame fails with `RegionInvalid`, before `out_dir` is created. A first frame
/// past the last frame fails with `RegionOutOfRange` once the input has been walked. The run then
/// removes the `.partial` files it created and leaves every earlier output, `run.json` included,
/// as it was.
pub fn run_extract(
    input: &Path,
    out_dir: &Path,
    opts: &CleanOptions,
    range: FrameRange,
) -> Result<RunSummary, PipelineError> {
    if let Some(last) = range.last {
        if last < range.first {
            return Err(PipelineError::RegionInvalid {
                first: range.first,
                last,
            });
        }
    }
    run(input, out_dir, opts, Some(range))
}

/// The body of [`run_clean`] and [`run_extract`]. A `range` of None decodes the whole input.
fn run(
    input: &Path,
    out_dir: &Path,
    opts: &CleanOptions,
    range: Option<FrameRange>,
) -> Result<RunSummary, PipelineError> {
    let started = Instant::now();
    let input_bytes = input_len(input)?;
    fs::create_dir_all(out_dir).map_err(|err| io_at(out_dir, err))?;
    let outputs = Outputs::new(out_dir, opts);
    let finals = outputs.finals();
    check_outputs(input, &finals, opts.force)?;
    let registry = load_registry(opts.overlay_dir.as_deref())?;
    remove_run_partials(&outputs)?;

    let (header, opened) = open(input)?;
    let max_fault_bytes = opts.max_fault_bytes.unwrap_or(DEFAULT_MAX_BYTES);
    let max_envelope_bytes = opts
        .max_envelope_bytes
        .unwrap_or(DEFAULT_MAX_ENVELOPE_BYTES);
    let mut sinks = Sinks::for_clean(&outputs, &header, max_fault_bytes, max_envelope_bytes)?;
    sinks.open_index(opts, input, input_bytes, &registry)?;
    let counts = Counts::new(
        max_fault_bytes,
        outputs.envelopes.is_some().then_some(max_envelope_bytes),
    );
    let mut pipeline = Pipeline::new(
        &registry,
        input,
        header.linktype,
        sinks,
        counts,
        range,
        opts.threads.min(MAX_THREADS),
    );
    let stop = match pipeline.read(opened) {
        Ok(stop) => stop,
        // A usage error found only after the walk: nothing was decoded, so the new .partial
        // files are removed and every earlier output, run.json included, is left as it was.
        Err(err @ PipelineError::RegionOutOfRange { .. }) => {
            drop(pipeline);
            remove_run_partials(&outputs)?;
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    let Pipeline {
        mut counts,
        mut sinks,
        region,
        ..
    } = pipeline;
    sinks.fill(&mut counts);
    // The summary is checked before any output is renamed, so a failed check leaves no run.json.
    let mut summary = summarize(counts, stop, input_bytes, &registry, started)?;
    if let Some(range) = range {
        summary.region = Some(region_of(region, range, input, input_bytes)?);
    }
    // With force, the old run.json goes just before the first output is renamed. A run that
    // fails earlier keeps it, and the outputs it lists are still unchanged.
    if opts.force {
        remove_if_exists(&outputs.run)?;
    }
    // The index is finished before run.json is written. It is not listed in run.json outputs.
    sinks.finish_index(&mut summary)?;
    let written = sinks.finish(opts.force)?;

    let mut outputs_record = BTreeMap::new();
    for (name, path) in &written {
        outputs_record.insert(name.clone(), sha256_file(path)?);
    }
    let summary_bytes = serde_json::to_vec_pretty(&summary).map_err(internal)?;
    write_atomic(&outputs.summary, &summary_bytes, opts.force)?;
    outputs_record.insert(SUMMARY_NAME.to_string(), record_of(&summary_bytes));

    // An extract run does not hash the whole input: its region hash covers only the decoded bytes.
    let input_record = match range {
        Some(_) => None,
        None => Some(sha256_file(input)?),
    };
    let manifest = Manifest {
        run: &summary,
        input: input_record,
        outputs: outputs_record,
    };
    let run_bytes = serde_json::to_vec_pretty(&manifest).map_err(internal)?;
    write_atomic(&outputs.run, &run_bytes, opts.force)?;
    Ok(summary)
}

/// Writes every envelope of `input` to the NDJSON file `ndjson`. No other output is written.
/// Fails with `OutputExists` when `ndjson` already exists.
pub fn run_decode(input: &Path, ndjson: &Path) -> Result<RunSummary, PipelineError> {
    let started = Instant::now();
    let input_bytes = input_len(input)?;
    let finals = vec![ndjson.to_path_buf()];
    check_outputs(input, &finals, false)?;
    let registry = load_registry(None)?;
    remove_partials(&finals)?;

    let (header, opened) = open(input)?;
    // Decode has no byte budget: every envelope is written, so no line is refused.
    let sinks = Sinks::for_decode(ndjson, u64::MAX)?;
    let counts = Counts::new(u64::MAX, Some(u64::MAX));
    let mut pipeline = Pipeline::new(&registry, input, header.linktype, sinks, counts, None, 1);
    let stop = pipeline.read(opened)?;
    let Pipeline {
        mut counts, sinks, ..
    } = pipeline;
    sinks.fill(&mut counts);
    let summary = summarize(counts, stop, input_bytes, &registry, started)?;
    sinks.finish(false)?;
    Ok(summary)
}

/// The final output paths of one run.
struct Outputs {
    clean: PathBuf,
    quarantine: PathBuf,
    faults: PathBuf,
    summary: PathBuf,
    run: PathBuf,
    envelopes: Option<PathBuf>,
    #[cfg(feature = "index")]
    index: Option<PathBuf>,
}

impl Outputs {
    fn new(out_dir: &Path, opts: &CleanOptions) -> Outputs {
        Outputs {
            clean: out_dir.join(CLEAN_NAME),
            quarantine: out_dir.join(QUARANTINE_NAME),
            faults: out_dir.join(FAULTS_NAME),
            summary: out_dir.join(SUMMARY_NAME),
            run: out_dir.join(RUN_NAME),
            envelopes: opts.envelopes.clone(),
            #[cfg(feature = "index")]
            index: opts.index.clone(),
        }
    }

    fn finals(&self) -> Vec<PathBuf> {
        let mut paths = vec![
            self.clean.clone(),
            self.quarantine.clone(),
            self.faults.clone(),
            self.summary.clone(),
            self.run.clone(),
        ];
        paths.extend(self.envelopes.iter().cloned());
        #[cfg(feature = "index")]
        paths.extend(self.index.iter().cloned());
        paths
    }
}

/// The counters of one run. Each field is a running total, never a list.
#[derive(Default)]
struct Counts {
    frames_in: u64,
    clean_cat021: u64,
    passthrough: u64,
    quarantined: u64,
    records: RecordsByStatus,
    faults: BTreeMap<String, u64>,
    faults_out: FaultsOutput,
    /// True when envelopes.ndjson is written, so `envelopes_out` is reported.
    envelopes_file: bool,
    envelopes_out: EnvelopesOutput,
}

impl Counts {
    /// Counters for a run whose faults.jsonl has `max_fault_bytes` and whose envelopes.ndjson, when
    /// there is one, has `max_envelope_bytes`.
    fn new(max_fault_bytes: u64, max_envelope_bytes: Option<u64>) -> Counts {
        Counts {
            faults_out: FaultsOutput {
                max_bytes: max_fault_bytes,
                frame_line_cap: FRAME_LINE_CAP,
                ..FaultsOutput::default()
            },
            envelopes_file: max_envelope_bytes.is_some(),
            envelopes_out: EnvelopesOutput {
                max_bytes: max_envelope_bytes.unwrap_or(DEFAULT_MAX_ENVELOPE_BYTES),
                ..EnvelopesOutput::default()
            },
            ..Counts::default()
        }
    }
}

/// One output, with the name it is listed under in `run.json`.
struct Sink<T> {
    name: String,
    path: PathBuf,
    out: T,
}

impl<T> Sink<T> {
    fn open(
        name: String,
        path: &Path,
        open: impl FnOnce(&Path) -> io::Result<T>,
    ) -> Result<Sink<T>, PipelineError> {
        let out = open(path).map_err(|err| io_at(path, err))?;
        Ok(Sink {
            name,
            path: path.to_path_buf(),
            out,
        })
    }
}

/// The writers of one run. A decode run has only `envelopes`.
struct Sinks {
    clean: Option<Sink<PcapOut>>,
    quarantine: Option<Sink<PcapOut>>,
    faults: Option<Sink<EnvelopeWriter>>,
    envelopes: Option<Sink<EnvelopeWriter>>,
    /// The track index, when `--index` was given.
    #[cfg(feature = "index")]
    index: Option<Sink<IndexWriter>>,
}

impl Sinks {
    fn for_clean(
        outputs: &Outputs,
        header: &FileHeader,
        max_fault_bytes: u64,
        max_envelope_bytes: u64,
    ) -> Result<Sinks, PipelineError> {
        let envelopes = match &outputs.envelopes {
            Some(path) => Some(Sink::open(file_name_of(path), path, |path| {
                EnvelopeWriter::create(path, max_envelope_bytes)
            })?),
            None => None,
        };
        Ok(Sinks {
            clean: Some(Sink::open(
                CLEAN_NAME.to_string(),
                &outputs.clean,
                |path| PcapOut::create(path, header),
            )?),
            quarantine: Some(Sink::open(
                QUARANTINE_NAME.to_string(),
                &outputs.quarantine,
                |path| PcapOut::create(path, header),
            )?),
            faults: Some(Sink::open(
                FAULTS_NAME.to_string(),
                &outputs.faults,
                |path| EnvelopeWriter::create(path, max_fault_bytes),
            )?),
            envelopes,
            #[cfg(feature = "index")]
            index: None,
        })
    }

    fn for_decode(ndjson: &Path, max_envelope_bytes: u64) -> Result<Sinks, PipelineError> {
        Ok(Sinks {
            clean: None,
            quarantine: None,
            faults: None,
            envelopes: Some(Sink::open(file_name_of(ndjson), ndjson, |path| {
                EnvelopeWriter::create(path, max_envelope_bytes)
            })?),
            #[cfg(feature = "index")]
            index: None,
        })
    }

    /// Creates the track index when `opts.index` is set. It is created after the other sinks.
    #[cfg(feature = "index")]
    fn open_index(
        &mut self,
        opts: &CleanOptions,
        input: &Path,
        input_bytes: u64,
        registry: &SpecRegistry,
    ) -> Result<(), PipelineError> {
        let Some(path) = &opts.index else {
            return Ok(());
        };
        // IndexWriter::create refuses an existing file, so --force removes the old index first.
        if opts.force {
            remove_if_exists(path)?;
        }
        let source_file = file_name_of(input);
        let writer = IndexWriter::create(path, &source_file, input_bytes, &spec_rev_of(registry))
            .map_err(|err| index_error(path, err))?;
        self.index = Some(Sink {
            name: file_name_of(path),
            path: path.clone(),
            out: writer,
        });
        Ok(())
    }

    #[cfg(not(feature = "index"))]
    fn open_index(
        &mut self,
        _opts: &CleanOptions,
        _input: &Path,
        _input_bytes: u64,
        _registry: &SpecRegistry,
    ) -> Result<(), PipelineError> {
        Ok(())
    }

    /// Finishes the track index, if one is open, with the run's `complete` flag. Its counts go to
    /// `summary`. Run this before run.json is written.
    #[cfg(feature = "index")]
    fn finish_index(&mut self, summary: &mut RunSummary) -> Result<(), PipelineError> {
        let Some(index) = self.index.take() else {
            return Ok(());
        };
        let Sink { path, out, .. } = index;
        let output = out
            .finish(summary.complete)
            .map_err(|err| index_error(&path, err))?;
        summary.index_output = Some(output);
        Ok(())
    }

    #[cfg(not(feature = "index"))]
    fn finish_index(&mut self, _summary: &mut RunSummary) -> Result<(), PipelineError> {
        Ok(())
    }

    /// Copies the byte count and the budget refusals of each envelope writer into `counts`.
    fn fill(&self, counts: &mut Counts) {
        if let Some(sink) = &self.faults {
            let refused = sink.out.refused_at_frame();
            counts.faults_out.bytes_written = sink.out.bytes_written();
            counts.faults_out.budget_reached = refused.is_some();
            counts.faults_out.budget_reached_at_frame = refused;
        }
        if let Some(sink) = &self.envelopes {
            let refused = sink.out.refused_at_frame();
            counts.envelopes_out.bytes_written = sink.out.bytes_written();
            counts.envelopes_out.budget_reached = refused.is_some();
            counts.envelopes_out.budget_reached_at_frame = refused;
        }
    }

    /// Renames every output to its final name, in the order envelopes, faults, quarantine, clean.
    /// Returns the name and path of each renamed output. With `force`, an old file is removed first.
    fn finish(self, force: bool) -> Result<Vec<(String, PathBuf)>, PipelineError> {
        let mut done = Vec::new();
        if let Some(sink) = self.envelopes {
            done.push(commit(sink, force, EnvelopeWriter::finish)?);
        }
        if let Some(sink) = self.faults {
            let expected = sink.out.bytes_written();
            let (name, path) = commit(sink, force, EnvelopeWriter::finish)?;
            let actual = fs::metadata(&path).map_err(|err| io_at(&path, err))?.len();
            if actual != expected {
                return Err(PipelineError::Internal(format!(
                    "{} is {actual} bytes but {expected} bytes were written",
                    path.display()
                )));
            }
            done.push((name, path));
        }
        if let Some(sink) = self.quarantine {
            done.push(commit(sink, force, PcapOut::finish)?);
        }
        if let Some(sink) = self.clean {
            done.push(commit(sink, force, PcapOut::finish)?);
        }
        Ok(done)
    }
}

fn commit<T>(
    sink: Sink<T>,
    force: bool,
    finish: impl FnOnce(T) -> io::Result<()>,
) -> Result<(String, PathBuf), PipelineError> {
    let Sink { name, path, out } = sink;
    if force {
        remove_if_exists(&path)?;
    }
    finish(out).map_err(|err| io_at(&path, err))?;
    Ok((name, path))
}

/// A frame's routing state. Two flags; envelopes are not kept here.
#[derive(Default, Clone, Copy)]
struct FrameState {
    /// True once any fault of the frame has error severity.
    error: bool,
    /// True once the frame has a CAT021 record.
    cat021: bool,
}

/// The envelopes of the frame being read that were offered to faults.jsonl, by status. Counts
/// envelopes past the cap as well, so the cap line can report how many were left out.
#[derive(Default)]
struct FrameLines {
    recovered: u64,
    quarantined: u64,
}

/// The settings that the work on one frame needs. They are fixed for the whole run.
struct WorkCfg<'a> {
    registry: &'a SpecRegistry,
    source: &'a str,
    linktype: i32,
    /// envelopes.ndjson is written.
    envelopes: bool,
    /// faults.jsonl is written.
    faults: bool,
    #[cfg(feature = "index")]
    index: bool,
}

/// Where the line of an envelope goes in faults.jsonl. The frame alone decides it: the byte budget
/// is applied later, when the line is written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FaultsLine {
    /// The envelope does not go to faults.jsonl.
    Skip,
    /// The envelope goes to faults.jsonl, subject to its byte budget.
    Write,
    /// The frame already has `FRAME_LINE_CAP` envelopes of this status, so this one is counted as
    /// suppressed and not written.
    PastCap,
}

/// One serialised envelope line in a [`FrameOut`]. The line is the next `len` bytes of
/// `FrameOut::bytes`, after the lines before it.
struct LineMeta {
    len: usize,
    /// The envelope's `provenance.frame_index`.
    frame: u64,
    faults: FaultsLine,
}

/// Everything one frame produces. It changes no counter and writes no file. `Pipeline::apply`
/// applies it, in frame order.
#[derive(Default)]
struct FrameOut {
    /// The fault codes raised by the frame, one entry per fault.
    codes: Vec<FaultCode>,
    records: RecordsByStatus,
    state: FrameState,
    is_udp: bool,
    /// Index rows in the order the frame made them. Each `seq` is 0 until `apply` sets it.
    #[cfg(feature = "index")]
    rows: Vec<IndexRow>,
    /// The serialised envelope lines of the frame, one after another.
    bytes: Vec<u8>,
    lines: Vec<LineMeta>,
    /// The serialised cap line of the frame, when its envelopes were past the cap.
    cap_line: Option<Vec<u8>>,
}

/// The work on one frame, before its output is applied.
struct FrameWork<'c, 'a> {
    cfg: &'c WorkCfg<'a>,
    out: FrameOut,
    /// The envelopes of this frame that were offered to faults.jsonl, by status.
    lines: FrameLines,
}

/// Reads frames in order and sends each one to its output.
struct Pipeline<'a> {
    registry: &'a SpecRegistry,
    source: Arc<str>,
    linktype: i32,
    sinks: Sinks,
    counts: Counts,
    /// The frames to decode, or None to decode every frame.
    range: Option<FrameRange>,
    /// Worker threads for the frames. 0 or 1 reads on the calling thread.
    threads: usize,
    region: RegionTrack,
    /// Seq of the next index row. It counts only the rows appended to the index.
    #[cfg(feature = "index")]
    index_seq: u64,
}

/// What the reader saw of an extract run's frame region. Filled in while the frames are read.
#[derive(Default)]
struct RegionTrack {
    first_frame: Option<u64>,
    last_frame: Option<u64>,
    frames_skipped: u64,
    start_offset: Option<u64>,
    first_ts_ns: Option<u64>,
    last_ts_ns: Option<u64>,
    /// Byte position just after the last decoded frame, or the stop fault's offset.
    end_offset: Option<u64>,
    ended_at: Option<RegionEnd>,
}

impl RegionTrack {
    /// Records a decoded frame. The first one sets the start of the region.
    fn decoded(&mut self, frame: &Frame) {
        if self.first_frame.is_none() {
            self.first_frame = Some(frame.index);
            self.start_offset = Some(frame.file_offset);
            self.first_ts_ns = Some(frame.ts_ns);
        }
        self.last_frame = Some(frame.index);
        self.last_ts_ns = Some(frame.ts_ns);
    }
}

/// What the reader gave for one run: a reader, or the fault that refused the file.
enum Opened {
    Reader(FrameReader<'static>),
    Refused(Fault),
}

impl<'a> Pipeline<'a> {
    fn new(
        registry: &'a SpecRegistry,
        input: &Path,
        linktype: i32,
        sinks: Sinks,
        counts: Counts,
        range: Option<FrameRange>,
        threads: usize,
    ) -> Self {
        let name = input.file_name().unwrap_or(input.as_os_str());
        Pipeline {
            registry,
            source: Arc::from(name.to_string_lossy().as_ref()),
            linktype,
            sinks,
            counts,
            range,
            threads,
            region: RegionTrack::default(),
            #[cfg(feature = "index")]
            index_seq: 0,
        }
    }

    /// Processes every frame. Returns the file-level fault that stopped reading, if any.
    fn read(&mut self, opened: Opened) -> Result<Option<Fault>, PipelineError> {
        let stop = match opened {
            Opened::Reader(reader) if self.threads <= 1 => self.read_frames(reader)?,
            Opened::Reader(reader) => self.read_threaded(reader)?,
            Opened::Refused(fault) => {
                self.region.ended_at = Some(RegionEnd::StopFault);
                self.region.end_offset = fault.file_offset;
                Some(fault)
            }
        };
        if let Some(fault) = &stop {
            self.count_code(fault);
        }
        if let Some(range) = self.range {
            // Nothing decoded and no stop: the first requested frame is past the end of the input.
            if stop.is_none() && self.region.first_frame.is_none() {
                return Err(PipelineError::RegionOutOfRange {
                    first: range.first,
                    frames_in_file: self
                        .region
                        .frames_skipped
                        .saturating_add(self.counts.frames_in),
                });
            }
        }
        Ok(stop)
    }

    /// Reads frames until the input ends, a fault stops reading, or the last requested frame has
    /// been decoded. Returns the stop fault, if any, and records how the region ended.
    fn read_frames(
        &mut self,
        mut reader: FrameReader<'static>,
    ) -> Result<Option<Fault>, PipelineError> {
        while let Some(item) = reader.next() {
            let frame = match item {
                Ok(frame) => frame,
                Err(fault) => {
                    self.region.ended_at = Some(RegionEnd::StopFault);
                    self.region.end_offset = fault.file_offset;
                    return Ok(Some(fault));
                }
            };
            match self.range {
                None => self.frame(&frame)?,
                Some(range) => {
                    if frame.index < range.first {
                        bump(&mut self.region.frames_skipped);
                        continue;
                    }
                    self.region.decoded(&frame);
                    self.frame(&frame)?;
                    if range.last == Some(frame.index) {
                        self.region.ended_at = Some(RegionEnd::LastFrame);
                        self.region.end_offset = Some(reader.position());
                        return Ok(None);
                    }
                }
            }
        }
        self.region.ended_at = Some(RegionEnd::Eof);
        Ok(None)
    }

    /// Reads the frames of `reader` on `self.threads` worker threads. One reader thread cuts the
    /// frames into batches, the workers run `work_frame` on them, and this thread applies the
    /// results in frame order. The output is the same as the sequential path's.
    fn read_threaded(
        &mut self,
        reader: FrameReader<'static>,
    ) -> Result<Option<Fault>, PipelineError> {
        let threads = self.threads;
        let range = self.range;
        let source = Arc::clone(&self.source);
        let cfg = self.cfg(source.as_ref());
        let end = thread::scope(|scope| -> Result<ReadEnd, PipelineError> {
            let (jobs_tx, jobs_rx) = mpsc::sync_channel::<Job>(threads);
            let jobs_rx = Arc::new(Mutex::new(jobs_rx));
            let order_cap = threads.saturating_mul(2).min(ORDER_QUEUE_MAX);
            let (order_tx, order_rx) = mpsc::sync_channel::<Receiver<BatchOut>>(order_cap);
            let mut workers = Vec::with_capacity(threads);
            for i in 0..threads {
                let jobs = Arc::clone(&jobs_rx);
                let cfg = &cfg;
                let worker = thread::Builder::new()
                    .name(format!("fm-decode-{i}"))
                    .spawn_scoped(scope, move || work_batches(cfg, jobs))
                    .map_err(spawn_failed)?;
                workers.push(worker);
            }
            // Only the workers hold the job receiver now. Once they all stop, the reader's next
            // send on `jobs` fails and the reader stops.
            drop(jobs_rx);
            let reader_thread = thread::Builder::new()
                .name("fm-read".to_string())
                .spawn_scoped(scope, move || {
                    read_batches(reader, range, jobs_tx, order_tx)
                })
                .map_err(spawn_failed)?;
            let written = self.drain(order_rx);
            // `drain` has dropped `order_rx`, so a reader that is still running stops at its next send.
            let read = reader_thread.join();
            let mut workers_panicked = false;
            for worker in workers {
                workers_panicked |= worker.join().is_err();
            }
            let Ok(end) = read else {
                return Err(PipelineError::Internal(
                    "the read thread panicked".to_string(),
                ));
            };
            // A panic is reported ahead of a writer error, which the panic may have caused.
            if workers_panicked {
                return Err(PipelineError::Internal(
                    "a decode worker thread panicked".to_string(),
                ));
            }
            written?;
            if end.aborted {
                return Err(PipelineError::Internal(
                    "decoding stopped early".to_string(),
                ));
            }
            Ok(end)
        })?;
        self.region = end.region;
        Ok(end.stop)
    }

    /// Applies the batches that `order` holds, in the order it holds them, on the calling thread.
    /// A batch with a worker error applies its frames before the error, then returns that error.
    /// `order` is dropped on return, which stops the reader and the workers.
    fn drain(&mut self, order: Receiver<Receiver<BatchOut>>) -> Result<(), PipelineError> {
        while let Ok(pending) = order.recv() {
            let Ok(batch) = pending.recv() else {
                return Err(PipelineError::Internal(
                    "a decode worker stopped before its batch was done".to_string(),
                ));
            };
            for (frame, out) in batch.frames {
                self.apply(&frame, out)?;
            }
            if let Some(message) = batch.error {
                return Err(PipelineError::Internal(message));
            }
        }
        Ok(())
    }

    /// The settings that a frame's work needs. `source` is the input's file name, which the
    /// caller keeps alive for as long as the returned settings are used.
    fn cfg<'c>(&self, source: &'c str) -> WorkCfg<'c>
    where
        'a: 'c,
    {
        WorkCfg {
            registry: self.registry,
            source,
            linktype: self.linktype,
            envelopes: self.sinks.envelopes.is_some(),
            faults: self.sinks.faults.is_some(),
            #[cfg(feature = "index")]
            index: self.sinks.index.is_some(),
        }
    }

    /// Does the work of one frame, then applies its output. Frames must be passed in file order.
    fn frame(&mut self, frame: &Frame) -> Result<(), PipelineError> {
        let out =
            work_frame(&self.cfg(self.source.as_ref()), frame).map_err(PipelineError::Internal)?;
        self.apply(frame, out)
    }

    /// Applies the output of one frame, in frame order. Counts, index rows, envelope lines, the cap
    /// line and the routing all happen here, in the order the single-threaded pipeline used.
    fn apply(&mut self, frame: &Frame, out: FrameOut) -> Result<(), PipelineError> {
        bump(&mut self.counts.frames_in);
        for code in &out.codes {
            self.count_name(*code);
        }
        self.counts.records.add(out.records);
        #[cfg(feature = "index")]
        self.append_rows(out.rows)?;
        self.write_lines(&out.bytes, &out.lines)?;
        if let Some(cap_line) = &out.cap_line {
            self.write_cap_line(cap_line, frame.index)?;
        }
        self.route(frame, out.state, out.is_udp)
    }

    /// Appends the index rows of one frame. Each row gets the next seq value, as it did when the
    /// rows were appended one at a time.
    #[cfg(feature = "index")]
    fn append_rows(&mut self, rows: Vec<IndexRow>) -> Result<(), PipelineError> {
        let Some(index) = self.sinks.index.as_mut() else {
            return Ok(());
        };
        for mut row in rows {
            row.seq = self.index_seq;
            index
                .out
                .append(row)
                .map_err(|err| index_error(&index.path, err))?;
            bump(&mut self.index_seq);
        }
        Ok(())
    }

    /// Writes the envelope lines of one frame, in order. Line `i` is the `len` bytes of `bytes`
    /// after the lines before it.
    fn write_lines(&mut self, bytes: &[u8], lines: &[LineMeta]) -> Result<(), PipelineError> {
        let mut start: usize = 0;
        for meta in lines {
            let end = start.checked_add(meta.len).ok_or_else(|| {
                PipelineError::Internal(format!(
                    "envelope line at byte {start} of length {} overflows",
                    meta.len
                ))
            })?;
            let line = bytes.get(start..end).ok_or_else(|| {
                PipelineError::Internal(format!(
                    "envelope line {start}..{end} is past the {} serialised bytes of its frame",
                    bytes.len()
                ))
            })?;
            self.write_envelope(line, meta)?;
            start = end;
        }
        Ok(())
    }

    /// Writes one envelope line to envelopes.ndjson and to faults.jsonl, as `meta` says. Each byte
    /// budget may refuse the line, and each refusal is counted.
    fn write_envelope(&mut self, line: &[u8], meta: &LineMeta) -> Result<(), PipelineError> {
        if self.sinks.envelopes.is_some() {
            let out = &mut self.counts.envelopes_out;
            bump(&mut out.envelopes);
            if write_line(&mut self.sinks.envelopes, line, meta.frame)? {
                bump(&mut out.envelopes_written);
            } else {
                bump(&mut out.suppressed_by_budget);
            }
        }
        match meta.faults {
            FaultsLine::Skip => {}
            FaultsLine::PastCap => {
                let out = &mut self.counts.faults_out;
                bump(&mut out.envelopes);
                bump(&mut out.suppressed_by_frame_cap);
            }
            FaultsLine::Write => {
                let out = &mut self.counts.faults_out;
                bump(&mut out.envelopes);
                if write_line(&mut self.sinks.faults, line, meta.frame)? {
                    bump(&mut out.envelopes_written);
                    bump(&mut out.lines_written);
                } else {
                    bump(&mut out.suppressed_by_budget);
                }
            }
        }
        Ok(())
    }

    /// Writes the cap line of a frame to faults.jsonl. The cap line goes after the frame's last
    /// envelope, and it is counted apart from the envelopes.
    fn write_cap_line(&mut self, line: &[u8], frame_index: u64) -> Result<(), PipelineError> {
        let out = &mut self.counts.faults_out;
        if write_line(&mut self.sinks.faults, line, frame_index)? {
            bump(&mut out.cap_lines_written);
            bump(&mut out.lines_written);
        } else {
            bump(&mut out.cap_lines_suppressed);
        }
        Ok(())
    }

    fn count_code(&mut self, fault: &Fault) {
        self.count_name(fault.code);
    }

    fn count_name(&mut self, code: FaultCode) {
        let entry = self.counts.faults.entry(code_name(code)).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    /// Writes the frame to quarantine.pcap when it has an error-severity fault, else to clean.pcap.
    /// Its envelopes were already written, and no envelope field depends on this choice.
    fn route(
        &mut self,
        frame: &Frame,
        state: FrameState,
        is_udp: bool,
    ) -> Result<(), PipelineError> {
        if state.error {
            bump(&mut self.counts.quarantined);
            write_frame(&mut self.sinks.quarantine, frame)
        } else {
            if is_udp && state.cat021 {
                bump(&mut self.counts.clean_cat021);
            } else {
                bump(&mut self.counts.passthrough);
            }
            write_frame(&mut self.sinks.clean, frame)
        }
    }
}

/// The per-frame work of one frame. It decides what the frame's envelopes and index rows are, and
/// it keeps the frame's cap counts. It changes no run counter and writes no file.
impl FrameWork<'_, '_> {
    /// Counts one fault in the frame. An error-severity fault marks the frame for quarantine.
    fn count(&mut self, fault: &Fault) {
        self.out.codes.push(fault.code);
        if fault.code.severity() == Severity::Error {
            self.out.state.error = true;
        }
    }

    fn blocks(&mut self, frame: &Frame, datagram: &UdpDatagram<'_>) -> Result<(), String> {
        let source = self.cfg.source;
        let payload = datagram.payload;
        let items = split_datagram(payload, datagram.payload_offset);
        for (block_index, item) in items.into_iter().enumerate() {
            let block_index = u32::try_from(block_index).unwrap_or(u32::MAX);
            match item {
                SplitItem::Padding { fault, .. } => {
                    self.count(&fault);
                }
                SplitItem::Fault { offset, len, fault } => {
                    self.count(&fault);
                    let ctx = BlockCtx {
                        frame: FrameCtx {
                            source_file: source,
                            frame,
                        },
                        udp: datagram,
                        block_index,
                        offset,
                        bytes: span(payload, offset, len),
                    };
                    if let Some(envelope) = Envelope::from_block_fault(&ctx, &fault) {
                        self.offer(frame, &envelope)?;
                    }
                }
                SplitItem::Block { offset, cat, bytes } => {
                    let ctx = BlockCtx {
                        frame: FrameCtx {
                            source_file: source,
                            frame,
                        },
                        udp: datagram,
                        block_index,
                        offset,
                        bytes,
                    };
                    self.decode(&ctx, cat)?;
                }
            }
        }
        Ok(())
    }

    fn decode(&mut self, ctx: &BlockCtx<'_>, cat: u8) -> Result<(), String> {
        let registry = self.cfg.registry;
        match decode_block(registry, cat, ctx.bytes) {
            BlockOutcome::Skipped(fault) => {
                self.count(&fault);
            }
            BlockOutcome::Decoded { records, padding } => {
                if let Some(fault) = padding {
                    self.count(&fault);
                }
                let Some(spec) = registry.get(cat) else {
                    return Ok(());
                };
                for (record_index, outcome) in records.iter().enumerate() {
                    let record_index = u32::try_from(record_index).unwrap_or(u32::MAX);
                    if cat == 21 {
                        self.out.state.cat021 = true;
                    }
                    self.out.records.count(outcome.status);
                    if self.needs_envelope(outcome.status) {
                        let envelope = Envelope::from_record(ctx, spec, record_index, outcome);
                        for fault in &envelope.health.faults {
                            self.count(fault);
                        }
                        self.offer(ctx.frame.frame, &envelope)?;
                    } else {
                        for fault in outcome.record.faults.iter().chain(outcome.faults.iter()) {
                            self.count(fault);
                        }
                        self.index_record(ctx, spec, record_index, outcome);
                    }
                }
            }
        }
        Ok(())
    }

    /// Whether a record needs its full envelope. faults.jsonl takes only RECOVERED and QUARANTINED
    /// envelopes (`is_faults_envelope`), so an OK record needs one only for the envelopes file.
    fn needs_envelope(&self, status: RecordStatus) -> bool {
        self.cfg.envelopes || (self.cfg.faults && status != RecordStatus::Ok)
    }

    /// Takes one envelope of the frame: its index row, and its serialised line when a file takes
    /// it. The byte budgets are not applied here. `apply` applies them when it writes the lines.
    fn offer(&mut self, source_frame: &Frame, envelope: &Envelope) -> Result<(), String> {
        self.index_envelope(source_frame, envelope);
        let to_envelopes = self.cfg.envelopes;
        let to_faults = self.cfg.faults && is_faults_envelope(envelope);
        if !to_envelopes && !to_faults {
            return Ok(());
        }
        let faults = if to_faults {
            // Only RECOVERED and QUARANTINED envelopes reach this point (`is_faults_envelope`).
            let lines = match envelope.health.status {
                HealthStatus::Recovered => &mut self.lines.recovered,
                HealthStatus::Ok | HealthStatus::Quarantined => &mut self.lines.quarantined,
            };
            bump(lines);
            if *lines > FRAME_LINE_CAP {
                FaultsLine::PastCap
            } else {
                FaultsLine::Write
            }
        } else {
            FaultsLine::Skip
        };
        // The line is serialised even when it is past the cap, so a serialise error stops the
        // run whether or not the line would be written.
        let start = self.out.bytes.len();
        push_line(&mut self.out.bytes, envelope).map_err(serialise)?;
        let len = self
            .out
            .bytes
            .len()
            .checked_sub(start)
            .ok_or_else(|| "serialised envelope shrank while it was written".to_string())?;
        self.out.lines.push(LineMeta {
            len,
            frame: envelope.provenance.frame_index,
            faults,
        });
        Ok(())
    }

    /// Makes the cap line of the frame when any of its envelopes were past the cap. The line is
    /// kept in the output, and `apply` writes it after the frame's last envelope.
    fn cap_line(&mut self, frame: &Frame) -> Result<(), String> {
        let suppressed = Suppressed {
            recovered: self.lines.recovered.saturating_sub(FRAME_LINE_CAP),
            quarantined: self.lines.quarantined.saturating_sub(FRAME_LINE_CAP),
        };
        if suppressed.recovered == 0 && suppressed.quarantined == 0 {
            return Ok(());
        }
        let ctx = FrameCtx {
            source_file: self.cfg.source,
            frame,
        };
        let envelope = Envelope::lines_suppressed(&ctx, suppressed);
        let mut line = Vec::new();
        push_line(&mut line, &envelope).map_err(serialise)?;
        self.out.cap_line = Some(line);
        Ok(())
    }

    /// Adds the index row of a record envelope to the frame's rows. A block-level fault has no row.
    /// The seq value is 0 here, and `apply` sets it.
    #[cfg(feature = "index")]
    fn index_envelope(&mut self, source_frame: &Frame, envelope: &Envelope) {
        if !self.cfg.index {
            return;
        }
        if let Some(row) = IndexRow::from_envelope(0, source_frame, envelope) {
            self.out.rows.push(row);
        }
    }

    #[cfg(not(feature = "index"))]
    fn index_envelope(&mut self, _source_frame: &Frame, _envelope: &Envelope) {}

    /// Adds the index row of a record that needs no envelope. The row equals the one
    /// `index_envelope` gives for the envelope of the same record. Its seq value is 0 here.
    #[cfg(feature = "index")]
    fn index_record(
        &mut self,
        ctx: &BlockCtx<'_>,
        spec: &RegisteredSpec,
        record_index: u32,
        outcome: &RecordOutcome,
    ) {
        if !self.cfg.index {
            return;
        }
        let row = IndexRow::from_record(0, ctx, spec, record_index, outcome);
        self.out.rows.push(row);
    }

    #[cfg(not(feature = "index"))]
    fn index_record(
        &mut self,
        _ctx: &BlockCtx<'_>,
        _spec: &RegisteredSpec,
        _record_index: u32,
        _outcome: &RecordOutcome,
    ) {
    }
}

/// A batch of frames for one worker. The worker sends its result on `done`, which takes one result.
struct Job {
    frames: Vec<Frame>,
    done: SyncSender<BatchOut>,
}

/// What a worker made of one batch. `frames` holds the frames that were done, with their output, in
/// frame order. `error` is set when `work_frame` failed on a frame; that frame and the frames after
/// it are not in `frames`.
struct BatchOut {
    frames: Vec<(Frame, FrameOut)>,
    error: Option<String>,
}

/// What the reader thread returns when it stops.
struct ReadEnd {
    /// The file-level fault that stopped reading, if any.
    stop: Option<Fault>,
    region: RegionTrack,
    /// True when a channel closed before the reader had finished. The writer or the workers had
    /// stopped, so the frames after that point were not decoded.
    aborted: bool,
}

/// The reader thread of the threaded path. It reads frames as `read_frames` does, applies the
/// extract range, and sends the frames to the workers in batches. The result receiver of each batch
/// goes to `order`, in batch order.
fn read_batches(
    mut reader: FrameReader<'static>,
    range: Option<FrameRange>,
    jobs: SyncSender<Job>,
    order: SyncSender<Receiver<BatchOut>>,
) -> ReadEnd {
    let mut end = ReadEnd {
        stop: None,
        region: RegionTrack::default(),
        aborted: false,
    };
    let mut frames: Vec<Frame> = Vec::new();
    let mut batch_bytes: usize = 0;
    loop {
        let frame = match reader.next() {
            None => {
                end.region.ended_at = Some(RegionEnd::Eof);
                break;
            }
            Some(Ok(frame)) => frame,
            Some(Err(fault)) => {
                end.region.ended_at = Some(RegionEnd::StopFault);
                end.region.end_offset = fault.file_offset;
                end.stop = Some(fault);
                break;
            }
        };
        let is_last = match range {
            None => false,
            Some(range) => {
                if frame.index < range.first {
                    bump(&mut end.region.frames_skipped);
                    continue;
                }
                end.region.decoded(&frame);
                range.last == Some(frame.index)
            }
        };
        batch_bytes = batch_bytes.saturating_add(frame.data.len());
        frames.push(frame);
        if is_last {
            end.region.ended_at = Some(RegionEnd::LastFrame);
            end.region.end_offset = Some(reader.position());
            break;
        }
        if frames.len() >= BATCH_FRAMES || batch_bytes >= BATCH_BYTES {
            if !send_batch(&mut frames, &jobs, &order) {
                end.aborted = true;
                return end;
            }
            batch_bytes = 0;
        }
    }
    end.aborted = !send_batch(&mut frames, &jobs, &order);
    end
}

/// Sends the pending frames to a worker as one job, and the job's result receiver to the writer.
/// Sends nothing for an empty batch. Returns false when a channel is closed.
fn send_batch(
    frames: &mut Vec<Frame>,
    jobs: &SyncSender<Job>,
    order: &SyncSender<Receiver<BatchOut>>,
) -> bool {
    if frames.is_empty() {
        return true;
    }
    let (done, pending) = mpsc::sync_channel(1);
    let job = Job {
        frames: std::mem::take(frames),
        done,
    };
    jobs.send(job).is_ok() && order.send(pending).is_ok()
}

/// A worker thread of the threaded path. It takes jobs until the job channel closes, runs
/// `work_frame` on each frame in order, and sends the batch's result.
fn work_batches(cfg: &WorkCfg<'_>, jobs: Arc<Mutex<Receiver<Job>>>) {
    loop {
        // The lock covers only the receive, so the other workers can take a job while this one works.
        let received = match jobs.lock() {
            Ok(rx) => rx.recv(),
            // Another worker panicked while it held the lock.
            Err(_) => return,
        };
        let Ok(Job { frames, done }) = received else {
            return;
        };
        let mut batch = BatchOut {
            frames: Vec::with_capacity(frames.len()),
            error: None,
        };
        for frame in frames {
            match work_frame(cfg, &frame) {
                Ok(out) => batch.frames.push((frame, out)),
                Err(message) => {
                    batch.error = Some(message);
                    break;
                }
            }
        }
        // The writer has stopped if its receiver is gone. Then no result is wanted.
        if done.send(batch).is_err() {
            return;
        }
    }
}

/// The error for a thread that could not be started.
fn spawn_failed(err: io::Error) -> PipelineError {
    PipelineError::Internal(format!("could not start a thread: {err}"))
}

/// Does the work of one frame: decodes it, raises its fault codes, and makes its envelope lines and
/// cap line. It reads only `cfg` and `frame`, so the work for several frames could run in any order.
fn work_frame(cfg: &WorkCfg<'_>, frame: &Frame) -> Result<FrameOut, String> {
    let mut work = FrameWork {
        cfg,
        out: FrameOut::default(),
        lines: FrameLines::default(),
    };
    let is_udp = match udp_of(frame, cfg.linktype) {
        FrameOutcome::Udp(datagram) => {
            work.blocks(frame, &datagram)?;
            true
        }
        FrameOutcome::Passthrough => false,
        FrameOutcome::Fault(fault) => {
            work.count(&fault);
            let ctx = FrameCtx {
                source_file: cfg.source,
                frame,
            };
            if let Some(envelope) = Envelope::from_frame_fault(&ctx, &fault) {
                work.offer(frame, &envelope)?;
            }
            false
        }
    };
    work.out.is_udp = is_udp;
    work.cap_line(frame)?;
    Ok(work.out)
}

/// The envelope lines of one frame, as `clean --envelopes` writes them (record envelopes and fault envelopes). Each line is returned without its line end.
pub fn frame_envelope_lines(
    registry: &SpecRegistry,
    source: &str,
    linktype: i32,
    frame: &Frame,
) -> Result<Vec<Vec<u8>>, String> {
    let cfg = WorkCfg {
        registry,
        source,
        linktype,
        envelopes: true,
        faults: false,
        #[cfg(feature = "index")]
        index: false,
    };
    let out = work_frame(&cfg, frame)?;
    let mut lines = Vec::with_capacity(out.lines.len());
    let mut start: usize = 0;
    for meta in &out.lines {
        let end = start.checked_add(meta.len).ok_or_else(|| {
            format!(
                "envelope line at byte {start} of length {} overflows",
                meta.len
            )
        })?;
        let line = out.bytes.get(start..end).ok_or_else(|| {
            format!(
                "envelope line {start}..{end} is past the {} serialised bytes of its frame",
                out.bytes.len()
            )
        })?;
        // `push_line` ends every line with a newline. The caller gets the line without it.
        let body = line
            .strip_suffix(b"\n")
            .ok_or_else(|| format!("envelope line {start}..{end} has no line end"))?;
        lines.push(body.to_vec());
        start = end;
    }
    Ok(lines)
}

impl RecordsByStatus {
    fn count(&mut self, status: RecordStatus) {
        match status {
            RecordStatus::Ok => bump(&mut self.ok),
            RecordStatus::Recovered => bump(&mut self.recovered),
            RecordStatus::Quarantined => bump(&mut self.quarantined),
        }
    }

    /// Adds `other` to each count. Each sum saturates at `u64::MAX`.
    fn add(&mut self, other: RecordsByStatus) {
        self.ok = self.ok.saturating_add(other.ok);
        self.recovered = self.recovered.saturating_add(other.recovered);
        self.quarantined = self.quarantined.saturating_add(other.quarantined);
    }
}

fn summarize(
    counts: Counts,
    stop: Option<Fault>,
    input_bytes: u64,
    registry: &SpecRegistry,
    started: Instant,
) -> Result<RunSummary, PipelineError> {
    let accounted = counts
        .clean_cat021
        .checked_add(counts.passthrough)
        .and_then(|sum| sum.checked_add(counts.quarantined));
    if accounted != Some(counts.frames_in) {
        return Err(PipelineError::Internal(format!(
            "frames_in {} does not equal clean {} + passthrough {} + quarantined {}",
            counts.frames_in, counts.clean_cat021, counts.passthrough, counts.quarantined
        )));
    }
    check_output_counts(&counts)?;
    let unframed_tail = match stop.as_ref().and_then(|fault| fault.file_offset) {
        Some(offset) => {
            let length = input_bytes.checked_sub(offset).ok_or_else(|| {
                PipelineError::Internal(format!(
                    "stop offset {offset} is past the end of the {input_bytes} byte input"
                ))
            })?;
            Some(Tail { offset, length })
        }
        None => None,
    };
    Ok(RunSummary {
        frames_in: counts.frames_in,
        frames_clean_cat021: counts.clean_cat021,
        frames_passthrough: counts.passthrough,
        frames_quarantined: counts.quarantined,
        records_by_status: counts.records,
        faults_by_code: counts.faults,
        spec_rev: spec_rev_of(registry),
        overlays: u64::try_from(registry.overlays().len()).unwrap_or(u64::MAX),
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        complete: stop.is_none(),
        unframed_tail,
        stop_fault: stop,
        faults_output: counts.faults_out,
        envelopes_output: counts.envelopes_file.then_some(counts.envelopes_out),
        region: None,
        #[cfg(feature = "index")]
        index_output: None,
    })
}

/// The spec revision of the CAT021 spec, as written to summary.json and the index.
fn spec_rev_of(registry: &SpecRegistry) -> String {
    registry
        .get(21)
        .map(|spec| spec.spec_rev.clone())
        .unwrap_or_default()
}

/// The spec revision of the registry, as recorded in `index_meta.spec_rev`.
pub fn spec_rev(registry: &SpecRegistry) -> String {
    spec_rev_of(registry)
}

/// Checks the frame cap and byte budget counts of both outputs against each other.
fn check_output_counts(counts: &Counts) -> Result<(), PipelineError> {
    let f = &counts.faults_out;
    check_partition(
        "faults.jsonl envelopes",
        f.envelopes,
        &[
            f.envelopes_written,
            f.suppressed_by_frame_cap,
            f.suppressed_by_budget,
        ],
    )?;
    check_partition(
        "faults.jsonl lines",
        f.lines_written,
        &[f.envelopes_written, f.cap_lines_written],
    )?;
    let refused = f
        .suppressed_by_budget
        .saturating_add(f.cap_lines_suppressed)
        > 0;
    if f.budget_reached != refused {
        return Err(PipelineError::Internal(format!(
            "faults.jsonl budget_reached is {} but {refused} lines were refused",
            f.budget_reached
        )));
    }
    if counts.envelopes_file {
        let e = &counts.envelopes_out;
        check_partition(
            "envelopes.ndjson envelopes",
            e.envelopes,
            &[e.envelopes_written, e.suppressed_by_budget],
        )?;
    }
    Ok(())
}

/// The `run.json` document: the summary fields, the input hash, and each output's hash.
#[derive(Serialize)]
struct Manifest<'a> {
    #[serde(flatten)]
    run: &'a RunSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    input: Option<FileRecord>,
    outputs: BTreeMap<String, FileRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct FileRecord {
    bytes: u64,
    sha256: String,
}

fn open(input: &Path) -> Result<(FileHeader, Opened), PipelineError> {
    let file = File::open(input).map_err(|err| io_at(input, err))?;
    match FrameReader::new(file) {
        Ok(reader) => Ok((reader.header().clone(), Opened::Reader(reader))),
        Err(fault) => Ok((fallback_header(), Opened::Refused(fault))),
    }
}

/// The header written when the input is refused. No frame is read, so the input's own header is
/// unknown. This is a classic little-endian nanosecond header with Ethernet link type.
fn fallback_header() -> FileHeader {
    FileHeader {
        big_endian: false,
        nanosecond: true,
        version_major: 2,
        version_minor: 4,
        thiszone: 0,
        sigfigs: 0,
        snaplen: 65_535,
        linktype: 1,
    }
}

fn input_len(input: &Path) -> Result<u64, PipelineError> {
    match fs::metadata(input) {
        Ok(meta) => Ok(meta.len()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Err(PipelineError::InputMissing {
            path: input.to_path_buf(),
        }),
        Err(err) => Err(io_at(input, err)),
    }
}

/// Refuses outputs that would overwrite the input, that resolve to one file, or that already
/// exist (unless `force`). Each final path and its `.partial` path count as outputs, because a run
/// deletes leftover `.partial` files. The input check runs before any file is deleted, and it
/// applies even with `force`.
fn check_outputs(input: &Path, finals: &[PathBuf], force: bool) -> Result<(), PipelineError> {
    let mut seen: Vec<PathBuf> = Vec::with_capacity(finals.len().saturating_mul(2));
    for path in finals {
        let partial = partial_path_of(path);
        for candidate in [path, &partial] {
            if names_input(input, candidate)? {
                return Err(PipelineError::OutputIsInput {
                    path: candidate.clone(),
                });
            }
            let target = clash_key(canonical_target(candidate)?);
            if seen.contains(&target) {
                return Err(PipelineError::OutputClash {
                    path: candidate.clone(),
                });
            }
            seen.push(target);
        }
    }
    if !force {
        for path in finals {
            if fs::symlink_metadata(path).is_ok() {
                return Err(PipelineError::OutputExists { path: path.clone() });
            }
        }
    }
    Ok(())
}

/// True when `candidate` names the file `input`. The canonical paths are compared first. An existing
/// candidate is then compared by `same_file`, which is case-insensitive on Windows, so a case
/// variant of the input name (the same file on NTFS) is still refused.
fn names_input(input: &Path, candidate: &Path) -> Result<bool, PipelineError> {
    let input_canon = fs::canonicalize(input).map_err(|err| io_at(input, err))?;
    if canonical_target(candidate)? == input_canon {
        return Ok(true);
    }
    let exists = match fs::symlink_metadata(candidate) {
        Ok(_) => true,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => return Err(io_at(candidate, err)),
    };
    if !exists {
        return Ok(false);
    }
    // A candidate that cannot be resolved (a dangling link) cannot be the input, which exists.
    let Ok(existing) = fs::canonicalize(candidate) else {
        return Ok(false);
    };
    if existing == input_canon {
        return Ok(true);
    }
    same_file(&input_canon, &existing)
}

/// True when both canonical paths are the same file. Windows file identity (volume serial number
/// and file index) is unstable in this toolchain, so the lowercase paths are compared. NTFS is
/// case-insensitive, so two names that differ only in case name one file.
#[cfg(windows)]
fn same_file(a: &Path, b: &Path) -> Result<bool, PipelineError> {
    Ok(a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase())
}

/// True when both paths are the same file, by device and inode.
#[cfg(not(windows))]
fn same_file(a: &Path, b: &Path) -> Result<bool, PipelineError> {
    use std::os::unix::fs::MetadataExt;
    let meta_a = fs::metadata(a).map_err(|err| io_at(a, err))?;
    let meta_b = fs::metadata(b).map_err(|err| io_at(b, err))?;
    Ok(meta_a.dev() == meta_b.dev() && meta_a.ino() == meta_b.ino())
}

/// The canonical directory of `path` joined with its file name. The file itself may not exist yet.
fn canonical_target(path: &Path) -> Result<PathBuf, PipelineError> {
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let name = path.file_name().ok_or_else(|| {
        io_at(
            path,
            io::Error::new(io::ErrorKind::InvalidInput, "output path has no file name"),
        )
    })?;
    let dir = fs::canonicalize(dir).map_err(|err| io_at(dir, err))?;
    Ok(dir.join(name))
}

/// The form in which two output paths are compared for a clash. Windows file names are
/// case-insensitive, so the lowercase path is the key there.
fn clash_key(target: PathBuf) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(target.to_string_lossy().to_lowercase())
    } else {
        target
    }
}

fn remove_partials(finals: &[PathBuf]) -> Result<(), PipelineError> {
    for path in finals {
        remove_if_exists(&partial_path_of(path))?;
    }
    Ok(())
}

/// [`remove_partials`] for every output of a clean or extract run, and the index's DuckDB
/// write-ahead log too.
fn remove_run_partials(outputs: &Outputs) -> Result<(), PipelineError> {
    remove_partials(&outputs.finals())?;
    #[cfg(feature = "index")]
    if let Some(index) = &outputs.index {
        for path in partial_paths(index) {
            remove_if_exists(&path)?;
        }
    }
    Ok(())
}

/// Maps an index error to a pipeline error for the index file at `index`. A file that already
/// exists is a usage error, as it is for every other output.
#[cfg(feature = "index")]
fn index_error(index: &Path, err: IndexError) -> PipelineError {
    match err {
        IndexError::Exists { path } => PipelineError::OutputExists { path },
        // A database message already names its own file, so only the message is kept.
        IndexError::Db { message, .. } => PipelineError::Index {
            path: index.to_path_buf(),
            message,
        },
        other => PipelineError::Index {
            path: index.to_path_buf(),
            message: other.to_string(),
        },
    }
}

fn remove_if_exists(path: &Path) -> Result<(), PipelineError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_at(path, err)),
    }
}

/// Writes `bytes` to `<final_path>.partial`, then renames it. With `force`, an old file at
/// `final_path` is removed first.
fn write_atomic(final_path: &Path, bytes: &[u8], force: bool) -> Result<(), PipelineError> {
    let partial = partial_path_of(final_path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial)
        .map_err(|err| io_at(&partial, err))?;
    file.write_all(bytes).map_err(|err| io_at(&partial, err))?;
    file.sync_all().map_err(|err| io_at(&partial, err))?;
    drop(file);
    if force {
        remove_if_exists(final_path)?;
    }
    fs::rename(&partial, final_path).map_err(|err| io_at(final_path, err))
}

fn record_of(bytes: &[u8]) -> FileRecord {
    FileRecord {
        bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        sha256: hex(&Sha256::digest(bytes)),
    }
}

/// Hashes a file by reading it in fixed-size chunks.
fn sha256_file(path: &Path) -> Result<FileRecord, PipelineError> {
    let mut file = File::open(path).map_err(|err| io_at(path, err))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; HASH_BUF_BYTES];
    let mut bytes: u64 = 0;
    loop {
        let read = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(io_at(path, err)),
        };
        hasher.update(buf.get(..read).unwrap_or(&[]));
        bytes = bytes.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }
    Ok(FileRecord {
        bytes,
        sha256: hex(&hasher.finalize()),
    })
}

/// Builds the `region` record of an extract run from what the reader saw. The hash covers the
/// input bytes that the decoded frames span.
fn region_of(
    track: RegionTrack,
    range: FrameRange,
    input: &Path,
    input_bytes: u64,
) -> Result<Region, PipelineError> {
    let ended_at = track.ended_at.ok_or_else(|| {
        PipelineError::Internal("the end of the frame region was not recorded".to_string())
    })?;
    let end_offset = match ended_at {
        RegionEnd::Eof => Some(input_bytes),
        RegionEnd::LastFrame | RegionEnd::StopFault => track.end_offset,
    };
    let sha256 = match (track.start_offset, end_offset) {
        (Some(start), Some(end)) => {
            let length = end.checked_sub(start).ok_or_else(|| {
                PipelineError::Internal(format!(
                    "region end {end} is before its start {start} in {}",
                    input.display()
                ))
            })?;
            Some(sha256_range(input, start, length)?)
        }
        _ => None,
    };
    Ok(Region {
        first_frame_requested: range.first,
        last_frame_requested: range.last,
        first_frame: track.first_frame,
        last_frame: track.last_frame,
        frames_skipped: track.frames_skipped,
        start_offset: track.start_offset,
        end_offset,
        first_ts_ns: track.first_ts_ns.map(|ts| ts.to_string()),
        last_ts_ns: track.last_ts_ns.map(|ts| ts.to_string()),
        ended_at,
        input_bytes,
        sha256,
    })
}

/// SHA-256 hex of `length` bytes of `path` starting at `offset`. Only that range is read. Fails
/// when the file ends before `length` bytes.
fn sha256_range(path: &Path, offset: u64, length: u64) -> Result<String, PipelineError> {
    let mut file = File::open(path).map_err(|err| io_at(path, err))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|err| io_at(path, err))?;
    let mut limited = file.take(length);
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; HASH_BUF_BYTES];
    let mut hashed: u64 = 0;
    loop {
        let read = match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(io_at(path, err)),
        };
        hasher.update(buf.get(..read).unwrap_or(&[]));
        hashed = hashed.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }
    if hashed != length {
        return Err(PipelineError::Internal(format!(
            "{} has {hashed} bytes from offset {offset}, expected {length}",
            path.display()
        )));
    }
    Ok(hex(&hasher.finalize()))
}

fn write_frame(sink: &mut Option<Sink<PcapOut>>, frame: &Frame) -> Result<(), PipelineError> {
    if let Some(sink) = sink {
        let result = sink.out.write_frame(frame);
        result.map_err(|err| io_at(&sink.path, err))?;
    }
    Ok(())
}

/// Writes one serialised line to an envelope writer. Returns `Ok(false)` when the byte budget
/// refused the line, or when there is no writer.
fn write_line(
    sink: &mut Option<Sink<EnvelopeWriter>>,
    bytes: &[u8],
    frame: u64,
) -> Result<bool, PipelineError> {
    match sink {
        Some(sink) => sink
            .out
            .write_line(bytes, frame)
            .map_err(|err| io_at(&sink.path, err)),
        None => Ok(false),
    }
}

/// Checks that `total` is the sum of `parts`. The counts of a run must add up before run.json is written.
fn check_partition(what: &str, total: u64, parts: &[u64]) -> Result<(), PipelineError> {
    let sum = parts
        .iter()
        .try_fold(0_u64, |acc, part| acc.checked_add(*part));
    if sum == Some(total) {
        Ok(())
    } else {
        Err(PipelineError::Internal(format!(
            "{what}: {total} does not equal the sum of its parts {parts:?}"
        )))
    }
}

/// The part of a UDP payload named by a block fault: `len` bytes from `offset`.
fn span(payload: &[u8], offset: u32, len: u32) -> &[u8] {
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let end = usize::try_from(len)
        .ok()
        .and_then(|len| start.checked_add(len))
        .unwrap_or(usize::MAX);
    payload.get(start..end).unwrap_or(&[])
}

/// The serde name of a fault code, for example `ERR_UDP_TRUNCATED`.
fn code_name(code: FaultCode) -> String {
    match serde_json::to_value(code) {
        Ok(serde_json::Value::String(name)) => name,
        _ => format!("{code:?}"),
    }
}

fn file_name_of(path: &Path) -> String {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
        .into_owned()
}

fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn io_at(path: &Path, source: io::Error) -> PipelineError {
    PipelineError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn internal(err: serde_json::Error) -> PipelineError {
    PipelineError::Internal(format!("serialisation failed: {err}"))
}

/// The message for a failed envelope serialisation. It is the text of `PipelineError::Internal`.
fn serialise(err: serde_json::Error) -> String {
    format!("envelope serialisation failed: {err}")
}

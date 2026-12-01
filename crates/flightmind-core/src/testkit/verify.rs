//! Exactly-once partition check (ADR-001 delta D3): every input frame is in clean or quarantine, once, in input order. Constant memory: one frame held per file.

use std::fs::File;
use std::io;
use std::path::Path;

use crate::fault::Fault;
use crate::frame::{Frame, FrameReader};

/// The three files of a partition, named in verifier errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionFile {
    /// The input recording.
    Input,
    /// The clean output.
    Clean,
    /// The quarantine output.
    Quarantine,
}

impl std::fmt::Display for PartitionFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            PartitionFile::Input => "input",
            PartitionFile::Clean => "clean",
            PartitionFile::Quarantine => "quarantine",
        };
        f.write_str(name)
    }
}

/// Frame counts of a partition that passed verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PartitionReport {
    /// Frames read from the input.
    pub frames: u64,
    /// Input frames matched to the clean file.
    pub clean: u64,
    /// Input frames matched to the quarantine file.
    pub quarantine: u64,
}

/// Why a partition failed verification.
#[derive(Debug, thiserror::Error)]
pub enum PartitionError {
    /// An input frame equals the next frame of neither output: it was dropped, changed or moved, or an earlier frame was written twice.
    #[error("input frame {frame_index} does not match the next frame of clean or quarantine (lost, changed, reordered or duplicated)")]
    Lost { frame_index: u64 },
    /// An output file still holds a frame after every input frame was matched.
    #[error("{file} holds an extra frame at index {frame_index}")]
    Extra {
        file: PartitionFile,
        frame_index: u64,
    },
    /// A file could not be opened.
    #[error("cannot open {file}: {source}")]
    Open {
        file: PartitionFile,
        source: io::Error,
    },
    /// A file could not be read, or its reader stopped on a fault.
    #[error("cannot read {file}: {fault:?}")]
    Read { file: PartitionFile, fault: Fault },
}

/// Checks that `clean` and `quarantine` hold every frame of `input` exactly once, in input order.
///
/// The three files are read in lockstep. Each input frame must match the head of `clean` or of
/// `quarantine`, compared by timestamp, original length and bytes. A frame that matches neither
/// is reported as [`PartitionError::Lost`]. Frames left over in an output after the input ends
/// are reported as [`PartitionError::Extra`]. A frame written twice fails too: as Extra when the
/// copy is the last frame of an output, otherwise as Lost at the first input frame that can no
/// longer be placed. Naming the duplicated frame would need a set of seen frames, which this check
/// does not keep. Only one frame per file is held in memory.
pub fn verify_partition(
    input: &Path,
    clean: &Path,
    quarantine: &Path,
) -> Result<PartitionReport, PartitionError> {
    verify_streams(
        open_frames(input, PartitionFile::Input)?,
        open_frames(clean, PartitionFile::Clean)?,
        open_frames(quarantine, PartitionFile::Quarantine)?,
    )
}

fn open_frames(path: &Path, file: PartitionFile) -> Result<FrameReader<'static>, PartitionError> {
    let handle = File::open(path).map_err(|source| PartitionError::Open { file, source })?;
    FrameReader::new(handle).map_err(|fault| PartitionError::Read { file, fault })
}

/// One output stream of the lockstep check, with its next frame held as `head`.
struct Lane<I> {
    file: PartitionFile,
    frames: I,
    head: Option<Frame>,
}

impl<I> Lane<I>
where
    I: Iterator<Item = Result<Frame, Fault>>,
{
    fn new(file: PartitionFile, frames: I) -> Result<Lane<I>, PartitionError> {
        let mut lane = Lane {
            file,
            frames,
            head: None,
        };
        lane.advance()?;
        Ok(lane)
    }

    /// Moves `head` to the next frame of the stream, or to `None` at the end.
    fn advance(&mut self) -> Result<(), PartitionError> {
        self.head = match self.frames.next() {
            Some(Ok(frame)) => Some(frame),
            Some(Err(fault)) => {
                return Err(PartitionError::Read {
                    file: self.file,
                    fault,
                })
            }
            None => None,
        };
        Ok(())
    }

    /// True when `head` has the same timestamp, original length and bytes as `frame`.
    fn head_matches(&self, frame: &Frame) -> bool {
        self.head.as_ref().is_some_and(|head| {
            head.ts_ns == frame.ts_ns && head.origlen == frame.origlen && head.data == frame.data
        })
    }
}

/// The lockstep check of [`verify_partition`], over any three frame streams.
fn verify_streams<I, C, Q>(
    input: I,
    clean: C,
    quarantine: Q,
) -> Result<PartitionReport, PartitionError>
where
    I: Iterator<Item = Result<Frame, Fault>>,
    C: Iterator<Item = Result<Frame, Fault>>,
    Q: Iterator<Item = Result<Frame, Fault>>,
{
    let mut clean = Lane::new(PartitionFile::Clean, clean)?;
    let mut quarantine = Lane::new(PartitionFile::Quarantine, quarantine)?;
    let mut report = PartitionReport::default();
    for item in input {
        let frame = item.map_err(|fault| PartitionError::Read {
            file: PartitionFile::Input,
            fault,
        })?;
        report.frames = report.frames.saturating_add(1);
        if clean.head_matches(&frame) {
            clean.advance()?;
            report.clean = report.clean.saturating_add(1);
        } else if quarantine.head_matches(&frame) {
            quarantine.advance()?;
            report.quarantine = report.quarantine.saturating_add(1);
        } else {
            return Err(PartitionError::Lost {
                frame_index: frame.index,
            });
        }
    }
    if let Some(head) = &clean.head {
        return Err(PartitionError::Extra {
            file: PartitionFile::Clean,
            frame_index: head.index,
        });
    }
    if let Some(head) = &quarantine.head {
        return Err(PartitionError::Extra {
            file: PartitionFile::Quarantine,
            frame_index: head.index,
        });
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(index: u64, data: &[u8]) -> Frame {
        let ts_ns = index.saturating_add(1_000);
        let (ts_sec, ts_frac) = crate::frame::split_ns(ts_ns).unwrap_or((0, 0));
        Frame {
            index,
            file_offset: 0,
            ts_ns,
            ts_sec,
            ts_frac,
            linktype: 1,
            origlen: u32::try_from(data.len()).unwrap_or(u32::MAX),
            data: data.to_vec(),
        }
    }

    /// Input frame `i`, with bytes that depend on `i`.
    fn nth(i: u64) -> Frame {
        frame(i, &[u8::try_from(i).unwrap_or(0); 3])
    }

    /// Input frames 0 to 5.
    fn input() -> Vec<Frame> {
        (0..6).map(nth).collect()
    }

    /// The frames of `frames` whose index is in `indices`, in the order of `frames`.
    fn pick(frames: &[Frame], indices: &[u64]) -> Vec<Frame> {
        frames
            .iter()
            .filter(|f| indices.contains(&f.index))
            .cloned()
            .collect()
    }

    fn run(
        input: &[Frame],
        clean: &[Frame],
        quarantine: &[Frame],
    ) -> Result<PartitionReport, PartitionError> {
        verify_streams(
            input.iter().cloned().map(Ok),
            clean.iter().cloned().map(Ok),
            quarantine.iter().cloned().map(Ok),
        )
    }

    #[test]
    fn verify_correct_split_passes() {
        let input = input();
        let clean = pick(&input, &[0, 2, 3, 5]);
        let quarantine = pick(&input, &[1, 4]);
        let report = run(&input, &clean, &quarantine);
        assert_eq!(
            report.ok(),
            Some(PartitionReport {
                frames: 6,
                clean: 4,
                quarantine: 2,
            })
        );
    }

    #[test]
    fn verify_empty_partition_passes() {
        let report = run(&[], &[], &[]);
        assert_eq!(report.ok(), Some(PartitionReport::default()));
    }

    #[test]
    fn verify_dropped_frame_gives_lost() {
        let input = input();
        // Frame 2 is in neither output.
        let clean = pick(&input, &[0, 1, 3, 4, 5]);
        let err = run(&input, &clean, &[]);
        assert!(matches!(err, Err(PartitionError::Lost { frame_index: 2 })));
    }

    #[test]
    fn verify_duplicate_at_end_gives_extra() {
        let input = input();
        let mut clean = input.clone();
        clean.push(nth(5));
        let err = run(&input, &clean, &[]);
        assert!(matches!(
            err,
            Err(PartitionError::Extra {
                file: PartitionFile::Clean,
                frame_index: 5,
            })
        ));
    }

    #[test]
    fn verify_duplicate_in_middle_gives_lost_not_extra() {
        // The second copy of frame 1 sits where frame 2 should be. The check reports the first
        // input frame it cannot place, which is frame 2.
        let input = input();
        let mut clean = input.clone();
        clean.insert(2, nth(1));
        let err = run(&input, &clean, &[]);
        assert!(matches!(err, Err(PartitionError::Lost { frame_index: 2 })));
    }

    #[test]
    fn verify_swapped_frames_fail() {
        let input = input();
        let clean = vec![nth(0), nth(2), nth(1), nth(3), nth(4), nth(5)];
        let err = run(&input, &clean, &[]);
        assert!(matches!(err, Err(PartitionError::Lost { frame_index: 1 })));
    }

    #[test]
    fn verify_leftover_quarantine_frame_gives_extra() {
        let input = input();
        let quarantine = vec![frame(9, &[9; 3])];
        let err = run(&input, &input, &quarantine);
        assert!(matches!(
            err,
            Err(PartitionError::Extra {
                file: PartitionFile::Quarantine,
                frame_index: 9,
            })
        ));
    }

    #[test]
    fn verify_changed_bytes_gives_lost() {
        let input = input();
        let mut clean = input.clone();
        if let Some(byte) = clean.get_mut(2).and_then(|f| f.data.get_mut(0)) {
            *byte ^= 0xFF;
        }
        let err = run(&input, &clean, &[]);
        assert!(matches!(err, Err(PartitionError::Lost { frame_index: 2 })));
    }
}

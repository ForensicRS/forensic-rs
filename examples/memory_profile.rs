//! Peak resident memory of the core paths as the evidence grows (ADR-0008).
//!
//! Each run measures one stage over synthetic evidence that is generated, not stored, so the
//! peak reflects what forensic-rs itself keeps resident:
//!
//! - `walk`: a lazy walk over `--files` files (1,000 per directory);
//! - `glob`: `FileSystemExt::glob` over the same tree (the `Vec` the location APIs build);
//! - `pipeline`: a `TriagePipeline` over a parser that emits `--records` records across
//!   `--sources` sources, every `--error-every`th one an error, through `ProvenanceJsonlSink`
//!   into `io::sink()`. This covers the provenance store, the error lists and the side table.
//!
//! Peak resident memory is `VmHWM` from `/proc/self/status` (Linux only; elsewhere it prints
//! `n/a`). Run one stage per process, at growing sizes, and compare:
//!
//! ```sh
//! cargo build --release --example memory_profile
//! for n in 100000 1000000; do
//!   target/release/examples/memory_profile walk --files $n
//!   target/release/examples/memory_profile glob --files $n
//!   target/release/examples/memory_profile pipeline --records $n --sources $((n / 10)) --error-every 100
//! done
//! ```
//!
//! A bounded stage keeps the same peak as the size grows; a stage whose peak grows with it
//! breaks ADR-0008.

use std::io::{Cursor, Read, Seek, SeekFrom};
use std::sync::Arc;

use forensic_rs::core::fs::walk::WalkOptions;
use forensic_rs::prelude::*;
use forensic_rs::traits::vfs::{
    DirEntry, FileAttributes, FileSystem, FileSystemExt, MacbTimes, SourceKind, VFileType,
    VMetadata, VirtualFile,
};

const FILES_PER_DIR: u64 = 1_000;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let stage = args.first().map(String::as_str).unwrap_or("");
    let flag = |name: &str, default: u64| -> u64 {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let detail = match stage {
        "walk" => walk(flag("--files", 100_000)),
        "glob" => glob(flag("--files", 100_000)),
        "pipeline" => pipeline(
            flag("--records", 100_000),
            flag("--sources", 10_000).max(1),
            flag("--error-every", 0),
        ),
        _ => {
            eprintln!(
                "usage: memory_profile walk|glob --files N | pipeline --records N --sources N [--error-every N]"
            );
            std::process::exit(2);
        }
    };
    println!("stage={stage} {detail} peak_rss_kib={}", peak_rss_kib());
}

fn walk(files: u64) -> String {
    let fs = SyntheticFs { files };
    let opts = WalkOptions::default();
    let count = fs
        .walk(FPath::new("/"), &opts)
        .filter(|e| e.as_ref().is_ok_and(|e| e.file_type == VFileType::File))
        .count();
    format!("files={files} walked={count}")
}

fn glob(files: u64) -> String {
    let fs = SyntheticFs { files };
    let matches = fs.glob("/**/*.evtx").map(|v| v.len()).unwrap_or(0);
    format!("files={files} matched={matches}")
}

fn pipeline(records: u64, sources: u64, error_every: u64) -> String {
    let ctx = TriageContext::new("HOST", "default");
    let store = ctx.provenance_store();
    let mut pipeline = TriagePipeline::builder()
        .context(ctx)
        .parser(Arc::new(SyntheticParser::new(
            records,
            sources,
            error_every,
        )))
        .sink(Box::new(ProvenanceJsonlSink::new(
            std::io::sink(),
            std::io::sink(),
            store.clone(),
        )))
        .on_parser_error(ErrorAction::Continue)
        .build()
        .expect("pipeline");
    let result = pipeline
        .run(&TriageSources::builder().build())
        .expect("run");
    format!(
        "records={records} sources={sources} error_every={error_every} processed={} errors_total={} errors_kept={} provenance_records={} provenance_sources={}",
        result.items_processed,
        result.errors.total(),
        result.errors.kept().len(),
        store.record_count(),
        store.source_count()
    )
}

/// `VmHWM` (peak resident set) in KiB, or `n/a` where `/proc` has no such field.
fn peak_rss_kib() -> String {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1).map(str::to_string))
        })
        .unwrap_or_else(|| "n/a".to_string())
}

/// `files` empty files named `/dK/fN.evtx`, 1,000 per directory, generated on demand.
struct SyntheticFs {
    files: u64,
}

impl SyntheticFs {
    fn dirs(&self) -> u64 {
        self.files.div_ceil(FILES_PER_DIR)
    }

    fn meta(file_type: VFileType) -> VMetadata {
        VMetadata {
            file_type,
            size: 0,
            allocated_size: None,
            times: MacbTimes::default(),
            id: None,
            attributes: FileAttributes::empty(),
        }
    }
}

impl FileSystem for SyntheticFs {
    fn open(&self, _path: &FPath) -> ForensicResult<Box<dyn VirtualFile>> {
        Ok(Box::new(EmptyFile(Cursor::new(Vec::new()))))
    }

    fn metadata(&self, path: &FPath) -> ForensicResult<VMetadata> {
        let p = path.as_str();
        Ok(Self::meta(if p.ends_with(".evtx") {
            VFileType::File
        } else {
            VFileType::Directory
        }))
    }

    fn read_dir(
        &self,
        path: &FPath,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<DirEntry>> + '_>> {
        let p = path.as_str().trim_end_matches('/');
        if p.is_empty() {
            return Ok(Box::new((0..self.dirs()).map(|d| {
                Ok(DirEntry {
                    path: FPathBuf::from(format!("/d{d}")),
                    file_type: VFileType::Directory,
                    metadata: None,
                })
            })));
        }
        let Some(d) = p
            .strip_prefix("/d")
            .and_then(|d| d.parse::<u64>().ok())
            .filter(|d| *d < self.dirs())
        else {
            return Ok(Box::new(std::iter::empty()));
        };
        let first = d * FILES_PER_DIR;
        let last = (first + FILES_PER_DIR).min(self.files);
        let dir = p.to_string();
        Ok(Box::new((first..last).map(move |f| {
            Ok(DirEntry {
                path: FPathBuf::from(format!("{dir}/f{f}.evtx")),
                file_type: VFileType::File,
                metadata: None,
            })
        })))
    }

    fn source(&self) -> SourceKind {
        SourceKind::Image
    }
}

struct EmptyFile(Cursor<Vec<u8>>);

impl Read for EmptyFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Seek for EmptyFile {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.0.seek(pos)
    }
}

impl VirtualFile for EmptyFile {
    fn metadata(&self) -> ForensicResult<VMetadata> {
        Ok(SyntheticFs::meta(VFileType::File))
    }
}

/// Emits `records` records lazily, record `i` from source `i % sources`, every
/// `error_every`th one an error (0: none).
struct SyntheticParser {
    descriptor: ParserDescriptor,
    records: u64,
    sources: u64,
    error_every: u64,
}

impl SyntheticParser {
    fn new(records: u64, sources: u64, error_every: u64) -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "profile.synthetic",
                "Synthetic",
                "Synthetic records for the memory profile",
                env!("CARGO_PKG_VERSION"),
            ),
            records,
            sources,
            error_every,
        }
    }
}

impl ArtifactParserFactory for SyntheticParser {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let (records, sources, error_every) = (self.records, self.sources, self.error_every);
        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        // Sources are registered as records reach them, the way a parser registers one per
        // file it opens; handles are not kept, so only the store holds them.
        let store = ctx
            .register_source(SourceKey::Synthetic("memory-profile".to_string()))
            .store()
            .clone();
        Ok(ParserRun::pull((0..records).map(move |i| {
            if error_every != 0 && i % error_every == error_every - 1 {
                return Err(ForensicError::other(
                    "profile",
                    format!("synthetic error at record {i}"),
                ));
            }
            let source = store.register_source(SourceKey::Path(format!(
                "/d{}/f{}.evtx",
                (i % sources) / FILES_PER_DIR,
                i % sources
            )));
            let provenance = source.mint(acquisition, Recovery::Allocated);
            let mut data = ForensicData::new(
                &host,
                Artifact::from_static("Profile::Synthetic"),
                provenance,
            );
            data.set("profile.index", i);
            Ok(data)
        })))
    }
}

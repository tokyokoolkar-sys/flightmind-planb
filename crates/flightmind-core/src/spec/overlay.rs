//! Spec overlays (ADR-001 addendum 5, Part B). An overlay is a JSON file that adds one Expansion
//! layout to a loaded category. It decodes the SP item, or the RE item, for one SAC/SIC pair, or
//! for every record when it has no match list. An overlay cannot replace a standard item.
// OverlayError holds paths and io errors, so it is large. The loader runs once at startup, so
// boxing the error gains nothing.
#![allow(clippy::result_large_err)]

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;

use super::asterix_specs::{spec_from_value, SpecError};
use super::ir::{CategorySpec, Edition, ExplicitKind, Field, ItemDef, SpecKind, Variation};
use super::SpecRegistry;

/// Largest overlay file the loader reads, in bytes.
pub const MAX_OVERLAY_BYTES: u64 = 1_048_576;

/// The Explicit kind an overlay replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayKind {
    Sp,
    Re,
}

impl OverlayKind {
    /// The kind as written in an overlay file: `sp` or `re`.
    fn name(self) -> &'static str {
        match self {
            OverlayKind::Sp => "sp",
            OverlayKind::Re => "re",
        }
    }

    fn explicit_kind(self) -> ExplicitKind {
        match self {
            OverlayKind::Sp => ExplicitKind::SpecialPurpose,
            OverlayKind::Re => ExplicitKind::ReservedExpansion,
        }
    }
}

/// One loaded overlay, checked against its target spec.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedOverlay {
    pub file: PathBuf,
    pub id: String,
    pub version: String,
    /// `<id>@<version>`, written into the envelope when this overlay is applied.
    pub label: Arc<str>,
    pub category: u8,
    pub edition: Edition,
    pub kind: OverlayKind,
    /// None means a global overlay: no `match`, or a `match` without `sac_sic`.
    pub sac_sic: Option<Vec<(u8, u8)>>,
    /// The Expansion layout the overlay decodes with.
    pub layout: CategorySpec,
}

/// Why an overlay directory or one overlay file was refused.
#[derive(Debug, thiserror::Error)]
pub enum OverlayError {
    #[error("built-in spec failed to load: {0}")]
    Builtin(#[from] SpecError),
    #[error("cannot read overlay directory {}: {source}", .dir.display())]
    ReadDir {
        dir: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot read overlay {}: {source}", .file.display())]
    Read {
        file: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("overlay {} is {size} bytes, the limit is 1048576", .file.display())]
    TooLarge { file: PathBuf, size: u64 },
    #[error("overlay {} is not a valid overlay document: {msg}", .file.display())]
    Format { file: PathBuf, msg: String },
    #[error("overlay {}: {field} {rule}", .file.display())]
    Field {
        file: PathBuf,
        field: &'static str,
        rule: String,
    },
    #[error("overlay {}: kind {kind:?} is not enabled in Work Order 1", .file.display())]
    KindNotEnabled { file: PathBuf, kind: String },
    #[error("overlay {}: kind {kind:?} is not one of sp, re, category", .file.display())]
    UnknownKind { file: PathBuf, kind: String },
    #[error("overlay {}: unknown layout tag {tag:?}", .file.display())]
    UnknownLayoutTag { file: PathBuf, tag: String },
    #[error("overlay {}: layout {tag} is not supported yet", .file.display())]
    LayoutNotSupported { file: PathBuf, tag: String },
    #[error("overlay {}: kind {kind} needs layout AsterixExpansion, found {tag}", .file.display())]
    LayoutMismatch {
        file: PathBuf,
        kind: String,
        tag: String,
    },
    #[error("overlay {}: target {category}/{edition} matches no loaded spec", .file.display())]
    UnknownTarget {
        file: PathBuf,
        category: u8,
        edition: String,
    },
    #[error(
        "overlay {}: layout is {layout_category}/{layout_edition}, target is {category}/{edition}",
        .file.display()
    )]
    LayoutTargetMismatch {
        file: PathBuf,
        category: u8,
        edition: String,
        layout_category: u8,
        layout_edition: String,
    },
    #[error("overlay {}: the target spec has no slot for kind {kind}", .file.display())]
    NoSlotForKind { file: PathBuf, kind: String },
    #[error("overlay {}: layout: {source}", .file.display())]
    Spec {
        file: PathBuf,
        #[source]
        source: SpecError,
    },
    #[error("overlay {}: item name {name:?} must match ^[A-Z0-9]+$", .file.display())]
    BadItemName { file: PathBuf, name: String },
    #[error("overlay {}: item {name} has the name of a standard catalogue item", .file.display())]
    ReplacesStandardItem { file: PathBuf, name: String },
    #[error("overlay id {id} is used by {} and {}", .first.display(), .second.display())]
    DuplicateId {
        id: String,
        first: PathBuf,
        second: PathBuf,
    },
    #[error(
        "ERR_OVERLAY_CONFLICT: {} and {} both cover kind {kind} for {category}/{edition}: {overlap}",
        .first.display(),
        .second.display()
    )]
    Conflict {
        first: PathBuf,
        second: PathBuf,
        kind: String,
        category: u8,
        edition: String,
        overlap: String,
    },
}

/// The overlay JSON document, as written. Unknown keys are an error.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOverlay {
    overlay_format: String,
    id: String,
    version: String,
    title: Option<String>,
    license: Option<String>,
    target: RawTarget,
    kind: String,
    #[serde(rename = "match")]
    matched: Option<RawMatch>,
    layout: RawLayout,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTarget {
    category: u8,
    edition: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatch {
    sac_sic: Option<Vec<(u8, u8)>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLayout {
    tag: String,
    contents: serde_json::Value,
}

impl SpecRegistry {
    /// Loads the built-in specs, then every `*.overlay.json` file directly inside `dir`.
    /// A missing or empty directory gives a registry with no overlays.
    pub fn with_overlay_dir(dir: &Path) -> Result<SpecRegistry, OverlayError> {
        let mut registry = SpecRegistry::builtin()?;
        let mut loaded = Vec::new();
        for file in overlay_files(dir)? {
            let bytes = read_overlay(&file)?;
            loaded.push(load_overlay(&file, &bytes, &registry)?);
        }
        check_duplicate_ids(&loaded)?;
        check_conflicts(&loaded)?;
        registry.overlays = loaded;
        Ok(registry)
    }
}

/// The overlay that applies to one Explicit item of `category`/`edition`. An overlay whose match
/// list holds `source` wins. Otherwise a global overlay applies. None when neither exists.
pub(crate) fn select<'o>(
    overlays: &'o [LoadedOverlay],
    category: u8,
    edition: &Edition,
    kind: OverlayKind,
    source: Option<(u8, u8)>,
) -> Option<&'o LoadedOverlay> {
    let target = |overlay: &LoadedOverlay| {
        overlay.category == category && overlay.edition == *edition && overlay.kind == kind
    };
    let by_source = source.and_then(|pair| {
        overlays.iter().find(|overlay| {
            target(overlay)
                && overlay
                    .sac_sic
                    .as_ref()
                    .is_some_and(|list| list.contains(&pair))
        })
    });
    by_source.or_else(|| {
        overlays
            .iter()
            .find(|overlay| target(overlay) && overlay.sac_sic.is_none())
    })
}

/// The overlay files in `dir`, sorted by file name. Only regular files that end in
/// `.overlay.json` are listed. Subdirectories are not read.
fn overlay_files(dir: &Path) -> Result<Vec<PathBuf>, OverlayError> {
    let entries = std::fs::read_dir(dir).map_err(|source| OverlayError::ReadDir {
        dir: dir.to_path_buf(),
        source,
    })?;
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| OverlayError::ReadDir {
            dir: dir.to_path_buf(),
            source,
        })?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !name.ends_with(".overlay.json") {
            continue;
        }
        let path = entry.path();
        let file_type = entry.file_type().map_err(|source| OverlayError::Read {
            file: path.clone(),
            source,
        })?;
        if file_type.is_file() {
            files.push((name, path));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files.into_iter().map(|(_, path)| path).collect())
}

/// Reads one overlay file. Files over `MAX_OVERLAY_BYTES` are refused, and the read stops one
/// byte past the limit, so a file that grows while it is read is still refused.
fn read_overlay(file: &Path) -> Result<Vec<u8>, OverlayError> {
    let read_error = |source| OverlayError::Read {
        file: file.to_path_buf(),
        source,
    };
    let size = std::fs::metadata(file).map_err(read_error)?.len();
    if size > MAX_OVERLAY_BYTES {
        return Err(OverlayError::TooLarge {
            file: file.to_path_buf(),
            size,
        });
    }
    let handle = std::fs::File::open(file).map_err(read_error)?;
    let mut bytes = Vec::new();
    handle
        .take(MAX_OVERLAY_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
    let read = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if read > MAX_OVERLAY_BYTES {
        return Err(OverlayError::TooLarge {
            file: file.to_path_buf(),
            size: read,
        });
    }
    Ok(bytes)
}

/// Checks one overlay document against the registry it will extend. Each check fails with the
/// first rule that does not hold.
fn load_overlay(
    file: &Path,
    bytes: &[u8],
    registry: &SpecRegistry,
) -> Result<LoadedOverlay, OverlayError> {
    let mut raw: RawOverlay =
        serde_json::from_slice(bytes).map_err(|err| OverlayError::Format {
            file: file.to_path_buf(),
            msg: err.to_string(),
        })?;

    if raw.overlay_format != "1.0.0" {
        return Err(field_error(file, "overlay_format", "must be \"1.0.0\""));
    }
    if !valid_id(&raw.id) {
        return Err(field_error(
            file,
            "id",
            "must be 2 to 64 characters: a-z or 0-9 first, then a-z, 0-9 or -",
        ));
    }
    if !is_dotted_digits(&raw.version, 3) {
        return Err(field_error(
            file,
            "version",
            "must be three numbers joined by dots, like 1.0.0",
        ));
    }
    let edition = parse_edition(&raw.target.edition).ok_or_else(|| {
        field_error(
            file,
            "target.edition",
            "must be two numbers from 0 to 255 joined by a dot, like 2.4",
        )
    })?;
    if raw
        .title
        .as_ref()
        .is_some_and(|title| title.chars().count() > 200)
    {
        return Err(field_error(file, "title", "is longer than 200 characters"));
    }
    if raw
        .license
        .as_ref()
        .is_some_and(|license| license.chars().count() > 100)
    {
        return Err(field_error(
            file,
            "license",
            "is longer than 100 characters",
        ));
    }
    if let Some(pairs) = raw.matched.as_ref().and_then(|m| m.sac_sic.as_ref()) {
        check_pairs(file, pairs)?;
    }

    let kind = match raw.kind.as_str() {
        "sp" => OverlayKind::Sp,
        "re" => OverlayKind::Re,
        "category" => {
            return Err(OverlayError::KindNotEnabled {
                file: file.to_path_buf(),
                kind: raw.kind.clone(),
            })
        }
        _ => {
            return Err(OverlayError::UnknownKind {
                file: file.to_path_buf(),
                kind: raw.kind.clone(),
            })
        }
    };

    match raw.layout.tag.as_str() {
        "AsterixExpansion" => {}
        "Variation" => {
            return Err(OverlayError::LayoutNotSupported {
                file: file.to_path_buf(),
                tag: raw.layout.tag.clone(),
            })
        }
        "AsterixBasic" => {
            return Err(OverlayError::LayoutMismatch {
                file: file.to_path_buf(),
                kind: kind.name().to_string(),
                tag: raw.layout.tag.clone(),
            })
        }
        other => {
            return Err(OverlayError::UnknownLayoutTag {
                file: file.to_path_buf(),
                tag: other.to_string(),
            })
        }
    }

    // The layout goes through the same loader as the built-in specs, under the same limits.
    let mut node = serde_json::Map::new();
    node.insert(
        "tag".to_string(),
        serde_json::Value::String(raw.layout.tag.clone()),
    );
    node.insert(
        "contents".to_string(),
        std::mem::take(&mut raw.layout.contents),
    );
    let layout =
        spec_from_value(&serde_json::Value::Object(node), "/layout").map_err(|source| {
            OverlayError::Spec {
                file: file.to_path_buf(),
                source,
            }
        })?;
    if layout.kind != SpecKind::Expansion {
        return Err(OverlayError::LayoutMismatch {
            file: file.to_path_buf(),
            kind: kind.name().to_string(),
            tag: raw.layout.tag.clone(),
        });
    }
    if layout.category != raw.target.category || layout.edition != edition {
        return Err(OverlayError::LayoutTargetMismatch {
            file: file.to_path_buf(),
            category: raw.target.category,
            edition: raw.target.edition.clone(),
            layout_category: layout.category,
            layout_edition: edition_text(&layout.edition),
        });
    }

    let basic = registry
        .categories
        .iter()
        .map(|loaded| &loaded.spec)
        .find(|spec| spec.category == raw.target.category && spec.edition == edition)
        .ok_or_else(|| OverlayError::UnknownTarget {
            file: file.to_path_buf(),
            category: raw.target.category,
            edition: raw.target.edition.clone(),
        })?;

    // The target must have one slot for this kind, and the overlay may not replace any standard
    // item. Those two rules keep an overlay out of every other slot.
    let wanted = kind.explicit_kind();
    let slots_of_kind = basic
        .slots
        .iter()
        .flatten()
        .filter(|item| matches!(&item.variation, Variation::Explicit { kind } if *kind == wanted))
        .count();
    if slots_of_kind != 1 {
        return Err(OverlayError::NoSlotForKind {
            file: file.to_path_buf(),
            kind: kind.name().to_string(),
        });
    }
    let standard: HashSet<&str> = basic
        .slots
        .iter()
        .flatten()
        .map(|item| item.name.as_str())
        .collect();
    if let Some(item) = layout
        .slots
        .iter()
        .flatten()
        .find(|item| standard.contains(item.name.as_str()))
    {
        return Err(OverlayError::ReplacesStandardItem {
            file: file.to_path_buf(),
            name: item.name.clone(),
        });
    }

    if let Some(name) = bad_item_name_in_slots(&layout.slots) {
        return Err(OverlayError::BadItemName {
            file: file.to_path_buf(),
            name,
        });
    }

    let label: Arc<str> = Arc::from(format!("{}@{}", raw.id, raw.version));
    let sac_sic = raw.matched.and_then(|matched| matched.sac_sic);
    Ok(LoadedOverlay {
        file: file.to_path_buf(),
        id: raw.id,
        version: raw.version,
        label,
        category: raw.target.category,
        edition,
        kind,
        sac_sic,
        layout,
    })
}

fn field_error(file: &Path, field: &'static str, rule: impl Into<String>) -> OverlayError {
    OverlayError::Field {
        file: file.to_path_buf(),
        field,
        rule: rule.into(),
    }
}

/// An id is 2 to 64 characters. The first is a-z or 0-9, the rest a-z, 0-9 or `-`.
fn valid_id(id: &str) -> bool {
    let mut chars = id.chars();
    let first_ok = matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit());
    let length = id.chars().count();
    first_ok
        && (2..=64).contains(&length)
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// True when `text` is exactly `parts` non-empty runs of ASCII digits, joined by dots.
fn is_dotted_digits(text: &str, parts: usize) -> bool {
    let runs: Vec<&str> = text.split('.').collect();
    runs.len() == parts
        && runs
            .iter()
            .all(|run| !run.is_empty() && run.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Parses `major.minor`, where each number fits in u8.
fn parse_edition(text: &str) -> Option<Edition> {
    if !is_dotted_digits(text, 2) {
        return None;
    }
    let mut runs = text.split('.');
    let major = runs.next()?.parse::<u8>().ok()?;
    let minor = runs.next()?.parse::<u8>().ok()?;
    Some(Edition { major, minor })
}

fn edition_text(edition: &Edition) -> String {
    format!("{}.{}", edition.major, edition.minor)
}

/// Match pairs: 1 to 256 entries, no pair listed twice.
fn check_pairs(file: &Path, pairs: &[(u8, u8)]) -> Result<(), OverlayError> {
    if pairs.is_empty() || pairs.len() > 256 {
        return Err(field_error(
            file,
            "match.sac_sic",
            "must list 1 to 256 SAC/SIC pairs",
        ));
    }
    let mut seen = HashSet::new();
    for &(sac, sic) in pairs {
        if !seen.insert((sac, sic)) {
            return Err(field_error(
                file,
                "match.sac_sic",
                format!("lists SAC/SIC {sac}/{sic} twice"),
            ));
        }
    }
    Ok(())
}

fn check_duplicate_ids(loaded: &[LoadedOverlay]) -> Result<(), OverlayError> {
    for (index, first) in loaded.iter().enumerate() {
        let later = loaded.iter().skip(index.saturating_add(1));
        if let Some(second) = later.clone().find(|other| other.id == first.id) {
            return Err(OverlayError::DuplicateId {
                id: first.id.clone(),
                first: first.file.clone(),
                second: second.file.clone(),
            });
        }
    }
    Ok(())
}

/// Two overlays for the same kind and target conflict when both are global, or when their match
/// lists share a pair. A global overlay and a matched one do not conflict: the matched one wins.
fn check_conflicts(loaded: &[LoadedOverlay]) -> Result<(), OverlayError> {
    for (index, first) in loaded.iter().enumerate() {
        for second in loaded.iter().skip(index.saturating_add(1)) {
            if first.kind != second.kind
                || first.category != second.category
                || first.edition != second.edition
            {
                continue;
            }
            let overlap = match (&first.sac_sic, &second.sac_sic) {
                (None, None) => Some("both global".to_string()),
                (Some(a), Some(b)) => a
                    .iter()
                    .find(|pair| b.contains(*pair))
                    .map(|(sac, sic)| format!("SAC/SIC {sac}/{sic}")),
                _ => None,
            };
            if let Some(overlap) = overlap {
                return Err(OverlayError::Conflict {
                    first: first.file.clone(),
                    second: second.file.clone(),
                    kind: first.kind.name().to_string(),
                    category: first.category,
                    edition: edition_text(&first.edition),
                    overlap,
                });
            }
        }
    }
    Ok(())
}

/// Item names must match `^[A-Z0-9]+$`. Every name is checked, including names inside groups.
fn valid_item_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

fn bad_item_name_in_slots(slots: &[Option<ItemDef>]) -> Option<String> {
    slots.iter().flatten().find_map(bad_item_name)
}

fn bad_item_name(item: &ItemDef) -> Option<String> {
    if !valid_item_name(&item.name) {
        return Some(item.name.clone());
    }
    bad_item_name_in_variation(&item.variation)
}

fn bad_item_name_in_variation(variation: &Variation) -> Option<String> {
    match variation {
        Variation::Element { .. } | Variation::Explicit { .. } => None,
        Variation::Group { fields } => bad_item_name_in_fields(fields),
        Variation::Extended { groups } => groups
            .iter()
            .find_map(|fields| bad_item_name_in_fields(fields)),
        Variation::Repetitive { element, .. } => bad_item_name_in_variation(element),
        Variation::Compound { slots } => bad_item_name_in_slots(slots),
    }
}

fn bad_item_name_in_fields(fields: &[Field]) -> Option<String> {
    fields.iter().find_map(|field| match field {
        Field::Item(item) => bad_item_name(item),
        Field::Spare { .. } => None,
    })
}

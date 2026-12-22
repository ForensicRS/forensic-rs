//! [`RegistryCollector`]: the raw registry keys and values every artifact-catalog definition
//! names, uninterpreted.
//!
//! A dedicated parser knows what a value means (a BAM entry's `FILETIME`, a ShimCache blob). This
//! one knows only where the knowledge base says to look, and records what is there, as stored:
//! it gives every `REGISTRY_KEY`/`REGISTRY_VALUE` definition of the run's catalog coverage, so
//! nothing the KB names goes unexamined just because no parser interprets it yet.
//!
//! A key pattern ending in `\*` follows the ForensicArtifacts (GRR) reading: it matches the
//! key's subkeys *and* its values. `...\CurrentVersion\Run\*` names the Run entries, which are
//! values of `Run`, not subkeys.

use std::collections::BTreeMap;

use crate::artifact::{Artifact, RegistryArtifacts};
use crate::catalog::{ArtifactCatalog, ArtifactSource, Os, expand};
use crate::core::limits::LimitExceeded;
use crate::data::ForensicData;
use crate::dictionary::{
    ARTIFACT_DEFINITION, REGISTRY_DATA_BYTES, REGISTRY_DATA_STRINGS, REGISTRY_DATA_TYPE,
    REGISTRY_HIVE, REGISTRY_KEY, REGISTRY_KEY_CELL, REGISTRY_KEY_LAST_WRITE, REGISTRY_PATH,
    REGISTRY_VALUE, USER_ID,
};
use crate::err::{ForensicError, ForensicResult};
use crate::field::{Field, Text};
use crate::host_profile::HostProfile;
use crate::pipeline::context::ParseContext;
use crate::provenance::{Acquisition, Recovery, SourceKey};
use crate::traits::forensic::{
    ArtifactParserFactory, FieldSpec, FieldType, OutputFlow, ParserDescriptor, ParserOutput,
    ParserRun,
};
use crate::traits::registry::{KeyPath, RegValue, Registry, RegistryExt};

/// Registration id of [`RegistryCollector`].
pub const PARSER_ID: &str = "core.registry_collector";

/// At most this many keys are collected for one definition, unless
/// [`RegistryCollector::with_max_keys`] says otherwise. A pattern like `HKU\*\Software\**`
/// would otherwise copy whole hives; past the cap the definition is truncated, with a
/// [`ForensicError::LimitExceeded`] item that says so.
pub const MAX_KEYS_PER_DEFINITION: usize = 10_000;

/// The fields of a `core.registry_collector` record: one per key (no value fields) or per value.
pub const FIELDS: &[FieldSpec] = &[
    FieldSpec::required(ARTIFACT_DEFINITION, FieldType::Text),
    FieldSpec::required(REGISTRY_HIVE, FieldType::Text),
    FieldSpec::required(REGISTRY_KEY, FieldType::Text),
    FieldSpec::required(REGISTRY_PATH, FieldType::Text),
    FieldSpec::optional(USER_ID, FieldType::Text),
    FieldSpec::optional(REGISTRY_VALUE, FieldType::Text),
    FieldSpec::optional(REGISTRY_DATA_TYPE, FieldType::Text),
    FieldSpec::optional(REGISTRY_DATA_STRINGS, FieldType::Array),
    // Base64 text, as ECS defines `registry.data.bytes`.
    FieldSpec::optional(REGISTRY_DATA_BYTES, FieldType::Text),
    FieldSpec::optional(REGISTRY_KEY_LAST_WRITE, FieldType::Date),
    FieldSpec::optional(REGISTRY_KEY_CELL, FieldType::Integer),
];

/// Emits one [`ForensicData`] per registry value the run's catalog names, and one per named key
/// that has no values (so its existence and last-write time still show). Each record carries
/// the definition that named it (`artifact.definition`), the ECS `registry.*` fields, the value
/// as stored (`registry.data.strings` for strings and numbers, base64 `registry.data.bytes` for
/// everything else), the key's last-write time, and the user's SID for a `%%users.sid%%` key.
///
/// Nothing is interpreted and no `@timestamp` is set: a key's last-write time is not the time
/// any one value was written. A key or value both a definition and a later one name is
/// collected once, for the first definition in catalog order.
///
/// Stateless (`&self`); needs a registry and a catalog, and declines without either.
pub struct RegistryCollector {
    descriptor: ParserDescriptor,
    max_keys: usize,
}

impl Default for RegistryCollector {
    fn default() -> Self {
        Self {
            max_keys: MAX_KEYS_PER_DEFINITION,
            descriptor: ParserDescriptor::new(
                PARSER_ID,
                "Registry collector",
                "Collects, uninterpreted, the registry keys and values every artifact-catalog \
                 definition names",
                env!("CARGO_PKG_VERSION"),
            )
            // Never empty: an empty list means "every artifact".
            .with_artifacts(vec![Artifact::from(RegistryArtifacts::CatalogValues)])
            .with_fields(FIELDS),
        }
    }
}

impl RegistryCollector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Collects up to `max_keys` keys of each definition instead of
    /// [`MAX_KEYS_PER_DEFINITION`]. Memory grows with it, and so does the output, so two runs
    /// with different caps are not the same run.
    pub fn with_max_keys(mut self, max_keys: usize) -> Self {
        self.max_keys = max_keys;
        self
    }
}

/// What to read at one key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Read {
    /// Every value, or a key-only record when it has none.
    Key,
    /// Every value, and nothing when it has none: the parent of a `\*` pattern.
    ValuesOf,
    /// One named value.
    Value(String),
}

/// Every key to read, keyed by path and what to read there.
/// Keyed by the matched key (its stored names, so a key whose name decodes lossily is reopened by
/// them) and what to read there; ordered by the key's path text.
type Plan = BTreeMap<(KeyPath, Read), Target>;

/// One key to read, and for whom.
struct Target {
    definition: Text,
    sid: Option<String>,
}

impl ArtifactParserFactory for RegistryCollector {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.registry().is_some() && ctx.sources().catalog().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let (Some(registry), Some(catalog)) = (ctx.registry().cloned(), ctx.sources().catalog())
        else {
            return Ok(ParserRun::pull(std::iter::empty()));
        };
        let empty = HostProfile::default();
        let host_profile = ctx.host_profile().unwrap_or(&empty);
        let (targets, mut head) = plan(
            registry.as_ref(),
            catalog.as_ref(),
            host_profile,
            self.max_keys,
        );

        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        let store = ctx.provenance_store().clone();
        let cancellation = ctx.cancellation().clone();
        let live = (acquisition == Acquisition::LiveApi).then(|| {
            store.register_source(SourceKey::Live {
                host: host.clone(),
                api: "Registry".into(),
            })
        });
        // Records are emitted key by key as they are read, never collected first (ADR-0008):
        // only the plan (capped per definition) is held.
        Ok(ParserRun::push(move |output: &mut dyn ParserOutput| {
            for record in std::mem::take(&mut head) {
                if output.emit(record) == OutputFlow::Stop {
                    return Ok(());
                }
            }
            for ((path, read), target) in targets {
                if cancellation.is_cancelled() {
                    return Ok(());
                }
                let key = path.to_string();
                // A read error names the key: the registry error types carry no path of their
                // own for anything but a missing key or value, and those are no match, not
                // errors.
                let at = |e: ForensicError| ForensicError::other(PARSER_ID, format!("{key}: {e}"));
                let opened = match registry.open_key_path(&path) {
                    Ok(opened) => opened,
                    Err(e) if e.is_registry_not_found() => continue,
                    Err(e) => {
                        if output.emit(Err(at(e))) == OutputFlow::Stop {
                            return Ok(());
                        }
                        continue;
                    }
                };
                // One source per key: the key path, behind the source of its hive when the
                // reader names one (the same key in two hives is two sources). The store
                // interns it, so registering per key keeps one entry.
                let source = match &live {
                    Some(live) => live.clone(),
                    None => store.register_source(match opened.hive_source() {
                        Some(hive) => SourceKey::Chain(vec![hive, SourceKey::Path(key.clone())]),
                        None => SourceKey::Path(key.clone()),
                    }),
                };
                let record = |value: Option<(&str, &RegValue)>| {
                    let mut data = ForensicData::new(
                        &host,
                        Artifact::from(crate::artifact::WindowsArtifacts::Registry(
                            RegistryArtifacts::CatalogValues,
                        )),
                        source.mint(acquisition, Recovery::Allocated),
                    );
                    data.set(ARTIFACT_DEFINITION, target.definition.to_string());
                    let (hive, sub) = key.split_once('\\').unwrap_or((key.as_str(), ""));
                    data.set(REGISTRY_HIVE, hive_abbreviation(hive));
                    data.set(REGISTRY_KEY, sub.to_string());
                    if let Some(sid) = &target.sid {
                        data.set(USER_ID, sid.clone());
                    }
                    if let Some((name, value)) = value {
                        data.set(REGISTRY_PATH, format!("{key}\\{name}"));
                        data.set(REGISTRY_VALUE, name.to_string());
                        set_data(&mut data, value);
                    } else {
                        data.set(REGISTRY_PATH, key.clone());
                    }
                    data
                };
                let last_write = match opened.info() {
                    Ok(info) => info.last_write_time,
                    Err(e) => {
                        if output.emit(Err(at(e))) == OutputFlow::Stop {
                            return Ok(());
                        }
                        None
                    }
                };
                let cell = opened.key_cell();
                let stamp = |mut data: ForensicData| {
                    if let Some(ts) = last_write {
                        data.set(REGISTRY_KEY_LAST_WRITE, ts);
                    }
                    if let Some(cell) = cell {
                        data.set(REGISTRY_KEY_CELL, u64::from(cell));
                    }
                    Ok(data)
                };
                let flow = match read {
                    Read::Value(name) => match opened.value(&name) {
                        Ok(value) => output.emit(stamp(record(Some((&name, &value))))),
                        Err(e) if e.is_registry_not_found() => OutputFlow::Continue,
                        Err(e) => output.emit(Err(at(e))),
                    },
                    // Lazily, so one unreadable value is one `Err` record and the key's other
                    // values still arrive (`values()` can only fail the whole listing).
                    Read::Key | Read::ValuesOf => match opened.values_iter() {
                        Ok(values) => {
                            let mut listed = 0usize;
                            let mut flow = OutputFlow::Continue;
                            for value in values {
                                listed += 1;
                                flow = output.emit(match value {
                                    Ok((name, value)) => stamp(record(Some((&name, &value)))),
                                    Err(e) => Err(at(e)),
                                });
                                if flow == OutputFlow::Stop {
                                    break;
                                }
                            }
                            if flow == OutputFlow::Continue && listed == 0 && read == Read::Key {
                                flow = output.emit(stamp(record(None)));
                            }
                            flow
                        }
                        Err(e) => output.emit(Err(at(e))),
                    },
                };
                if flow == OutputFlow::Stop {
                    return Ok(());
                }
            }
            Ok(())
        }))
    }
}

/// Every key to read, sorted by path, each once (the first definition in catalog order that
/// names it), plus what went wrong while expanding the patterns.
fn plan(
    registry: &dyn Registry,
    catalog: &dyn ArtifactCatalog,
    host: &HostProfile,
    max_keys: usize,
) -> (Plan, Vec<ForensicResult<ForensicData>>) {
    let mut targets: Plan = BTreeMap::new();
    let mut errors: Vec<ForensicResult<ForensicData>> = Vec::new();
    for def in catalog.iter() {
        let names_registry = def.sources.iter().any(|entry| {
            matches!(
                entry.source,
                ArtifactSource::RegistryKey { .. } | ArtifactSource::RegistryValue { .. }
            )
        });
        if !names_registry || !def.supports(Os::Windows) {
            continue;
        }
        let expansion = expand(def, catalog, host, Os::Windows);
        let at = |pattern: &str, e: ForensicError| {
            Err(ForensicError::other(
                PARSER_ID,
                format!("{}: expanding {pattern}: {e}", def.name),
            ))
        };
        let mut found: Vec<((KeyPath, Read), Option<String>)> = Vec::new();
        for key in &expansion.keys {
            match registry.expand_key_pattern_paths(&key.pattern) {
                Ok(paths) => {
                    found.extend(paths.into_iter().map(|p| ((p, Read::Key), key.sid.clone())))
                }
                Err(e) => errors.push(at(&key.pattern, e)),
            }
            if let Some(parent) = key.pattern.strip_suffix("\\*") {
                match registry.expand_key_pattern_paths(parent) {
                    Ok(paths) => found.extend(
                        paths
                            .into_iter()
                            .map(|p| ((p, Read::ValuesOf), key.sid.clone())),
                    ),
                    Err(e) => errors.push(at(parent, e)),
                }
            }
        }
        for value in &expansion.values {
            match registry.expand_key_pattern_paths(&value.key) {
                Ok(paths) => found.extend(
                    paths
                        .into_iter()
                        .map(|p| ((p, Read::Value(value.value.clone())), value.sid.clone())),
                ),
                Err(e) => errors.push(at(&value.key, e)),
            }
        }
        if found.len() > max_keys {
            errors.push(Err(ForensicError::limit_exceeded(
                "core.registry_collector (only the first keys of this definition by path were collected)",
                LimitExceeded::EntriesPerContainer {
                    at: found.len() as u64,
                    max: max_keys as u64,
                },
            )
            .with_path(def.name.as_ref())));
            found.sort_by(|a, b| a.0.cmp(&b.0));
            found.truncate(max_keys);
        }
        for (key, sid) in found {
            targets.entry(key).or_insert_with(|| Target {
                definition: def.name.clone(),
                sid,
            });
        }
    }
    (targets, errors)
}

/// The ECS short form of a hive designator (`HKEY_LOCAL_MACHINE` → `HKLM`), as written when it
/// already is one, or isn't a hive this knows.
fn hive_abbreviation(hive: &str) -> String {
    match hive.to_ascii_uppercase().as_str() {
        "HKEY_LOCAL_MACHINE" => "HKLM".into(),
        "HKEY_USERS" => "HKU".into(),
        "HKEY_CURRENT_USER" => "HKCU".into(),
        "HKEY_CLASSES_ROOT" => "HKCR".into(),
        "HKEY_CURRENT_CONFIG" => "HKCC".into(),
        _ => hive.to_string(),
    }
}

/// The value's type and its data as stored: strings and numbers as text, everything else as
/// base64 bytes.
fn set_data(data: &mut ForensicData, value: &RegValue) {
    data.set(REGISTRY_DATA_TYPE, value.value_type().name().into_owned());
    let strings: Option<Vec<Text>> = match value {
        RegValue::SZ(s) | RegValue::ExpandSZ(s) | RegValue::Link(s) => {
            Some(vec![Text::Owned(s.to_string())])
        }
        RegValue::MultiSZ(list) => Some(list.iter().map(|s| Text::Owned(s.clone())).collect()),
        RegValue::DWord(v) | RegValue::DWordBigEndian(v) => Some(vec![Text::Owned(v.to_string())]),
        RegValue::QWord(v) => Some(vec![Text::Owned(v.to_string())]),
        _ => None,
    };
    if let Some(strings) = strings {
        data.insert(Text::Borrowed(REGISTRY_DATA_STRINGS), Field::Array(strings));
        return;
    }
    let bytes: &[u8] = match value {
        RegValue::Binary(b)
        | RegValue::ResourceList(b)
        | RegValue::FullResourceDescriptor(b)
        | RegValue::ResourceRequirementsList(b) => b,
        RegValue::Unknown { data, .. } => data,
        _ => &[],
    };
    if !bytes.is_empty() {
        data.set(REGISTRY_DATA_BYTES, base64(bytes));
    }
}

/// Standard base64 (RFC 4648, padded).
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> shift) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::sync::Arc;

    use super::*;
    use crate::catalog::{ArtifactDefinition, RegistryValueRef, SliceCatalog, SourceEntry};
    use crate::core::cancel::CancellationToken;
    use crate::pipeline::context::TriageContext;
    use crate::pipeline::sources::TriageSources;
    use crate::traits::registry::{KeyEntry, KeyInfo, PredefinedHive, RawKey, RegString};
    use crate::utils::testing::{TestingRegistry, collect_run};
    use crate::utils::time::ForensicTimestamp;

    const ALICE: &str = "S-1-5-21-1-2-3-1001";
    const NT: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

    fn def(name: &'static str, source: ArtifactSource) -> ArtifactDefinition {
        ArtifactDefinition {
            name: Cow::Borrowed(name),
            aliases: Cow::Borrowed(&[]),
            doc: Cow::Borrowed(""),
            sources: Cow::Owned(vec![SourceEntry {
                source,
                supported_os: Cow::Borrowed(&[]),
            }]),
            supported_os: Cow::Borrowed(&[Os::Windows]),
            urls: Cow::Borrowed(&[]),
        }
    }

    fn keys(keys: &'static [Text]) -> ArtifactSource {
        ArtifactSource::RegistryKey {
            keys: Cow::Borrowed(keys),
        }
    }

    /// The real definitions' shapes: Run keys (`\*`, machine and per user), a named value
    /// (AppCompatCache), a key with no wildcard (MountedDevices), and a second definition naming
    /// a key the first already does.
    fn catalog() -> Arc<dyn ArtifactCatalog> {
        Arc::new(
            SliceCatalog::new(vec![
                def(
                    "WindowsAppCompatCache",
                    ArtifactSource::RegistryValue {
                        pairs: Cow::Owned(vec![RegistryValueRef {
                            key: Cow::Borrowed(
                                r"HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager\AppCompatCache",
                            ),
                            value: Cow::Borrowed("AppCompatCache"),
                        }]),
                    },
                ),
                def(
                    "WindowsMountedDevices",
                    keys(&[Cow::Borrowed(r"HKEY_LOCAL_MACHINE\System\MountedDevices")]),
                ),
                def(
                    "WindowsRunKeys",
                    keys(&[
                        Cow::Borrowed(
                            r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run\*",
                        ),
                        Cow::Borrowed(
                            r"HKEY_USERS\%%users.sid%%\Software\Microsoft\Windows\CurrentVersion\Run\*",
                        ),
                    ]),
                ),
                def(
                    "ZDuplicateRunKeys",
                    keys(&[Cow::Borrowed(
                        r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run\*",
                    )]),
                ),
            ])
            .unwrap(),
        )
    }

    fn registry() -> TestingRegistry {
        let mut reg = TestingRegistry::empty();
        reg.add_value(NT, "SystemRoot", RegValue::new_sz(r"C:\Windows"));
        reg.add_value(
            &format!(r"{NT}\ProfileList\{ALICE}"),
            "ProfileImagePath",
            RegValue::new_sz(r"C:\Users\alice"),
        );
        let machine_run = format!(r"HKLM\{RUN}");
        reg.add_value(
            &machine_run,
            "Updater",
            RegValue::new_sz(r"C:\Tools\upd.exe"),
        );
        reg.set_last_write(
            &machine_run,
            ForensicTimestamp::from_win_filetime(133_514_430_235_959_706),
        );
        reg.add_value(
            &format!(r"HKU\{ALICE}\{RUN}"),
            "OneDrive",
            RegValue::ExpandSZ(r"%LOCALAPPDATA%\OneDrive.exe".into()),
        );
        reg.add_value(
            r"HKLM\System\CurrentControlSet\Control\Session Manager\AppCompatCache",
            "AppCompatCache",
            RegValue::Binary(b"foobar".to_vec()),
        );
        reg.add_key(r"HKLM\System\MountedDevices");
        reg
    }

    fn run(sources: &TriageSources) -> Vec<ForensicData> {
        let triage = TriageContext::new("HOST", "t");
        let cancellation = CancellationToken::new();
        let ctx = ParseContext::new(sources, &triage, &cancellation);
        let parser = RegistryCollector::new();
        assert!(parser.can_parse(&ctx));
        let records: Vec<ForensicData> = collect_run(parser.open(&ctx).unwrap())
            .unwrap()
            .into_iter()
            .map(|item| item.unwrap())
            .collect();
        if !records.is_empty() {
            crate::utils::testing::assert_records_conform(parser.descriptor(), &records);
        }
        records
    }

    fn sources() -> TriageSources {
        TriageSources::builder()
            .registry(Arc::new(registry()))
            .catalog(catalog())
            .acquisition(Acquisition::ImageRead)
            .build()
    }

    /// A cap of the collector's own is a limit, not damage, and whoever reads the error can tell
    /// which definition it cut.
    #[test]
    fn a_definition_past_the_cap_is_cut_and_says_so_as_a_limit() {
        let mut reg = registry();
        for i in 0..3 {
            reg.add_key(&format!(r"HKLM\Software\Capped\{i}"));
        }
        let catalog = SliceCatalog::new(vec![def(
            "Capped",
            keys(&[Cow::Borrowed(r"HKEY_LOCAL_MACHINE\Software\Capped\*")]),
        )])
        .unwrap();
        let sources = TriageSources::builder()
            .registry(Arc::new(reg))
            .catalog(Arc::new(catalog))
            .acquisition(Acquisition::ImageRead)
            .build();
        let triage = TriageContext::new("HOST", "t");
        let cancellation = CancellationToken::new();
        let ctx = ParseContext::new(&sources, &triage, &cancellation);
        let parser = RegistryCollector::new().with_max_keys(2);
        let items = collect_run(parser.open(&ctx).unwrap()).unwrap();
        let errors: Vec<&ForensicError> = items.iter().filter_map(|i| i.as_ref().err()).collect();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].kind(), crate::err::ErrorKind::LimitExceeded);
        let text = errors[0].to_string();
        assert!(
            text.contains("Capped") && text.contains("limit 2"),
            "{text}"
        );
        // The parent of the pattern and its three keys match; two are read.
        assert!(items.len() - errors.len() <= 2, "{}", items.len());
    }

    fn text<'a>(data: &'a ForensicData, field: &str) -> Option<&'a str> {
        data.field_as_str(field)
    }

    #[test]
    fn run_entries_are_the_values_of_the_run_key_each_with_its_definition_and_user() {
        let records = run(&sources());
        type Row<'a> = (
            Option<&'a str>,
            Option<&'a str>,
            Option<&'a str>,
            Option<&'a str>,
        );
        let run: Vec<Row<'_>> = records
            .iter()
            .filter(|d| text(d, ARTIFACT_DEFINITION) == Some("WindowsRunKeys"))
            .map(|d| {
                (
                    text(d, REGISTRY_HIVE),
                    text(d, REGISTRY_VALUE),
                    text(d, USER_ID),
                    text(d, REGISTRY_DATA_TYPE),
                )
            })
            .collect();
        assert_eq!(
            run,
            vec![
                (Some("HKLM"), Some("Updater"), None, Some("REG_SZ")),
                (
                    Some("HKU"),
                    Some("OneDrive"),
                    Some(ALICE),
                    Some("REG_EXPAND_SZ")
                ),
            ]
        );
        let updater = records
            .iter()
            .find(|d| text(d, REGISTRY_VALUE) == Some("Updater"))
            .unwrap();
        assert_eq!(
            updater.field(REGISTRY_DATA_STRINGS),
            Some(&Field::Array(vec![Text::Borrowed(r"C:\Tools\upd.exe")]))
        );
        assert_eq!(text(updater, REGISTRY_KEY), Some(RUN));
        assert!(updater.field(REGISTRY_KEY_LAST_WRITE).is_some());
        // A key's last write is not the value's event time.
        assert!(updater.field(crate::dictionary::TIMESTAMP).is_none());
    }

    #[test]
    fn keys_whose_names_decode_alike_are_each_read_by_their_stored_name() {
        let mut reg = registry();
        let run_key = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run";
        for (bytes, n) in [
            ([0x00u8, 0xD8, 0x41, 0x00], 1u32),
            ([0x01, 0xD8, 0x41, 0x00], 2),
        ] {
            let child = reg.add_key_raw(
                run_key,
                crate::traits::registry::RegString::utf16le(bytes.to_vec()),
            );
            reg.add_value(&child, "Payload", RegValue::DWord(n));
        }
        let records = run(&TriageSources::builder()
            .registry(Arc::new(reg))
            .catalog(catalog())
            .acquisition(Acquisition::ImageRead)
            .build());
        let mut payloads: Vec<String> = records
            .iter()
            .filter(|r| text(r, REGISTRY_VALUE) == Some("Payload"))
            .map(|r| format!("{:?}", r.field("registry.data.strings")))
            .collect();
        payloads.sort();
        assert_eq!(
            payloads.len(),
            2,
            "both keys are read, not one twice or none: {payloads:?}"
        );
        assert_ne!(payloads[0], payloads[1]);
    }

    #[test]
    fn a_key_two_definitions_name_is_collected_once_for_the_first() {
        let records = run(&sources());
        assert!(
            records
                .iter()
                .all(|d| text(d, ARTIFACT_DEFINITION) != Some("ZDuplicateRunKeys"))
        );
        assert_eq!(
            records
                .iter()
                .filter(|d| text(d, REGISTRY_VALUE) == Some("Updater"))
                .count(),
            1
        );
    }

    #[test]
    fn a_named_binary_value_is_kept_as_base64_and_a_key_without_values_still_shows() {
        let records = run(&sources());
        let cache = records
            .iter()
            .find(|d| text(d, ARTIFACT_DEFINITION) == Some("WindowsAppCompatCache"))
            .unwrap();
        assert_eq!(text(cache, REGISTRY_DATA_TYPE), Some("REG_BINARY"));
        assert_eq!(text(cache, REGISTRY_DATA_BYTES), Some("Zm9vYmFy"));
        assert!(cache.field(REGISTRY_DATA_STRINGS).is_none());
        let mounted: Vec<&ForensicData> = records
            .iter()
            .filter(|d| text(d, ARTIFACT_DEFINITION) == Some("WindowsMountedDevices"))
            .collect();
        assert_eq!(mounted.len(), 1);
        assert!(mounted[0].field(REGISTRY_VALUE).is_none());
        assert_eq!(
            text(mounted[0], REGISTRY_PATH),
            Some(r"HKEY_LOCAL_MACHINE\System\MountedDevices")
        );
    }

    #[test]
    fn each_key_is_its_own_provenance_source() {
        let triage = TriageContext::new("HOST", "t");
        let store = triage.provenance_store();
        let cancellation = CancellationToken::new();
        let sources = sources();
        let ctx = ParseContext::new(&sources, &triage, &cancellation);
        let records = collect_run(RegistryCollector::new().open(&ctx).unwrap()).unwrap();
        for record in records.iter().map(|r| r.as_ref().unwrap()) {
            let key = text(record, REGISTRY_PATH).unwrap();
            let source = store.get(record.provenance()).unwrap().source;
            let SourceKey::Path(path) = source else {
                panic!("{source:?}");
            };
            assert!(key.starts_with(&path), "{key} from {path}");
        }
    }

    /// A reader that names the hive behind every key, like a hive file or a memory image.
    struct Hived(TestingRegistry);

    impl Registry for Hived {
        fn root(&self, hive: PredefinedHive) -> ForensicResult<RawKey> {
            self.0.root(hive)
        }
        fn open_raw(&self, parent: &RawKey, name: &str) -> ForensicResult<RawKey> {
            self.0.open_raw(parent, name)
        }
        fn close_raw(&self, key: &RawKey) {
            self.0.close_raw(key)
        }
        fn read_raw(&self, key: &RawKey, value: &str) -> ForensicResult<RegValue> {
            self.0.read_raw(key, value)
        }
        fn values_raw(&self, key: &RawKey) -> ForensicResult<Vec<(RegString, RegValue)>> {
            self.0.values_raw(key)
        }
        fn keys_raw(&self, key: &RawKey) -> ForensicResult<Vec<KeyEntry>> {
            self.0.keys_raw(key)
        }
        fn info_raw(&self, key: &RawKey) -> ForensicResult<KeyInfo> {
            self.0.info_raw(key)
        }
        fn values_iter_raw<'a>(
            &'a self,
            key: &RawKey,
        ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<(RegString, RegValue)>> + 'a>>
        {
            self.0.values_iter_raw(key)
        }
        fn keys_iter_raw<'a>(
            &'a self,
            key: &RawKey,
        ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<KeyEntry>> + 'a>> {
            self.0.keys_iter_raw(key)
        }
        fn hive_source(&self, _key: &RawKey) -> Option<SourceKey> {
            Some(SourceKey::Path("/evidence/host7.raw#hive@ffff8001".into()))
        }
        fn key_cell(&self, _key: &RawKey) -> Option<u32> {
            Some(0x2c40)
        }
    }

    #[test]
    fn a_named_hive_comes_before_the_key_path() {
        let triage = TriageContext::new("HOST", "t");
        let store = triage.provenance_store();
        let cancellation = CancellationToken::new();
        let sources = TriageSources::builder()
            .registry(Arc::new(Hived(registry())))
            .catalog(catalog())
            .acquisition(Acquisition::Memory)
            .build();
        let ctx = ParseContext::new(&sources, &triage, &cancellation);
        let records = collect_run(RegistryCollector::new().open(&ctx).unwrap()).unwrap();
        assert!(!records.is_empty());
        for record in records.iter().map(|r| r.as_ref().unwrap()) {
            let key = text(record, REGISTRY_PATH).unwrap();
            let p = store.get(record.provenance()).unwrap();
            assert_eq!(p.acquisition, Acquisition::Memory);
            let SourceKey::Chain(parts) = p.source else {
                panic!("{:?}", p.source);
            };
            let [SourceKey::Path(hive), SourceKey::Path(path)] = parts.as_slice() else {
                panic!("{parts:?}");
            };
            assert_eq!(hive, "/evidence/host7.raw#hive@ffff8001");
            assert!(key.starts_with(path.as_str()), "{key} from {path}");
            assert_eq!(
                crate::memory::record_locus(record),
                crate::provenance::Locus::Hive {
                    cell: 0x2c40,
                    value_index: 0
                }
            );
        }
    }

    #[test]
    fn a_source_with_no_user_hives_is_no_match_not_an_error() {
        let mut machine_only = TestingRegistry::empty();
        machine_only.add_value(
            &format!(r"HKLM\{RUN}"),
            "Updater",
            RegValue::new_sz(r"C:\Tools\upd.exe"),
        );
        let sources = TriageSources::builder()
            .registry(Arc::new(machine_only))
            .catalog(catalog())
            .acquisition(Acquisition::ImageRead)
            .build();
        // `run` unwraps every item: an `Err` for the missing `HKEY_USERS` would fail here.
        let records = run(&sources);
        assert_eq!(records.len(), 1);
    }

    #[test]
    fn without_a_registry_or_a_catalog_it_declines() {
        let triage = TriageContext::new("HOST", "t");
        let cancellation = CancellationToken::new();
        for sources in [
            TriageSources::builder().catalog(catalog()).build(),
            TriageSources::builder()
                .registry(Arc::new(registry()))
                .build(),
        ] {
            let ctx = ParseContext::new(&sources, &triage, &cancellation);
            assert!(!RegistryCollector::new().can_parse(&ctx));
        }
    }

    #[test]
    fn base64_matches_rfc_4648_vectors() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), expected, "{input}");
        }
    }
}

//! Built-in [`ResourceProvider`]s over the core evidence traits.
//!
//! Each wraps one forensic-rs trait object (`Registry`, `FileSystem`,
//! `EventLogReader`, `ForensicDb`) and exposes it as a navigable tree. Attach
//! [`super::hooks::ProviderHook`]s with [`super::hooks::HookedProvider`].

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::{Arc, Mutex};

use crate::core::cancel::CancellationToken;
use crate::core::path::FPath;
use crate::err::{ErrorKind, ForensicError};
use crate::field::Text;
use crate::traits::db::ForensicDb;
use crate::traits::events::{EventLogQuery, EventLogReader};
use crate::traits::registry::{Registry, RegistryExt};
use crate::traits::vfs::{FileSystem, FileSystemExt, VFileType};

use super::resources::{HOOK_PROBE_LEN, child_path};
use super::{
    CapabilityError, CapabilityErrorKind, CapabilityResult, CapabilityValue, ResourceContent,
    ResourceEntry, ResourceId, ResourceKind, ResourceMetadata, ResourceProvider,
    ResourceProviderDescriptor,
};

// ============================================================================
// RegistryProvider
// ============================================================================

const HIVE_ROOT_NAMES: &[&str] = &[
    "HKEY_LOCAL_MACHINE",
    "HKEY_CURRENT_USER",
    "HKEY_USERS",
    "HKEY_CLASSES_ROOT",
    "HKEY_CURRENT_CONFIG",
];

const REGISTRY: &str = "registry resource";

/// Resource provider wrapping a `Registry`.
///
/// Paths are registry paths (`HKEY_USERS\S-1-...\Volatile Environment`). The
/// root lists the hive roots; a key lists its subkeys (containers) then its
/// values (leaves), in the backend's order. A value path reads as a
/// structured [`CapabilityValue`] (`From<RegValue>`).
pub struct RegistryProvider {
    inner: Arc<dyn Registry>,
    descriptor: ResourceProviderDescriptor,
}

impl RegistryProvider {
    pub fn new(registry: Arc<dyn Registry>) -> Self {
        Self {
            inner: registry,
            descriptor: ResourceProviderDescriptor {
                id: "registry".to_string(),
                title: "Registry".to_string(),
                description: "Forensic Windows Registry resources".to_string(),
            },
        }
    }

    /// Set the human-readable title.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.descriptor.title = name.into();
        self
    }

    /// Set the stable provider ID callers address this provider by.
    pub fn with_resource_id(mut self, id: impl Into<String>) -> Self {
        self.descriptor.id = id.into();
        self
    }

    fn entry(&self, parent: &str, name: String, kind: ResourceKind) -> ResourceEntry {
        ResourceEntry {
            id: ResourceId::new(self.descriptor.id.clone(), child_path(parent, &name)),
            name,
            kind,
            description: None,
        }
    }
}

impl ResourceProvider for RegistryProvider {
    fn descriptor(&self) -> &ResourceProviderDescriptor {
        &self.descriptor
    }

    fn children(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Vec<ResourceEntry>> {
        ensure_not_cancelled(cancellation)?;
        if path.is_empty() {
            return Ok(HIVE_ROOT_NAMES
                .iter()
                .map(|name| self.entry(path, name.to_string(), ResourceKind::Container))
                .collect());
        }
        // A bare hive name (no `\`) has no key/value component to enumerate
        // — mirrors the old backend's "cannot enumerate hive root directly"
        // restriction.
        if !path.contains('\\') {
            return Err(forensic(
                ForensicError::other(
                    "RegistryProvider",
                    "Cannot enumerate hive root directly".to_string(),
                ),
                REGISTRY,
            ));
        }
        let key = self.inner.key(path).map_err(|e| forensic(e, REGISTRY))?;
        let keys = key.keys().map_err(|e| forensic(e, REGISTRY))?;
        let values = key.values().map_err(|e| forensic(e, REGISTRY))?;
        let mut entries = Vec::with_capacity(keys.len() + values.len());
        for subkey in keys {
            ensure_not_cancelled(cancellation)?;
            entries.push(self.entry(path, subkey.name.to_string(), ResourceKind::Container));
        }
        for (name, _) in values {
            ensure_not_cancelled(cancellation)?;
            entries.push(self.entry(path, name.to_string(), ResourceKind::Leaf));
        }
        Ok(entries)
    }

    fn read(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceContent> {
        ensure_not_cancelled(cancellation)?;
        let hive_root = || {
            forensic(
                ForensicError::other(
                    "RegistryProvider",
                    "Cannot read values from hive root".to_string(),
                ),
                REGISTRY,
            )
        };
        let (key_path, value_name) = path.rsplit_once('\\').ok_or_else(hive_root)?;
        if !key_path.contains('\\') {
            // `key_path` is itself a bare hive name — mirrors the old
            // backend's "cannot read values from hive root" restriction.
            return Err(hive_root());
        }
        let value = self
            .inner
            .value(key_path, value_name)
            .map_err(|e| forensic(e, REGISTRY))?;
        ensure_not_cancelled(cancellation)?;
        Ok(ResourceContent::Structured {
            value: CapabilityValue::from(value),
            media_type: Some("application/vnd.forensic-rs.registry-value".to_string()),
        })
    }

    fn metadata(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceMetadata> {
        ensure_not_cancelled(cancellation)?;
        if !path.contains('\\') {
            return Err(forensic(
                ForensicError::other(
                    "RegistryProvider",
                    "Cannot get metadata of hive root".to_string(),
                ),
                REGISTRY,
            ));
        }
        let key = self.inner.key(path).map_err(|e| forensic(e, REGISTRY))?;
        let info = key.info().map_err(|e| forensic(e, REGISTRY))?;
        let mut values = BTreeMap::new();
        values.insert(
            Text::Borrowed("last_written"),
            info.last_write_time
                .map(CapabilityValue::Timestamp)
                .unwrap_or(CapabilityValue::Null),
        );
        values.insert(
            Text::Borrowed("subkeys"),
            CapabilityValue::U64(info.subkeys as u64),
        );
        values.insert(
            Text::Borrowed("values"),
            CapabilityValue::U64(info.values as u64),
        );
        Ok(ResourceMetadata {
            media_type: None,
            size: None,
            values,
        })
    }
}

// ============================================================================
// VfsProvider
// ============================================================================

const FILESYSTEM: &str = "filesystem resource";

/// Resource provider wrapping a `FileSystem`.
///
/// Paths are filesystem paths; the root lists `/`. A directory lists its
/// entries sorted by path (directories are containers, everything else a
/// leaf). A file reads as UTF-8 text when it decodes, raw bytes otherwise.
/// Hooks inspect only the first [`HOOK_PROBE_LEN`] bytes of a file
/// ([`ResourceProvider::probe_value`]).
pub struct VfsProvider {
    inner: Arc<dyn FileSystem>,
    descriptor: ResourceProviderDescriptor,
}

impl VfsProvider {
    pub fn new(vfs: Arc<dyn FileSystem>) -> Self {
        Self {
            inner: vfs,
            descriptor: ResourceProviderDescriptor {
                id: "filesystem".to_string(),
                title: "Filesystem".to_string(),
                description: "Forensic virtual filesystem resources".to_string(),
            },
        }
    }

    /// Set the human-readable title.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.descriptor.title = name.into();
        self
    }

    /// Set the stable provider ID callers address this provider by.
    pub fn with_resource_id(mut self, id: impl Into<String>) -> Self {
        self.descriptor.id = id.into();
        self
    }
}

impl ResourceProvider for VfsProvider {
    fn descriptor(&self) -> &ResourceProviderDescriptor {
        &self.descriptor
    }

    fn children(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Vec<ResourceEntry>> {
        ensure_not_cancelled(cancellation)?;
        let directory = if path.is_empty() { "/" } else { path };
        let entries = self
            .inner
            .read_dir(FPath::new(directory))
            .map_err(|e| forensic(e, FILESYSTEM))?;
        let mut resources = Vec::new();
        for entry in entries {
            ensure_not_cancelled(cancellation)?;
            let entry = entry.map_err(|e| forensic(e, FILESYSTEM))?;
            let kind = match entry.file_type {
                VFileType::Directory => ResourceKind::Container,
                _ => ResourceKind::Leaf,
            };
            let name = entry.file_name().unwrap_or_default().to_string();
            resources.push(ResourceEntry {
                id: ResourceId::new(self.descriptor.id.clone(), entry.path.to_string()),
                name,
                kind,
                description: None,
            });
        }
        // `read_dir` order is whatever the backend (or the host OS) yields.
        resources.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(resources)
    }

    fn read(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceContent> {
        ensure_not_cancelled(cancellation)?;
        let data = self
            .inner
            .read_all(FPath::new(path))
            .map_err(|e| forensic(e, FILESYSTEM))?;
        match String::from_utf8(data) {
            Ok(text) => Ok(ResourceContent::Text {
                text,
                media_type: Some("text/plain".to_string()),
            }),
            Err(error) => Ok(ResourceContent::Bytes {
                data: error.into_bytes(),
                media_type: Some("application/octet-stream".to_string()),
            }),
        }
    }

    fn metadata(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceMetadata> {
        ensure_not_cancelled(cancellation)?;
        let metadata = self
            .inner
            .metadata(FPath::new(path))
            .map_err(|e| forensic(e, FILESYSTEM))?;
        let mut values = BTreeMap::new();
        values.insert(
            Text::Borrowed("created"),
            metadata
                .created_opt()
                .copied()
                .map(CapabilityValue::Timestamp)
                .unwrap_or(CapabilityValue::Null),
        );
        values.insert(
            Text::Borrowed("accessed"),
            metadata
                .accessed_opt()
                .copied()
                .map(CapabilityValue::Timestamp)
                .unwrap_or(CapabilityValue::Null),
        );
        values.insert(
            Text::Borrowed("modified"),
            metadata
                .modified_opt()
                .copied()
                .map(CapabilityValue::Timestamp)
                .unwrap_or(CapabilityValue::Null),
        );
        // Format-specific facts (an OLE document's author, a PE's compile timestamp, ...), when
        // the wrapped backend has them. `or_insert_with` rather than `insert`: a backend must
        // never be able to shadow the `created`/`accessed`/`modified` keys core already placed
        // in this map (the file's real `size` is a separate `ResourceMetadata` struct field, not
        // a `values` entry, so there is nothing here for a backend to shadow it with). Shadowing
        // these three is structurally impossible today since every attribute key is dotted and
        // these are bare, but the guard costs nothing and survives a future core key gaining a
        // dot in it. A failed attribute fetch degrades to "no extra keys", never to a failed
        // `metadata` call -- `metadata` succeeding above is already the stronger guarantee this
        // method makes.
        if let Some(attrs) = self.inner.as_attributes() {
            match attrs.attributes(FPath::new(path)) {
                Ok(facts) => {
                    for (key, field) in facts {
                        values
                            .entry(key)
                            .or_insert_with(|| CapabilityValue::from(field));
                    }
                }
                Err(error) => {
                    crate::debug!(
                        "[VfsProvider] path attributes unavailable: {}",
                        error.kind()
                    )
                }
            }
        }
        Ok(ResourceMetadata {
            media_type: None,
            size: Some(metadata.len()),
            values,
        })
    }

    /// The first [`HOOK_PROBE_LEN`] bytes of the file, as `Bytes`: files can
    /// be large, so hooks never see the whole file just to run
    /// `matches_value`.
    fn probe_value(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<CapabilityValue> {
        ensure_not_cancelled(cancellation)?;
        let file = self
            .inner
            .open(FPath::new(path))
            .map_err(|e| forensic(e, FILESYSTEM))?;
        let mut peek = Vec::with_capacity(HOOK_PROBE_LEN);
        file.take(HOOK_PROBE_LEN as u64)
            .read_to_end(&mut peek)
            .map_err(|e| forensic(ForensicError::from(e), FILESYSTEM))?;
        Ok(CapabilityValue::Bytes(peek))
    }
}

// ============================================================================
// EventLogProvider
// ============================================================================

const EVENT_LOG: &str = "event log resource";

/// Resource provider wrapping an `EventLogReader`.
///
/// The root lists channels; a channel lists its records as
/// `<channel>/<record_id>:<event_id>` leaves (described by their timestamp),
/// in the reader's order. A record reads as a structured object.
pub struct EventLogProvider {
    inner: Mutex<Box<dyn EventLogReader + Send>>,
    descriptor: ResourceProviderDescriptor,
}

impl EventLogProvider {
    pub fn new(reader: Box<dyn EventLogReader + Send>) -> Self {
        Self {
            inner: Mutex::new(reader),
            descriptor: ResourceProviderDescriptor {
                id: "event-log".to_string(),
                title: "Events".to_string(),
                description: "Forensic event log resources".to_string(),
            },
        }
    }

    /// Set the human-readable title.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.descriptor.title = name.into();
        self
    }

    /// Set the stable provider ID callers address this provider by.
    pub fn with_resource_id(mut self, id: impl Into<String>) -> Self {
        self.descriptor.id = id.into();
        self
    }

    fn reader(
        &self,
    ) -> CapabilityResult<std::sync::MutexGuard<'_, Box<dyn EventLogReader + Send>>> {
        self.inner.lock().map_err(|_| {
            forensic(
                ForensicError::other("EventLogProvider", "reader lock poisoned".to_string()),
                EVENT_LOG,
            )
        })
    }
}

impl ResourceProvider for EventLogProvider {
    fn descriptor(&self) -> &ResourceProviderDescriptor {
        &self.descriptor
    }

    fn children(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Vec<ResourceEntry>> {
        ensure_not_cancelled(cancellation)?;
        let reader = self.reader()?;
        if path.is_empty() {
            let channels = reader.channels().map_err(|e| forensic(e, EVENT_LOG))?;
            return Ok(channels
                .into_iter()
                .map(|channel| ResourceEntry {
                    id: ResourceId::new(self.descriptor.id.clone(), child_path(path, &channel)),
                    name: channel,
                    kind: ResourceKind::Container,
                    description: None,
                })
                .collect());
        }

        // path = channel name; list events as leaves
        let query = EventLogQuery::new().with_channels(&[path]);
        let mut records = reader.query(&query).map_err(|e| forensic(e, EVENT_LOG))?;
        let mut entries = Vec::new();
        while let Some(record) = records.next().map_err(|e| forensic(e, EVENT_LOG))? {
            ensure_not_cancelled(cancellation)?;
            // `record_id:event_id`, or just the record id when the record
            // states no event id. `read` only parses the record id.
            let name = match record.event_id {
                Some(event_id) => format!("{}:{}", record.record_id, event_id),
                None => record.record_id.to_string(),
            };
            entries.push(ResourceEntry {
                id: ResourceId::new(self.descriptor.id.clone(), child_path(path, &name)),
                name,
                kind: ResourceKind::Leaf,
                description: Some(record.timestamp.to_string()),
            });
        }
        Ok(entries)
    }

    fn read(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceContent> {
        ensure_not_cancelled(cancellation)?;
        // path = "channel/record_id:event_id"
        let not_found = || {
            CapabilityError::new(
                CapabilityErrorKind::NotFound,
                "event log resource not found",
            )
        };
        let (channel, record_part) = path.split_once('/').ok_or_else(not_found)?;
        let record_id: u64 = record_part
            .split(':')
            .next()
            .and_then(|id| id.parse().ok())
            .ok_or_else(not_found)?;

        let reader = self.reader()?;
        let query = EventLogQuery::new().with_channels(&[channel]);
        let mut records = reader.query(&query).map_err(|e| forensic(e, EVENT_LOG))?;
        while let Some(record) = records.next().map_err(|e| forensic(e, EVENT_LOG))? {
            ensure_not_cancelled(cancellation)?;
            if record.record_id != record_id {
                continue;
            }
            let mut map = BTreeMap::new();
            map.insert(
                Text::Borrowed("record_id"),
                CapabilityValue::U64(record.record_id),
            );
            if let Some(event_id) = record.event_id {
                map.insert(
                    Text::Borrowed("event_id"),
                    CapabilityValue::U64(event_id as u64),
                );
            }
            if let Some(channel) = record.channel {
                map.insert(
                    Text::Borrowed("channel"),
                    CapabilityValue::Text(Text::Owned(channel)),
                );
            }
            if let Some(provider) = record.provider {
                map.insert(
                    Text::Borrowed("provider"),
                    CapabilityValue::Text(Text::Owned(provider)),
                );
            }
            map.insert(
                Text::Borrowed("timestamp"),
                CapabilityValue::Timestamp(record.timestamp),
            );
            for (key, value) in record.data {
                map.insert(key, value.into());
            }
            return Ok(ResourceContent::Structured {
                value: CapabilityValue::Object(map),
                media_type: Some("application/vnd.forensic-rs.event-record".to_string()),
            });
        }
        Err(not_found())
    }

    fn metadata(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceMetadata> {
        ensure_not_cancelled(cancellation)?;
        let reader = self.reader()?;
        let mut values = BTreeMap::new();
        let channel = path.split('/').next().unwrap_or(path);
        match reader.event_count(channel) {
            Ok(count) => {
                values.insert(Text::Borrowed("event_count"), CapabilityValue::U64(count));
            }
            // `event_count` is an optional reader capability.
            Err(error) if error.kind() == ErrorKind::Unsupported => {}
            Err(error) => return Err(forensic(error, EVENT_LOG)),
        }
        Ok(ResourceMetadata {
            media_type: None,
            size: None,
            values,
        })
    }
}

// ============================================================================
// DatabaseProvider
// ============================================================================

const DATABASE: &str = "database resource";

/// Resource provider wrapping a `ForensicDb`.
///
/// The root lists tables; a table lists its rows as `<table>/<index>` leaves
/// (described by their first column), in the database's row order. A row
/// reads as a structured object keyed by column name.
pub struct DatabaseProvider {
    inner: Mutex<Box<dyn ForensicDb + Send>>,
    descriptor: ResourceProviderDescriptor,
}

impl DatabaseProvider {
    pub fn new(db: Box<dyn ForensicDb + Send>) -> Self {
        Self {
            inner: Mutex::new(db),
            descriptor: ResourceProviderDescriptor {
                id: "database".to_string(),
                title: "Database".to_string(),
                description: "Forensic database resources".to_string(),
            },
        }
    }

    /// Set the human-readable title.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.descriptor.title = name.into();
        self
    }

    /// Set the stable provider ID callers address this provider by.
    pub fn with_resource_id(mut self, id: impl Into<String>) -> Self {
        self.descriptor.id = id.into();
        self
    }

    fn database(&self) -> CapabilityResult<std::sync::MutexGuard<'_, Box<dyn ForensicDb + Send>>> {
        self.inner.lock().map_err(|_| {
            forensic(
                ForensicError::other("DatabaseProvider", "database lock poisoned".to_string()),
                DATABASE,
            )
        })
    }
}

impl ResourceProvider for DatabaseProvider {
    fn descriptor(&self) -> &ResourceProviderDescriptor {
        &self.descriptor
    }

    fn children(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Vec<ResourceEntry>> {
        ensure_not_cancelled(cancellation)?;
        let database = self.database()?;
        if path.is_empty() {
            let tables = database.list_tables().map_err(|e| forensic(e, DATABASE))?;
            return Ok(tables
                .into_iter()
                .map(|table| ResourceEntry {
                    id: ResourceId::new(self.descriptor.id.clone(), child_path(path, &table)),
                    name: table,
                    kind: ResourceKind::Container,
                    description: None,
                })
                .collect());
        }

        // path = table name; list rows
        let table = database.table(path).map_err(|e| forensic(e, DATABASE))?;
        let mut rows = table.iter_rows().map_err(|e| forensic(e, DATABASE))?;
        let mut entries = Vec::new();
        let mut row_index: u64 = 0;
        while rows.next().map_err(|e| forensic(e, DATABASE))? {
            ensure_not_cancelled(cancellation)?;
            // The first column is only a human-readable label; a row whose
            // first cell does not read still lists, by index.
            let label = rows
                .read_ref(0)
                .map(|value| value.to_string())
                .unwrap_or_else(|_| format!("row_{}", row_index));
            let name = format!("{}/{}", path, row_index);
            entries.push(ResourceEntry {
                id: ResourceId::new(self.descriptor.id.clone(), child_path(path, &name)),
                name,
                kind: ResourceKind::Leaf,
                description: Some(label),
            });
            row_index += 1;
        }
        Ok(entries)
    }

    fn read(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceContent> {
        ensure_not_cancelled(cancellation)?;
        // path = "table/row_index"
        let not_found =
            || CapabilityError::new(CapabilityErrorKind::NotFound, "database resource not found");
        let (table_name, row) = path.rsplit_once('/').ok_or_else(not_found)?;
        let target_row: u64 = row.parse().map_err(|_| not_found())?;

        let database = self.database()?;
        let table = database
            .table(table_name)
            .map_err(|e| forensic(e, DATABASE))?;
        let mut rows = table.iter_rows().map_err(|e| forensic(e, DATABASE))?;
        let column_names: Vec<String> = (0..rows.column_count())
            .filter_map(|index| rows.column_name(index).map(str::to_string))
            .collect();

        let mut index: u64 = 0;
        while rows.next().map_err(|e| forensic(e, DATABASE))? {
            ensure_not_cancelled(cancellation)?;
            if index == target_row {
                let mut map = BTreeMap::new();
                for (column, name) in column_names.iter().enumerate() {
                    let value = rows.read(column).map_err(|e| forensic(e, DATABASE))?;
                    map.insert(Text::Owned(name.clone()), forensic_value(value));
                }
                return Ok(ResourceContent::Structured {
                    value: CapabilityValue::Object(map),
                    media_type: Some("application/vnd.forensic-rs.database-row".to_string()),
                });
            }
            index += 1;
        }
        Err(not_found())
    }

    fn metadata(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceMetadata> {
        ensure_not_cancelled(cancellation)?;
        if path.is_empty() {
            return Ok(ResourceMetadata::default());
        }
        let database = self.database()?;
        let table = database.table(path).map_err(|e| forensic(e, DATABASE))?;
        let mut values = BTreeMap::new();
        if let Some(count) = table.row_count() {
            values.insert(Text::Borrowed("row_count"), CapabilityValue::U64(count));
        }
        let columns = table
            .columns()
            .iter()
            .map(|column| CapabilityValue::Text(Text::Owned(column.name.clone())))
            .collect();
        values.insert(Text::Borrowed("columns"), CapabilityValue::Array(columns));
        Ok(ResourceMetadata {
            media_type: None,
            size: None,
            values,
        })
    }
}

// ============================================================================
// Helpers
// ============================================================================

fn ensure_not_cancelled(cancellation: &CancellationToken) -> CapabilityResult<()> {
    if cancellation.is_cancelled() {
        return Err(CapabilityError::new(
            CapabilityErrorKind::Cancelled,
            "operation cancelled",
        ));
    }
    Ok(())
}

fn forensic(error: ForensicError, what: &str) -> CapabilityError {
    CapabilityError::from_forensic(&error, what)
}

fn forensic_value(value: crate::traits::db::ForensicValue) -> CapabilityValue {
    use crate::traits::db::ForensicValue as FV;
    match value {
        FV::Null => CapabilityValue::Null,
        FV::Bool(v) => CapabilityValue::Bool(v),
        FV::I64(v) => CapabilityValue::I64(v),
        FV::U64(v) => CapabilityValue::U64(v),
        FV::F64(v) => CapabilityValue::F64(v),
        FV::DateTime(ft) => CapabilityValue::Timestamp(ft),
        FV::Guid(v) => {
            let s = format!(
                "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                u32::from_le_bytes([v[0], v[1], v[2], v[3]]),
                u16::from_le_bytes([v[4], v[5]]),
                u16::from_le_bytes([v[6], v[7]]),
                v[8],
                v[9],
                v[10],
                v[11],
                v[12],
                v[13],
                v[14],
                v[15]
            );
            CapabilityValue::Text(Text::Owned(s))
        }
        FV::Text(s) => CapabilityValue::Text(Text::Owned(s)),
        FV::Binary(v) => CapabilityValue::Bytes(v),
    }
}
#[cfg(test)]
mod registry_tests {
    use super::*;
    use crate::capabilities::PageRequest;
    use crate::capabilities::hooks::{HookedProvider, VirtualEntry};
    use crate::core::fs::StdVirtualFS;
    use crate::err::ForensicResult;
    use crate::traits::db::{
        ForensicColumnDef, ForensicColumnType, ForensicRows, ForensicTable, ForensicValueRef,
    };
    use crate::utils::testing::{TestingProviderHook, TestingRegistry, basic_event_log};
    use std::io::Write;
    use std::sync::Arc;

    const ENVIRONMENT_PATH: &str =
        r"HKEY_USERS\S-1-5-21-1366093794-4292800403-1155380978-513\Volatile Environment";

    #[test]
    fn registry_provider_releases_handles_after_success_and_error() {
        let registry = TestingRegistry::new();
        let cached = Arc::clone(&registry.cached);
        let provider = RegistryProvider::new(Arc::new(registry));
        let cancel = CancellationToken::new();

        let value = provider
            .read(&format!(r"{}\USERPROFILE", ENVIRONMENT_PATH), &cancel)
            .expect("Reading an existing registry value must succeed");
        assert!(matches!(
            value,
            ResourceContent::Structured {
                value: CapabilityValue::Text(_),
                ..
            }
        ));
        assert!(cached.lock().unwrap().is_empty());

        let err = provider
            .read(&format!(r"{}\MissingValue", ENVIRONMENT_PATH), &cancel)
            .expect_err("Reading a missing registry value must fail");
        assert_eq!(err.kind, CapabilityErrorKind::NotFound);
        assert!(cached.lock().unwrap().is_empty());
    }

    #[test]
    fn registry_provider_releases_handles_after_child_enumeration() {
        let registry = TestingRegistry::new();
        let cached = Arc::clone(&registry.cached);
        let provider = RegistryProvider::new(Arc::new(registry));
        let cancel = CancellationToken::new();

        let entries = provider
            .children(ENVIRONMENT_PATH, &cancel)
            .expect("Enumerating an existing registry key must succeed");

        assert!(!entries.is_empty());
        assert!(cached.lock().unwrap().is_empty());
    }

    #[test]
    fn registry_provider_lists_subkeys_before_values() {
        let provider = RegistryProvider::new(Arc::new(TestingRegistry::new()));
        let cancel = CancellationToken::new();
        let entries = provider.children(ENVIRONMENT_PATH, &cancel).unwrap();
        let first_leaf = entries
            .iter()
            .position(|entry| entry.kind == ResourceKind::Leaf)
            .unwrap_or(entries.len());
        assert!(
            entries[first_leaf..]
                .iter()
                .all(|entry| entry.kind == ResourceKind::Leaf)
        );
        let paged = provider
            .children_page(ENVIRONMENT_PATH, PageRequest::new(1, 2), &cancel)
            .unwrap();
        assert_eq!(paged.total, entries.len() as u64);
        assert_eq!(paged.entries, entries[1..3].to_vec());
    }

    #[test]
    fn registry_provider_threads_nested_virtual_path_to_hook() {
        // Regression test: a nested virtual path must reach the hook as its
        // `virtual_path`, not be treated like the hook's root every time.
        let hook = TestingProviderHook::new("testhook")
            .with_child("", VirtualEntry::container("Applications"))
            .with_child("Applications", VirtualEntry::leaf("Sub"));
        let provider = HookedProvider::new(RegistryProvider::new(Arc::new(TestingRegistry::new())))
            .with_hook(hook)
            .unwrap();
        let cancel = CancellationToken::new();

        let value_path = format!(r"{}\USERPROFILE", ENVIRONMENT_PATH);
        let value_children = provider.children(&value_path, &cancel).unwrap();
        assert_eq!(value_children.len(), 1);
        assert_eq!(value_children[0].name, "[testhook]");
        assert_eq!(value_children[0].kind, ResourceKind::Virtual);
        let root_virtual_path = format!(r"{}\[testhook]", value_path);
        assert_eq!(value_children[0].id.path, root_virtual_path);

        let root_children = provider.children(&root_virtual_path, &cancel).unwrap();
        assert_eq!(root_children.len(), 1);
        assert_eq!(root_children[0].name, "Applications");
        assert_eq!(
            root_children[0].id.path,
            format!(r"{}\Applications", root_virtual_path)
        );

        let nested_virtual_path = format!(r"{}\Applications", root_virtual_path);
        let nested_children = provider.children(&nested_virtual_path, &cancel).unwrap();
        assert_eq!(nested_children.len(), 1);
        assert_eq!(nested_children[0].name, "Sub");
    }

    #[test]
    fn registry_provider_actions_cover_real_and_virtual_nodes() {
        let hook = TestingProviderHook::new("testhook")
            .with_action("registry.explain")
            .with_virtual_action("Applications", "registry.explain_child");
        let provider = HookedProvider::new(RegistryProvider::new(Arc::new(TestingRegistry::new())))
            .with_hook(hook)
            .unwrap();
        let cancel = CancellationToken::new();

        let value_path = format!(r"{}\USERPROFILE", ENVIRONMENT_PATH);
        assert_eq!(
            provider.actions(&value_path, &cancel).unwrap(),
            vec!["registry.explain".to_string()]
        );

        let nested_virtual_path = format!(r"{}\[testhook]\Applications", value_path);
        assert_eq!(
            provider.actions(&nested_virtual_path, &cancel).unwrap(),
            vec!["registry.explain_child".to_string()]
        );

        // A key has no value for the hook to inspect: no hook actions, no error.
        assert!(
            provider
                .actions(ENVIRONMENT_PATH, &cancel)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn missing_resources_are_not_found_not_internal() {
        let cancellation = CancellationToken::new();
        let registry = RegistryProvider::new(Arc::new(TestingRegistry::new()));
        let err = registry
            .children(r"HKLM\NoSuchKey", &cancellation)
            .expect_err("a missing key is an error");
        assert_eq!(err.kind, CapabilityErrorKind::NotFound);
        // The backend's own message (with the evidence path) is not leaked.
        assert!(!err.message.contains("NoSuchKey"), "{}", err.message);

        let vfs = VfsProvider::new(Arc::new(
            crate::utils::testing::InMemoryVirtualFileSystem::new(),
        ));
        let err = ResourceProvider::read(&vfs, "C:/no/such/file", &cancellation)
            .expect_err("a missing file is an error");
        assert_eq!(err.kind, CapabilityErrorKind::NotFound);
    }

    #[test]
    fn registry_provider_exposes_native_resource_values_and_metadata() {
        let provider = RegistryProvider::new(Arc::new(TestingRegistry::new()))
            .with_resource_id("case-registry");
        let cancellation = CancellationToken::new();

        let entries = ResourceProvider::children(&provider, ENVIRONMENT_PATH, &cancellation)
            .expect("Registry key children must be available as resources");
        assert!(!entries.is_empty());
        assert!(
            entries
                .iter()
                .all(|entry| entry.id.provider == "case-registry")
        );

        let content = ResourceProvider::read(
            &provider,
            &format!(r"{}\USERPROFILE", ENVIRONMENT_PATH),
            &cancellation,
        )
        .expect("Registry value must be available as structured resource content");
        assert!(matches!(
            content,
            ResourceContent::Structured {
                value: CapabilityValue::Text(_),
                media_type: Some(_),
            }
        ));

        let metadata = ResourceProvider::metadata(&provider, ENVIRONMENT_PATH, &cancellation)
            .expect("Registry key metadata must be available as a resource");
        assert!(metadata.values.contains_key("subkeys"));
        assert!(metadata.values.contains_key("values"));
    }

    #[test]
    fn event_log_provider_exposes_native_resource_records_and_metadata() {
        let provider =
            EventLogProvider::new(Box::new(basic_event_log())).with_resource_id("case-events");
        let cancellation = CancellationToken::new();

        let channels = ResourceProvider::children(&provider, "", &cancellation)
            .expect("Event log channels must be available as resources");
        assert!(channels.iter().any(|entry| {
            entry.id.provider == "case-events"
                && entry.id.path == "Security"
                && entry.kind == ResourceKind::Container
        }));

        let records = ResourceProvider::children(&provider, "Security", &cancellation)
            .expect("Security records must be available as resources");
        assert!(
            records
                .iter()
                .any(|entry| entry.id.path == "Security/1001:4624")
        );

        let content = ResourceProvider::read(&provider, "Security/1001:4624", &cancellation)
            .expect("Event record must be available as structured resource content");
        assert!(matches!(
            content,
            ResourceContent::Structured {
                value: CapabilityValue::Object(_),
                media_type: Some(_),
            }
        ));

        let metadata = ResourceProvider::metadata(&provider, "Security", &cancellation)
            .expect("Channel metadata must be available as a resource");
        assert_eq!(
            metadata.values.get("event_count"),
            Some(&CapabilityValue::U64(3))
        );
    }

    struct TestDatabase;

    impl ForensicDb for TestDatabase {
        fn list_tables(&self) -> ForensicResult<Vec<String>> {
            Ok(vec!["users".to_string()])
        }

        fn table(&self, name: &str) -> ForensicResult<Box<dyn ForensicTable + '_>> {
            if name == "users" {
                Ok(Box::new(TestTable {
                    columns: vec![ForensicColumnDef {
                        name: "name".to_string(),
                        col_type: ForensicColumnType::Text,
                        nullable: false,
                    }],
                }))
            } else {
                Err(ForensicError::missing_data(
                    "TestDatabase",
                    compact_str::CompactString::const_new("missing table"),
                ))
            }
        }
    }

    struct TestTable {
        columns: Vec<ForensicColumnDef>,
    }

    impl ForensicTable for TestTable {
        fn name(&self) -> &str {
            "users"
        }

        fn columns(&self) -> &[ForensicColumnDef] {
            &self.columns
        }

        fn iter_rows(&self) -> ForensicResult<Box<dyn ForensicRows + '_>> {
            Ok(Box::new(TestRows { current: false }))
        }

        fn row_count(&self) -> Option<u64> {
            Some(1)
        }
    }

    struct TestRows {
        current: bool,
    }

    impl ForensicRows for TestRows {
        fn column_count(&self) -> usize {
            1
        }

        fn column_name(&self, index: usize) -> Option<&str> {
            (index == 0).then_some("name")
        }

        fn column_names(&self) -> Vec<&str> {
            vec!["name"]
        }

        fn column_type(&self, _index: usize) -> ForensicColumnType {
            ForensicColumnType::Text
        }

        fn next(&mut self) -> ForensicResult<bool> {
            if self.current {
                Ok(false)
            } else {
                self.current = true;
                Ok(true)
            }
        }

        fn read_ref(&self, index: usize) -> ForensicResult<ForensicValueRef<'_>> {
            if self.current && index == 0 {
                Ok(ForensicValueRef::Text(std::borrow::Cow::Borrowed("Ada")))
            } else {
                Err(ForensicError::no_more_data())
            }
        }
    }

    #[test]
    fn database_provider_exposes_native_resource_rows_and_metadata() {
        let provider = DatabaseProvider::new(Box::new(TestDatabase)).with_resource_id("case-db");
        let cancellation = CancellationToken::new();

        let tables = ResourceProvider::children(&provider, "", &cancellation)
            .expect("Database tables must be available as resources");
        assert_eq!(tables[0].id.provider, "case-db");
        assert_eq!(tables[0].id.path, "users");
        assert_eq!(tables[0].kind, ResourceKind::Container);

        let rows = ResourceProvider::children(&provider, "users", &cancellation)
            .expect("Database rows must be available as resources");
        assert_eq!(rows[0].id.path, "users/0");

        let content = ResourceProvider::read(&provider, "users/0", &cancellation)
            .expect("Database row must be available as structured resource content");
        assert!(matches!(
            content,
            ResourceContent::Structured {
                value: CapabilityValue::Object(_),
                media_type: Some(_),
            }
        ));

        let metadata = ResourceProvider::metadata(&provider, "users", &cancellation)
            .expect("Table metadata must be available as a resource");
        assert_eq!(
            metadata.values.get("row_count"),
            Some(&CapabilityValue::U64(1))
        );
    }

    #[test]
    fn vfs_provider_exposes_resource_content_and_metadata() {
        let directory =
            std::env::temp_dir().join(format!("forensic_rs_vfs_resource_{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let file_path = directory.join("evidence.txt");
        let mut file = std::fs::File::create(&file_path).unwrap();
        file.write_all(b"forensic evidence").unwrap();
        drop(file);

        let provider =
            VfsProvider::new(Arc::new(StdVirtualFS::new())).with_resource_id("evidence-files");
        let cancellation = CancellationToken::new();
        let directory_path = directory.to_string_lossy();
        let entries =
            ResourceProvider::children(&provider, &directory_path, &cancellation).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id.provider, "evidence-files");
        assert_eq!(entries[0].name, "evidence.txt");
        assert_eq!(entries[0].kind, ResourceKind::Leaf);

        let file_path = file_path.to_string_lossy();
        let content = ResourceProvider::read(&provider, &file_path, &cancellation).unwrap();
        assert_eq!(
            content,
            ResourceContent::Text {
                text: "forensic evidence".to_string(),
                media_type: Some("text/plain".to_string()),
            }
        );
        let metadata = ResourceProvider::metadata(&provider, &file_path, &cancellation).unwrap();
        assert_eq!(metadata.size, Some(17));

        std::fs::remove_dir_all(directory).unwrap();
    }

    /// A `FileSystem` that also implements `PathAttributes`, returning one fixed fact for any
    /// path -- just enough to prove `VfsProvider` surfaces it through both metadata impls.
    struct AttrFs(crate::utils::testing::InMemoryVirtualFileSystem);

    impl FileSystem for AttrFs {
        fn open(&self, path: &FPath) -> ForensicResult<Box<dyn crate::traits::vfs::VirtualFile>> {
            self.0.open(path)
        }
        fn metadata(&self, path: &FPath) -> ForensicResult<crate::traits::vfs::VMetadata> {
            self.0.metadata(path)
        }
        fn read_dir(
            &self,
            path: &FPath,
        ) -> ForensicResult<
            Box<dyn Iterator<Item = ForensicResult<crate::traits::vfs::DirEntry>> + '_>,
        > {
            self.0.read_dir(path)
        }
        fn source(&self) -> crate::traits::vfs::SourceKind {
            self.0.source()
        }
        fn as_attributes(&self) -> Option<&dyn crate::traits::vfs::PathAttributes> {
            Some(self)
        }
    }

    impl crate::traits::vfs::PathAttributes for AttrFs {
        fn attributes(&self, path: &FPath) -> ForensicResult<BTreeMap<Text, crate::field::Field>> {
            self.0.metadata(path)?;
            let mut map = BTreeMap::new();
            map.insert(
                Text::Borrowed("ole.author"),
                crate::field::Field::Text(Text::Borrowed("Jane Analyst")),
            );
            // "created" is one of the bare keys core itself already placed in this map (even
            // though its value is Null here -- `InMemoryVirtualFileSystem` reports no
            // timestamps). Attempted here to prove `entry().or_insert_with()`'s guard actually
            // holds -- a present-but-null key still counts as present -- not just document it.
            map.insert(
                Text::Borrowed("created"),
                crate::field::Field::Text(Text::Borrowed("fabricated")),
            );
            Ok(map)
        }
    }

    #[test]
    fn vfs_provider_surfaces_path_attributes_in_resource_metadata() {
        let inner = crate::utils::testing::InMemoryVirtualFileSystem::new()
            .with_file("doc.ole", b"bytes".to_vec());
        let provider = VfsProvider::new(Arc::new(AttrFs(inner))).with_resource_id("evidence-files");
        let cancellation = CancellationToken::new();

        let metadata = ResourceProvider::metadata(&provider, "doc.ole", &cancellation).unwrap();
        assert_eq!(
            metadata.size,
            Some(5),
            "core's own size field is untouched by attribute facts"
        );
        assert_eq!(
            metadata.values.get(&Text::Borrowed("ole.author")),
            Some(&CapabilityValue::Text(Text::Borrowed("Jane Analyst"))),
            "a namespaced fact passes through"
        );
        // AttrFs also tried to plant a fabricated "created" -- core's own Null (this backend
        // reports no timestamps) must win, proving the entry().or_insert_with() guard holds.
        assert_eq!(
            metadata.values.get(&Text::Borrowed("created")),
            Some(&CapabilityValue::Null)
        );
    }

    #[test]
    fn vfs_provider_dispatches_hooks_for_recognized_file_content() {
        let directory =
            std::env::temp_dir().join(format!("forensic_rs_vfs_hook_{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let matching_file = directory.join("bundle.plist");
        std::fs::write(&matching_file, b"bplist00-fake-content").unwrap();
        std::fs::write(directory.join("plain.txt"), b"just text").unwrap();

        let matching_path = matching_file.to_string_lossy().to_string();
        let hook = TestingProviderHook::new("plist")
            .matching_path({
                let matching_path = matching_path.clone();
                move |p| p == matching_path
            })
            .matching_value(|_, value| {
                matches!(value, CapabilityValue::Bytes(bytes) if bytes.starts_with(b"bplist00"))
            })
            .with_child("", VirtualEntry::container("Applications"))
            .with_child("Applications", VirtualEntry::leaf("Sub"));

        let provider = HookedProvider::new(VfsProvider::new(Arc::new(StdVirtualFS::new())))
            .with_hook(hook)
            .unwrap();
        let cancel = CancellationToken::new();

        // A directory listing is the real listing, sorted by path.
        let entries = provider
            .children(&directory.to_string_lossy(), &cancel)
            .unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["bundle.plist", "plain.txt"]);
        assert!(entries.iter().all(|e| e.kind == ResourceKind::Leaf));

        // A non-matching file has no children at all...
        let plain_path = directory.join("plain.txt").to_string_lossy().to_string();
        assert!(provider.children(&plain_path, &cancel).is_err());

        // ...while the matching file lists its hook root.
        let file_children = provider.children(&matching_path, &cancel).unwrap();
        assert_eq!(file_children.len(), 1);
        assert_eq!(file_children[0].name, "[plist]");
        let hook_root = file_children[0].id.path.clone();
        // Joined with the parent's own separator: `\` on Windows paths.
        let join = crate::capabilities::resources::child_path;
        assert_eq!(hook_root, join(&matching_path, "[plist]"));

        let root_children = provider.children(&hook_root, &cancel).unwrap();
        assert_eq!(root_children.len(), 1);
        assert_eq!(root_children[0].name, "Applications");

        // read() on the file itself still returns the raw file content
        // (the fixture is valid UTF-8, so it decodes as Text — the point is
        // that it's the real file's bytes, not something the hook produced).
        let raw = provider.read(&matching_path, &cancel).unwrap();
        assert!(
            matches!(raw, ResourceContent::Text { text, .. } if text == "bplist00-fake-content")
        );

        // A path nested one level into the hook's namespace reaches the hook's
        // nested branch.
        let nested_path = join(&hook_root, "Applications");
        let nested_children = provider.children(&nested_path, &cancel).unwrap();
        assert_eq!(nested_children.len(), 1);
        assert_eq!(nested_children[0].name, "Sub");

        // The hook's namespace does not exist below a file it does not match.
        let forged = join(&plain_path, "[plist]");
        let err = provider.children(&forged, &cancel).unwrap_err();
        assert_eq!(err.kind, CapabilityErrorKind::NotFound);

        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn vfs_probe_value_is_a_bounded_peek() {
        let mut content = b"regf".to_vec();
        content.resize(HOOK_PROBE_LEN * 4, 0xAB);
        let inner = crate::utils::testing::InMemoryVirtualFileSystem::new()
            .with_file("Amcache.hve", content.clone());
        let provider = VfsProvider::new(Arc::new(inner));
        let cancel = CancellationToken::new();
        assert_eq!(
            provider.probe_value("Amcache.hve", &cancel).unwrap(),
            CapabilityValue::Bytes(content[..HOOK_PROBE_LEN].to_vec())
        );
    }

    #[test]
    fn cancelled_provider_calls_report_cancelled() {
        let provider = RegistryProvider::new(Arc::new(TestingRegistry::new()));
        let cancel = CancellationToken::new();
        cancel.cancel();
        let err = provider.children(ENVIRONMENT_PATH, &cancel).unwrap_err();
        assert_eq!(err.kind, CapabilityErrorKind::Cancelled);
    }

    #[test]
    fn malformed_record_and_row_paths_are_not_found() {
        let cancel = CancellationToken::new();
        let events = EventLogProvider::new(Box::new(basic_event_log()));
        for path in ["Security", "Security/not-a-number"] {
            let err = events.read(path, &cancel).unwrap_err();
            assert_eq!(err.kind, CapabilityErrorKind::NotFound, "{path}");
        }
        let database = DatabaseProvider::new(Box::new(TestDatabase));
        for path in ["users", "users/x", "users/7"] {
            let err = database.read(path, &cancel).unwrap_err();
            assert_eq!(err.kind, CapabilityErrorKind::NotFound, "{path}");
        }
    }
}

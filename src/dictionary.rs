//https://www.elastic.co/guide/en/ecs/current/index.html
// Some of this events are automatically created when you map a SiemLog to a SiemEvent. The object field types are not supported for simplicity in uSIEM.
// If needed join the values by the character "\n" into a single String. Useful for file names.

/// ECS `@timestamp`: when the event happened, read from the evidence. Leave it unset rather
/// than filling it with a parse time or a key's last-write time that isn't the event time.
pub const TIMESTAMP: &str = "@timestamp";
/// ECS `message`: the log message itself, or a summary if the source doesn't have one.
pub const MESSAGE: &str = "message";
pub const EVENT_OUTCOME: &str = "event.outcome";
/// The action captured by the event. This describes the information in the event. It is more specific than event.category. Examples are group-add, process-started, file-created. The value is normally defined by the implementer.
pub const EVENT_ACTION: &str = "event.action";
/// event.category represents the "big buckets" of ECS categories. For example, filtering on event.category:process yields all events relating to process activity. Valudes: authentication, configuration, database, driver, file, host, iam, intrusion_detection, malware, network, package, process, web
pub const EVENT_CATEGORY: &str = "event.category";
/// Some event sources use event codes to identify messages unambiguously, regardless of message language or wording adjustments over time. An example of this is the Windows Event ID.
pub const EVENT_CODE: &str = "event.code";

/// Unique identifier of the user. On Windows, the SID.
pub const USER_ID: &str = "user.id";
pub const USER_NAME: &str = "user.name";
pub const USER_DOMAIN: &str = "user.domain";
/// ECS `user.effective.name`: the username of the user acting after a privilege change (`sudo`,
/// setuid), as distinct from `user.name`'s originally-authenticated identity.
pub const USER_EFFECTIVE_NAME: &str = "user.effective.name";
/// ECS `group.name`: name of the group.
pub const GROUP_NAME: &str = "group.name";
pub const SOURCE_IP: &str = "source.ip";
pub const SOURCE_PORT: &str = "source.port";
/// ECS `source.address`: source network address, before DNS/IP resolution — may hold a
/// hostname, IP, or socket path where `source.ip` doesn't apply.
pub const SOURCE_ADDRESS: &str = "source.address";
/// Amount of bytes sent by the local host
pub const SOURCE_BYTES: &str = "source.bytes";
pub const DESTINATION_IP: &str = "destination.ip";
pub const DESTINATION_PORT: &str = "destination.port";

/// Amount of bytes sent by the remote host
pub const DESTINATION_BYTES: &str = "destination.bytes";

pub const NETWORK_TRANSPORT: &str = "network.transport";
pub const NETWORK_PROTOCOL: &str = "network.protocol";
pub const NETWORK_DURATION: &str = "network.duration";

pub const IN_INTERFACE: &str = "observer.ingress.interface";
pub const OUT_INTERFACE: &str = "observer.egress.interface";

pub const OBSERVER_IP: &str = "observer.ip";
pub const OBSERVER_NAME: &str = "observer.name";

pub const URL_FULL: &str = "url.full";
pub const URL_DOMAIN: &str = "url.domain";
pub const URL_PATH: &str = "url.path";
pub const URL_QUERY: &str = "url.query";

pub const HTTP_REQUEST_METHOD: &str = "http.request.method";
pub const HTTP_RESPONSE_MIME_TYPE: &str = "http.response.mime_type";
pub const HTTP_RESPONSE_STATUS_CODE: &str = "http.response.status_code";

pub const RULE_NAME: &str = "rule.name";
pub const RULE_CATEGORY: &str = "rule.category";
pub const RULE_ID: &str = "rule.id";

pub const DNS_OP_CODE: &str = "dns.op_code";
pub const DNS_ANSWER_CLASS: &str = "dns.answer.class";
pub const DNS_ANSWER_NAME: &str = "dns.answer.name";
pub const DNS_ANSWER_TYPE: &str = "dns.answer.type";
pub const DNS_ANSWER_TTL: &str = "dns.answer.ttl";
pub const DNS_ANSWER_DATA: &str = "dns.answer.data";
pub const DNS_QUESTION_CLASS: &str = "dns.question.class";
pub const DNS_QUESTION_NAME: &str = "dns.question.name";
pub const DNS_QUESTION_TYPE: &str = "dns.question.type";
pub const DNS_RESOLVED_IP: &str = "dns.resolved_ip";

pub const DHCP_RECORD_TYPE: &str = "dhcp.type";

pub const TAG_REPROCESS: &str = "reprocess_log";

pub const ARTIFACT_NAME: &str = "artifact.name";
pub const ARTIFACT_PATH: &str = "artifact.path";
pub const ARTIFACT_HOST: &str = "artifact.host";
pub const ARTIFACT_TENANT: &str = "artifact.tenant";
/// Which artifact-catalog definition matched the file a record came from — the *path-derived*
/// attribution, carried beside a record's own self-reported identity (an event log's
/// `event.channel`, say), so a planted or renamed artifact is visible in the record instead of
/// being silently reconciled.
///
/// A forensic-rs extension, not an ECS field: there is no `artifact.definition` in ECS, and
/// neither is the rest of this `artifact.*` family.
pub const ARTIFACT_DEFINITION: &str = "artifact.definition";
/// How the file a record came from was found: `location` when it was where its
/// [`ARTIFACT_DEFINITION`] says, `file_name` when only its name matched, on a source not laid out
/// like the definition expects (see `catalog::FoundBy`). A forensic-rs extension, not ECS.
pub const ARTIFACT_LOCATED_BY: &str = "artifact.located_by";

/// ECS `registry.hive`: the abbreviated hive a key is in (`HKLM`, `HKU`).
pub const REGISTRY_HIVE: &str = "registry.hive";
/// ECS `registry.key`: the key's path below its hive, without the value name.
pub const REGISTRY_KEY: &str = "registry.key";
/// ECS `registry.path`: the full path, hive, key and value name.
pub const REGISTRY_PATH: &str = "registry.path";
/// ECS `registry.value`: the value's name, as stored (empty for the default value).
pub const REGISTRY_VALUE: &str = "registry.value";
/// ForensicRS extension, not ECS: the stored bytes of the value name in `registry.value`, set
/// only when that name's decode is lossy (an odd byte count, an unpaired surrogate). See
/// [`crate::traits::registry::RegString`].
pub const REGISTRY_VALUE_RAW: &str = "registry.value_raw";
/// ECS `registry.data.type`: the value's type, as Windows names it (`REG_SZ`).
pub const REGISTRY_DATA_TYPE: &str = "registry.data.type";
/// ECS `registry.data.strings`: string data, or a number as decimal text.
pub const REGISTRY_DATA_STRINGS: &str = "registry.data.strings";
/// ECS `registry.data.bytes`: binary data, base64-encoded.
pub const REGISTRY_DATA_BYTES: &str = "registry.data.bytes";
/// The key's last-write time. A forensic-rs extension, not ECS, and never `@timestamp`: it says
/// when *something* in the key last changed, not when any one value was written.
pub const REGISTRY_KEY_LAST_WRITE: &str = "registry.key.last_write";
/// The key's cell offset in its hive ([`Registry::key_cell`](crate::traits::registry::Registry::key_cell)),
/// a number. A forensic-rs extension, not ECS. With the hive in the record's source it is the
/// key's [`Locus::Hive`](crate::provenance::Locus::Hive) (`crate::memory::record_locus`).
pub const REGISTRY_KEY_CELL: &str = "registry.key.cell";

pub const PROCESS_EXECUTABLE: &str = "process.executable";
/// ECS `process.name`: the process name, usually the executable's file name (`cmd.exe`).
pub const PROCESS_NAME: &str = "process.name";
/// ECS `process.pid`: process id.
pub const PROCESS_PID: &str = "process.pid";
/// ECS `process.args`: array of process arguments, starting with the absolute path to the
/// executable. May be filtered out in favor of `process.command_line` when noisy.
pub const PROCESS_ARGS: &str = "process.args";
/// ECS `process.command_line`: the full command line, as recorded (unexpanded when the source
/// stores it unexpanded).
pub const PROCESS_COMMAND_LINE: &str = "process.command_line";
/// ECS `process.parent.pid`: the parent process's id.
pub const PROCESS_PARENT_PID: &str = "process.parent.pid";
/// ECS `process.start`: when the process started.
pub const PROCESS_START: &str = "process.start";
/// ECS `process.end`: when the process ended.
pub const PROCESS_END: &str = "process.end";
/// ECS `process.thread.id`: thread id.
pub const PROCESS_THREAD_ID: &str = "process.thread.id";
/// ECS `dll.name`: the loaded module's file name.
pub const DLL_NAME: &str = "dll.name";
/// ECS `dll.path`: the loaded module's full path.
pub const DLL_PATH: &str = "dll.path";
/// The virtual address of the structure a memory record was read from. A forensic-rs extension,
/// not ECS; written as a `"0x…"` string.
pub const MEMORY_VA: &str = "memory.va";
/// The physical address of that structure. A forensic-rs extension, not ECS.
pub const MEMORY_PA: &str = "memory.pa";
/// The address space `memory.va` is in (`crate::memory::SpaceId`'s value). A forensic-rs
/// extension, not ECS.
pub const MEMORY_SPACE: &str = "memory.space";
/// The record's worst validity (`crate::memory::Validity`). A forensic-rs extension, not ECS.
pub const MEMORY_VALIDITY: &str = "memory.validity";
/// The fields a memory record could not read, each with its validity. They are omitted from the
/// record rather than filled with a fabricated value. A forensic-rs extension, not ECS.
pub const MEMORY_UNAVAILABLE: &str = "memory.unavailable";
/// When a thread was created (a Windows `CreateTime`; a boot-time thread can hold a tick count
/// instead of a date). A forensic-rs extension, not ECS: ECS has `process.start` but no thread
/// times.
pub const MEMORY_THREAD_CREATE_TIME: &str = "memory.thread.create_time";
/// When a thread exited; absent for a running thread. A forensic-rs extension, not ECS.
pub const MEMORY_THREAD_EXIT_TIME: &str = "memory.thread.exit_time";
/// When a module was loaded. A forensic-rs extension, not ECS.
pub const MEMORY_MODULE_LOAD_TIME: &str = "memory.module.load_time";
/// The last write time of an in-memory registry hive. A forensic-rs extension, not ECS.
pub const MEMORY_HIVE_LAST_WRITE: &str = "memory.hive.last_write";
/// When the capture was taken. A forensic-rs extension, not ECS.
pub const MEMORY_CAPTURE_TIME: &str = "memory.capture_time";

pub const FILE_INODE: &str = "file.inode";
pub const FILE_NAME: &str = "file.name";
/// ECS `file.owner`: the owner's user name.
pub const FILE_OWNER: &str = "file.owner";
pub const FILE_PATH: &str = "file.path";
pub const FILE_SIZE: &str = "file.size";
pub const FILE_TYPE: &str = "file.type";
pub const FILE_ACCESSED: &str = "file.accessed";
pub const FILE_CREATED: &str = "file.created";
pub const FILE_MODIFIED: &str = "file.mtime";
pub const FILE_CHANGED: &str = "file.ctime";
pub const FILE_DEVICE: &str = "file.device";
pub const FILE_DIRECTORY: &str = "file.directory";
pub const FILE_EXTENSION: &str = "file.extension";
/// ECS `file.attributes`: array of lowercase attribute names (`hidden`, `system`, `readonly`, ...).
pub const FILE_ATTRIBUTES: &str = "file.attributes";
/// ECS `file.uid`: owner user ID or, on Windows, the owner SID.
pub const FILE_UID: &str = "file.uid";

pub const PE_IMPORTS: &str = "pe.imports";

/// ECS `host.hostname`: unmodified hostname as reported by the operating system, distinct from
/// `host.name` which is the (possibly normalized) name used for correlation.
pub const HOST_HOSTNAME: &str = "host.hostname";

/// ECS `service.name`: name of the service data is collected from.
pub const SERVICE_NAME: &str = "service.name";

/// ECS `log.syslog.facility.code`: syslog numeric facility of the log event, if available.
pub const LOG_SYSLOG_FACILITY_CODE: &str = "log.syslog.facility.code";
/// ECS `log.syslog.severity.code`: numeric severity of the log event, if available.
pub const LOG_SYSLOG_SEVERITY_CODE: &str = "log.syslog.severity.code";
/// ECS `log.syslog.priority`: syslog priority of the event, if available (facility * 8 + severity).
pub const LOG_SYSLOG_PRIORITY: &str = "log.syslog.priority";

/// ECS `package.name`: package name.
pub const PACKAGE_NAME: &str = "package.name";
/// ECS `package.version`: package version.
pub const PACKAGE_VERSION: &str = "package.version";
/// ECS `package.architecture`: package architecture.
pub const PACKAGE_ARCHITECTURE: &str = "package.architecture";

//! A way to cache and retrieve Schemas

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};

use windows::core::GUID;

use crate::classic::{self, ClassicMetadata, ClassicParseError};
use crate::native::etw_types::event_record::EventRecord;
use crate::native::tdh;
use crate::native::tdh::TraceEventInfo;
use crate::schema::{ClassicSchemaData, Schema};

/// Schema module errors
#[derive(Debug)]
pub enum SchemaError {
    /// Represents an internal [TdhNativeError]
    ///
    /// [TdhNativeError]: tdh::TdhNativeError
    TdhNativeError(tdh::TdhNativeError),
    /// Represents a classic event parsing error
    ClassicParseError(ClassicParseError),
}

impl std::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SchemaError::TdhNativeError(e) => write!(f, "TDH error: {}", e),
            SchemaError::ClassicParseError(e) => write!(f, "Classic parse error: {}", e),
        }
    }
}

impl From<tdh::TdhNativeError> for SchemaError {
    fn from(err: tdh::TdhNativeError) -> Self {
        SchemaError::TdhNativeError(err)
    }
}

impl From<ClassicParseError> for SchemaError {
    fn from(err: ClassicParseError) -> Self {
        SchemaError::ClassicParseError(err)
    }
}

pub(crate) type SchemaResult<T> = Result<T, SchemaError>;

/// A way to group events that share the same [`Schema`]
///
/// From the [docs](https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_descriptor):
/// > For manifest-based ETW, the combination Provider.DecodeGuid + Event.Id + Event.Version should uniquely identify an event,
/// > i.e. all events with the same DecodeGuid, Id, and Version should have the same set of fields with no changes in field names, field types, or field ordering.
#[derive(Debug, Eq, PartialEq, Hash)]
struct SchemaKey {
    provider: GUID,
    /// From the [docs](https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_descriptor): A 16-bit number used to identify manifest-based events
    id: u16,
    /// From the [docs](https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_descriptor): An 8-bit number used to specify the version of a manifest-based event.
    // The version indicates a revision to the definition of an event with a particular Id.
    // All events with a given Id should have similar semantics, but a change in version
    // can be used to indicate a minor modification of the event details, e.g. a change to
    // the type of a field or the addition of a new field.
    version: u8,

    // TODO: not sure why these ones are required in a SchemaKey. If they are, document why.
    //       note that krabsetw also uses these fields (without an explanation)
    //       however, krabsetw's `schema::operator==` do not use them to compare schemas for equality.
    //       see https://github.com/microsoft/krabsetw/issues/195
    opcode: u8,
    level: u8,
    //
    // From MS documentation `evntprov.h`
    // For manifest-free events (i.e. TraceLogging), Event.Id and Event.Version are not useful
    // and should be ignored. Use Event name, level, keyword, and opcode for event filtering and
    // identification.
    //
    event_name: String,
}

impl SchemaKey {
    pub fn new(event: &EventRecord) -> Self {
        SchemaKey {
            provider: event.provider_id(),
            id: event.event_id(),
            opcode: event.opcode(),
            version: event.version(),
            level: event.level(),
            event_name: event.event_name(),
        }
    }
}

/// Represents a cache of Schemas already located
///
/// This cache is implemented as a [HashMap] where the key is a combination of the following elements
/// of an [Event Record](https://docs.microsoft.com/en-us/windows/win32/api/evntcons/ns-evntcons-event_record)
/// * EventHeader.ProviderId
/// * EventHeader.EventDescriptor.Id
/// * EventHeader.EventDescriptor.Opcode
/// * EventHeader.EventDescriptor.Version
/// * EventHeader.EventDescriptor.Level
///
/// Credits: [KrabsETW::schema_locator](https://github.com/microsoft/krabsetw/blob/master/krabs/krabs/schema_locator.hpp).
/// See also the code of `SchemaKey` for more info
pub struct SchemaLocator {
    schemas: Mutex<HashMap<SchemaKey, Arc<Schema>>>,
    /// Cache of `TraceEventInfo` for classic events, keyed by `(provider_guid, real_event_id, tdh_version)`.
    /// The expensive TDH call is done at most once per event type.
    classic_tei_cache: Mutex<HashMap<(GUID, u16, u8), Arc<TraceEventInfo>>>,
    /// Provider GUIDs known to emit classic (EventlogClassic) events.
    ///
    /// Populated at provider registration time by querying TDH for provider keywords
    /// (see [`Self::detect_and_register_classic_provider`]).
    /// Events from these providers whose ETW header carries `event_id == 0` are
    /// transparently parsed using the classic binary format; manifest events from
    /// mixed providers (non-zero `event_id`) go straight through normal TDH lookup.
    ///
    /// Uses `RwLock` because reads (`is_classic_provider`) happen when `event_id == 0`
    /// while writes (`register_classic_provider`) only happen during provider setup.
    classic_providers: RwLock<HashSet<GUID>>,
}

impl Default for SchemaLocator {
    fn default() -> Self {
        SchemaLocator {
            schemas: Mutex::new(HashMap::new()),
            classic_tei_cache: Mutex::new(HashMap::new()),
            classic_providers: RwLock::new(HashSet::new()),
        }
    }
}

impl std::fmt::Debug for SchemaLocator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchemaLocator")
            .field("len", &self.schemas.try_lock().map(|guard| guard.len()))
            .finish()
    }
}

impl SchemaLocator {
    pub(crate) fn new() -> Self {
        SchemaLocator {
            schemas: Mutex::new(HashMap::new()),
            classic_tei_cache: Mutex::new(HashMap::new()),
            classic_providers: RwLock::new(HashSet::new()),
        }
    }

    /// Register a provider GUID as a classic (EventlogClassic) provider.
    ///
    /// Events from this provider will be transparently parsed using the classic
    /// event binary format.  This is normally called automatically when a provider
    /// is enabled on a trace (via [`Self::detect_and_register_classic_provider`]),
    /// but it can also be called manually for providers that are consumed through
    /// other means (e.g. file traces).
    pub fn register_classic_provider(&self, guid: GUID) {
        self.classic_providers.write().unwrap().insert(guid);
    }

    /// Query TDH for a provider's keyword definitions and, if it advertises
    /// `win:EventlogClassic` (`0x0080000000000000`), register it as a classic provider.
    ///
    /// This is called automatically when a provider is added to a real-time trace.
    pub(crate) fn detect_and_register_classic_provider(&self, guid: &GUID) {
        if tdh::provider_has_classic_keyword(guid) {
            self.classic_providers.write().unwrap().insert(*guid);
        }
    }

    /// Returns `true` if the given provider GUID has been registered as a classic
    /// (EventlogClassic) provider.
    ///
    /// This can be useful when you want to check whether a provider uses the legacy
    /// event format before receiving any events from it. For most use cases, checking
    /// [`Schema::classic_metadata()`](crate::schema::Schema::classic_metadata) on a
    /// per-event basis is more convenient.
    pub fn is_classic_provider(&self, guid: &GUID) -> bool {
        self.classic_providers.read().unwrap().contains(guid)
    }

    /// Retrieve the Schema of an ETW Event
    ///
    /// For classic events (those from providers that advertise the
    /// `win:EventlogClassic` keyword), this method transparently parses the
    /// binary payload, resolves the real event ID via TDH, and returns a `Schema`
    /// whose synthetic user data buffer allows [`Parser`](crate::parser::Parser)
    /// and [`EventSerializer`](crate::ser::EventSerializer) to work normally.
    ///
    /// Classic-specific metadata (real event ID, SID, channel, etc.) is available via
    /// [`Schema::classic_metadata()`](crate::schema::Schema::classic_metadata).
    ///
    /// # Arguments
    /// * `event` - The [EventRecord] that's passed to the callback
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::EventRecord;
    /// # use ferrisetw::schema_locator::SchemaLocator;
    /// let my_callback = |record: &EventRecord, schema_locator: &SchemaLocator| {
    ///     let schema = schema_locator.event_schema(record).unwrap();
    /// };
    /// ```
    pub fn event_schema(&self, event: &EventRecord) -> SchemaResult<Arc<Schema>> {
        // Classic (EventlogClassic) events always arrive with event_id == 0 in the ETW
        // header, with the real event ID embedded inside the binary UserData payload.
        // Mixed providers (e.g. WinRM, Winlogon, ProcessExitMonitor, WMI, Kerberos)
        // emit both classic events (wire event_id == 0) and standard manifest events
        // (non-zero event_id), so only route event_id == 0 through the classic path.
        if event.event_id() == 0
            && (event.is_classic_event() || self.is_classic_provider(&event.provider_id()))
        {
            match self.classic_event_schema(event) {
                Ok(schema) => return Ok(schema),
                Err(e) => {
                    // Classic parsing failed. Log a warning and fall back to
                    // normal TDH-based schema resolution so the event is not lost.
                    log::warn!(
                        "Classic event parsing failed for provider {:?}, event_id {}: {}. \
                         Falling back to normal schema resolution.",
                        event.provider_id(),
                        event.event_id(),
                        e,
                    );
                }
            }
        }

        let key = SchemaKey::new(event);

        let mut schemas = self.schemas.lock().unwrap();
        match schemas.get(&key) {
            Some(s) => Ok(Arc::clone(s)),
            None => {
                let tei = TraceEventInfo::build_from_event(event)?;
                let new_schema = Arc::from(Schema::new(tei));
                schemas.insert(key, Arc::clone(&new_schema));
                Ok(new_schema)
            }
        }
    }

    /// Internal: resolve a classic (EventlogClassic) event.
    ///
    /// 1. Parse the binary UserData to extract real_event_id, qualifier, source_name, SID, strings.
    /// 2. Get or cache the `TraceEventInfo` for `(provider_guid, real_event_id, tdh_version)`.
    /// 3. Re-encode the strings as a synthetic UserData buffer (null-terminated UTF-16LE).
    /// 4. Build `ClassicMetadata` with TDH-resolved channel and event message.
    /// 5. Return a fresh (non-cached) `Schema` with the shared TEI and per-event classic data.
    fn classic_event_schema(&self, event: &EventRecord) -> SchemaResult<Arc<Schema>> {
        // Step 1: Parse the binary payload
        let raw = classic::parse_classic_user_data(event.user_buffer())?;

        // Step 2: Get or cache TraceEventInfo for (provider_guid, real_event_id, tdh_version).
        // TDH encodes the low byte of the classic qualifier (Win32 message facility code) in
        // EventDescriptor.Version (e.g. 0 for SCM 0x4000, 6 for Volsnap 0xC006, 7 for WinRM 0x0007).
        let tdh_version = (raw.qualifier & 0x00ff) as u8;
        let cache_key = (event.provider_id(), raw.real_event_id, tdh_version);
        let te_info = {
            let mut cache = self.classic_tei_cache.lock().unwrap();
            match cache.get(&cache_key) {
                Some(tei) => Arc::clone(tei),
                None => {
                    let tei = TraceEventInfo::build_from_event_with_id(
                        event,
                        raw.real_event_id,
                        tdh_version,
                    )
                    .or_else(|e| {
                        if tdh_version != 0 {
                            TraceEventInfo::build_from_event_with_id(event, raw.real_event_id, 0)
                        } else {
                            Err(e)
                        }
                    })
                    .map_err(ClassicParseError::from)?;
                    let tei = Arc::new(tei);
                    cache.insert(cache_key, Arc::clone(&tei));
                    tei
                }
            }
        };

        // Step 3: Re-encode the strings as a synthetic UserData buffer
        let synthetic_user_data = classic::encode_strings_as_user_data(&raw.strings);

        // Step 4: Build ClassicMetadata
        let sid_string = classic::sid_to_string(&raw.sid_bytes);
        let channel = te_info.channel_name();
        let event_message = te_info.event_message();

        let metadata = ClassicMetadata {
            time_created: raw.time_created,
            real_event_id: raw.real_event_id,
            qualifier: raw.qualifier,
            source_name: raw.source_name,
            sid_string,
            raw_sid: raw.sid_bytes,
            channel,
            event_message,
        };

        // Step 5: Build a fresh (non-cached) Schema with classic data
        let classic_data = ClassicSchemaData {
            metadata,
            synthetic_user_data,
        };
        let schema = Schema::new_classic(te_info, classic_data);
        Ok(Arc::new(schema))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classic::EVENTLOG_CLASSIC_KEYWORD;
    use crate::parser::Parser;
    use windows::Win32::System::Diagnostics::Etw::EVENT_RECORD;

    fn build_classic_payload(
        real_event_id: u16,
        qualifier: u16,
        source_name: &str,
        strings: &[&str],
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0i64.to_le_bytes()); // FILETIME
        buf.extend_from_slice(&real_event_id.to_le_bytes());
        buf.extend_from_slice(&qualifier.to_le_bytes());
        let src: Vec<u16> = source_name.encode_utf16().chain(std::iter::once(0)).collect();
        buf.extend_from_slice(&(src.len() as u16).to_le_bytes());
        for w in src {
            buf.extend_from_slice(&w.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes()); // empty SID
        buf.extend_from_slice(&(strings.len() as u16).to_le_bytes());
        for s in strings {
            for w in s.encode_utf16() {
                buf.extend_from_slice(&w.to_le_bytes());
            }
            buf.extend_from_slice(&[0u8, 0]);
        }
        buf
    }

    fn make_record(
        provider: GUID,
        event_id: u16,
        version: u8,
        keyword: u64,
        user_data: &[u8],
    ) -> EventRecord {
        let mut raw: EVENT_RECORD = unsafe { std::mem::zeroed() };
        raw.EventHeader.ProviderId = provider;
        raw.EventHeader.EventDescriptor.Id = event_id;
        raw.EventHeader.EventDescriptor.Version = version;
        raw.EventHeader.EventDescriptor.Keyword = keyword;
        if !user_data.is_empty() {
            raw.UserData = user_data.as_ptr() as *mut _;
            raw.UserDataLength = user_data.len() as u16;
        }
        EventRecord(raw)
    }

    #[test]
    fn mixed_provider_parses_both_classic_and_manifest_events() {
        // Microsoft-Windows-ProcessExitMonitor defines event 3000 twice:
        // version 0 (win:EventlogClassic) and version 1 (manifest).
        let guid = GUID::from_u128(0xFD771D53_8492_4057_8E35_8C02813AF49B);
        let locator = SchemaLocator::new();
        locator.detect_and_register_classic_provider(&guid);
        assert!(locator.is_classic_provider(&guid));

        // 1. Classic event arrives with wire event_id == 0 and binary classic payload.
        let classic_buf = build_classic_payload(
            3000,
            0x4000,
            "ProcessExitMonitor",
            &["notepad.exe", "0", "0x1", "0x2"],
        );
        let classic_rec = make_record(guid, 0, 0, 0, &classic_buf);
        let classic_schema = locator
            .event_schema(&classic_rec)
            .expect("classic event 3000 v0 should resolve");
        assert!(classic_schema.classic_metadata().is_some());
        assert_eq!(classic_schema.event_id(), 3000);
        assert_eq!(classic_schema.event_version(), 0);

        let parser = Parser::create(&classic_rec, &classic_schema);
        let first_prop = classic_schema.properties()[0].name.as_str();
        let val: String = parser.try_parse(first_prop).expect("first string property");
        assert_eq!(val, "notepad.exe");

        // 2. Manifest event arrives with non-zero wire event_id == 3000, version 1.
        // Even if its UserData happens to be a valid classic binary payload for a
        // different event (3001), it must NOT be routed through the classic parser.
        let decoy_classic_buf =
            build_classic_payload(3001, 0x4000, "ProcessExitMonitor", &["decoy"]);
        let manifest_rec = make_record(guid, 3000, 1, 0, &decoy_classic_buf);
        let manifest_schema = locator
            .event_schema(&manifest_rec)
            .expect("manifest event 3000 v1 should resolve");
        assert!(
            manifest_schema.classic_metadata().is_none(),
            "manifest event must not be misparsed as classic"
        );
        assert_eq!(manifest_schema.event_id(), 3000);
        assert_eq!(manifest_schema.event_version(), 1);
    }

    #[test]
    fn mixed_provider_resolves_nonzero_classic_qualifier_version() {
        // Microsoft-Windows-WinRM classic events use qualifier 0x0007 -> TDH Version 7,
        // while its manifest events (e.g. event 6) have non-zero wire event IDs.
        let guid = GUID::from_u128(0xA7975C8F_AC13_49F1_87DA_5A984A4AB417);
        let locator = SchemaLocator::new();
        locator.detect_and_register_classic_provider(&guid);
        assert!(locator.is_classic_provider(&guid));

        let classic_buf = build_classic_payload(10148, 0x0007, "WinRM", &[]);
        let classic_rec = make_record(guid, 0, 0, 0, &classic_buf);
        let classic_schema = locator
            .event_schema(&classic_rec)
            .expect("WinRM classic event 10148 (version 7) should resolve");
        assert!(classic_schema.classic_metadata().is_some());
        assert_eq!(classic_schema.event_id(), 10148);
        assert_eq!(classic_schema.event_version(), 7);

        let manifest_rec = make_record(guid, 6, 0, 0, &[]);
        let manifest_schema = locator
            .event_schema(&manifest_rec)
            .expect("WinRM manifest event 6 should resolve");
        assert!(manifest_schema.classic_metadata().is_none());
        assert_eq!(manifest_schema.event_id(), 6);
    }

    #[test]
    fn per_event_classic_keyword_resolves_without_provider_registration() {
        // Even if a provider was not pre-registered (e.g. FileTrace), an event with
        // wire event_id == 0 and the win:EventlogClassic keyword bit resolves as classic.
        let scm_guid = GUID::from_u128(0x555908D1_A6D7_4695_8E1E_26931D2012F4);
        let locator = SchemaLocator::new();
        assert!(!locator.is_classic_provider(&scm_guid));

        let buf = build_classic_payload(
            7045,
            0x4000,
            "Service Control Manager",
            &["Svc", "C:\\svc.exe", "user mode service", "demand start", "LocalSystem"],
        );
        let rec = make_record(scm_guid, 0, 0, EVENTLOG_CLASSIC_KEYWORD, &buf);
        let schema = locator
            .event_schema(&rec)
            .expect("classic event with keyword bit should resolve");
        assert!(schema.classic_metadata().is_some());
        assert_eq!(schema.event_id(), 7045);
    }
}

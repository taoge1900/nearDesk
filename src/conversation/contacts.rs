//! Read-only projections for contact badges and per-host conversation windows.
use super::{event_log, ConversationRecord, MAX_ENTRIES};
use hbb_common::{config::PeerConfig, log, serde_json};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

// Each CM connection owns its pending jobs. The UI reads this transient projection
// across local IPC, leaving the conversation history and unread revisions untouched.
lazy_static::lazy_static! {
    static ref RECEIVING: Mutex<HashMap<(String, String), ReceiveSpeed>> = Default::default();
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReceiveProgress {
    pub bps: u64,
    pub finished: u64,
}

struct ReceiveSpeed {
    time: Instant,
    bytes: u64,
    progress: ReceiveProgress,
}

impl ReceiveSpeed {
    fn sample(&mut self, now: Instant, bytes: u64, finished: u64) {
        self.progress.finished = finished;
        let elapsed = now.duration_since(self.time);
        if elapsed >= Duration::from_secs(1) {
            self.progress.bps = (bytes.saturating_sub(self.bytes) as f64 / elapsed.as_secs_f64()).round() as u64;
            self.time = now;
            self.bytes = bytes;
        }
    }
}

pub(crate) fn receive_progress(peer: &str) -> BTreeMap<String, ReceiveProgress> {
    RECEIVING.lock().unwrap().iter()
        .filter(|((host, _), _)| host == peer)
        .map(|((_, id), rate)| (id.clone(), rate.progress))
        .collect()
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) mod receive_queries;

mod inbox;

pub const SEEN_OPTION: &str = "workspace-conversation-seen-v1";
pub const MUTE_OPTION: &str = "workspace-conversation-muted";

#[derive(Serialize)]
struct Snapshot {
    peer: String,
    entries: Vec<ConversationRecord>,
    versions: BTreeMap<String, String>,
    unread: usize,
    attention: bool,
    muted: bool,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    receiving_bps: BTreeMap<String, u64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    receiving_finished: BTreeMap<String, u64>,
}

fn attention(record: &ConversationRecord) -> bool {
    matches!(
        record.status.as_str(),
        "failed" | "interrupted" | "need_approval"
    )
}

fn notifiable(record: &ConversationRecord) -> bool {
    record.dir == super::DIR_IN || attention(record)
}

fn revision(record: &ConversationRecord) -> String {
    let mut hash = Sha256::new();
    // Length framing avoids treating different field boundaries as the same revision.
    for value in [&record.kind, &record.status, &record.text]
        .into_iter()
        .chain(record.items.iter())
    {
        hash.update((value.len() as u64).to_le_bytes());
        hash.update(value.as_bytes());
    }
    hex::encode(hash.finalize())
}

fn thread(peer: &str) -> std::io::Result<Vec<ConversationRecord>> {
    // Inspecting a contact must not reconcile another live window's sending entries.
    let mut entries = super::fold_jsonl(&super::file_for(peer), |r: &ConversationRecord| {
        r.id.as_str()
    })?;
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    for row in &mut entries {
        if let Some((meta, body)) = super::agent::messages::decode(&row.id, &row.text) {
            let label = match meta.kind.as_str() {
                "progress" => " · 进展", "done" => " · 完成", "blocked" => " · 受阻",
                "need_approval" => " · 等待批准", "agent_instruction" => " · 协作请求", _ => "",
            };
            row.text = format!("[NearDesk AI{label}] {body}");
        }
    }
    let events = super::fold_jsonl(&event_log::events_file(peer), |e: &event_log::Event| {
        e.id.as_str()
    })?;
    entries.extend(events.into_iter().map(|event| {
        ConversationRecord {
            id: format!("event:{}", event.id),
            ts: event.ts,
            dir: if event.role == event_log::ROLE_CONTROLLER {
                "out"
            } else {
                "in"
            }
            .into(),
            kind: format!("event:{}", event.kind),
            text: event.message,
            status: match event.kind.as_str() {
                event_log::KIND_BLOCKED => "failed",
                event_log::KIND_NEED_APPROVAL => "need_approval",
                _ => "received",
            }
            .into(),
            ..Default::default()
        }
    }));
    entries.sort_by(|a, b| a.ts.cmp(&b.ts).then_with(|| a.id.cmp(&b.id)));
    if entries.len() > MAX_ENTRIES {
        entries.drain(..entries.len() - MAX_ENTRIES);
    }
    Ok(entries)
}

fn badges(
    entries: &[ConversationRecord],
    seen: impl Fn(&ConversationRecord) -> bool,
) -> (usize, bool) {
    let mut unread = 0;
    let mut needs_attention = false;
    for entry in entries {
        if notifiable(entry) && !seen(entry) {
            unread += 1;
            needs_attention |= attention(entry);
        }
    }
    (unread, needs_attention)
}

fn project(
    peer: &str,
    entries: Vec<ConversationRecord>,
    seen: &BTreeMap<String, String>,
    muted: bool,
) -> Snapshot {
    let versions: BTreeMap<_, _> = entries
        .iter()
        .map(|r| (r.id.clone(), revision(r)))
        .collect();
    let (unread, attention) = badges(&entries, |r| seen.get(&r.id) == versions.get(&r.id));
    Snapshot {
        peer: peer.into(),
        entries,
        versions,
        unread,
        attention,
        muted,
        receiving_bps: BTreeMap::new(),
        receiving_finished: BTreeMap::new(),
    }
}

#[derive(Default, Deserialize)]
struct ContactProfile {
    #[serde(default)]
    info: hbb_common::config::PeerInfoSerde,
    #[serde(default)]
    options: Option<hbb_common::toml::Value>,
}

impl ContactProfile {
    // Displaying a contact must not decrypt credentials or migrate their format.
    fn read(peer: &str) -> std::io::Result<Self> {
        match std::fs::read_to_string(PeerConfig::path(peer)) {
            Ok(raw) => hbb_common::toml::from_str(&raw).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid contact profile")
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    fn auth_name(&self, peer: &str, folder_name: impl FnOnce() -> Option<String>) -> String {
        display_name(&self.info.hostname, peer)
            .map(str::to_owned)
            .or_else(folder_name)
            .unwrap_or_default()
    }
}

pub(crate) fn verified_chat_key(peer: &str) -> std::io::Result<Option<Vec<u8>>> {
    let profile = ContactProfile::read(peer)?;
    Ok(profile.verified_key())
}

impl ContactProfile {
    fn verified_key(&self) -> Option<Vec<u8>> {
        self.options.as_ref()?.get(crate::contact_access::IDENTITY)?.as_str()
            .and_then(|key| hex::decode(key).ok()).filter(|key| key.len() == 32)
    }
}

pub(super) fn profile_is_paired(path: &std::path::Path) -> bool {
    std::fs::read_to_string(path).ok()
        .and_then(|text| hbb_common::toml::from_str::<ContactProfile>(&text).ok())
        .and_then(|profile| profile.verified_key()).is_some()
}

fn display_name<'a>(name: &'a str, peer: &str) -> Option<&'a str> {
    let name = name.trim();
    let is_id = name.eq_ignore_ascii_case(peer)
        || (peer.bytes().all(|ch| ch.is_ascii_digit()) && name.bytes().filter(|ch| *ch != b' ').eq(peer.bytes()));
    (!name.is_empty() && !is_id && name.chars().count() <= 255
        && !name.chars().any(|ch| ch.is_control()
            || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')))
        .then_some(name)
}

fn shared_folder_hostname(raw: &str, local: &str, peer: &str) -> Option<String> {
    if local.is_empty() || local == peer { return None; }
    let folders: Vec<serde_json::Value> = serde_json::from_str(raw).ok()?;
    let mut names = folders.iter().filter(|f| f["deleted"] != true)
        .filter_map(|f| f["participants"].as_array())
        .filter(|targets| targets.iter().any(|t| t["peer"].as_str() == Some(local)))
        .flat_map(|targets| targets.iter())
        .filter(|t| t["peer"].as_str() == Some(peer))
        .filter_map(|t| display_name(t["hostname"].as_str()?, peer));
    let first = names.next()?;
    names.all(|name| first.eq_ignore_ascii_case(name)).then(|| first.to_owned())
}

fn preferences(peer: &str) -> std::io::Result<(BTreeMap<String, String>, bool)> {
    let config = ContactProfile::read(peer)?;
    let option = |key: &str| config.options.as_ref()?.get(key)?.as_str();
    let seen = option(SEEN_OPTION)
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    Ok((seen, option(MUTE_OPTION) == Some("Y")))
}

fn snapshot(peer: &str) -> std::io::Result<Snapshot> {
    let (seen, muted) = preferences(peer)?;
    Ok(project(peer, thread(peer)?, &seen, muted))
}

/// The existing generic FFI dispatch stays a thin hook; no new wire protocol is needed.
pub fn query(key: &str) -> Option<String> {
    if let Some(peer) = key.strip_prefix("peer-auth-name:") {
        if !crate::common::is_valid_untrusted_peer_id(peer) { return Some(String::new()); }
        let profile = ContactProfile::read(peer).unwrap_or_default();
        return Some(profile.auth_name(peer, || shared_folder_hostname(
            &crate::sync::workspace::read_sync_folders(), &hbb_common::config::Config::get_id_or(String::new()), peer,
        )));
    }
    if let Some(peer) = key.strip_prefix("contact-thread:") {
        if peer.is_empty() || peer.len() > 512 {
            return Some("{\"error\":\"invalid contact\"}".into());
        }
        let mut view = match snapshot(peer) {
            Ok(view) => view,
            Err(_) => return Some(serde_json::json!({"error": "无法读取联系人记录"}).to_string()),
        };
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if view.entries.iter().any(|r| r.dir == super::DIR_IN && r.status == "receiving") {
            for (id, progress) in receive_queries::query(peer).unwrap_or_default() {
                view.receiving_bps.insert(id.clone(), progress.bps);
                view.receiving_finished.insert(id, progress.finished);
            }
        }
        let mut response = serde_json::json!(view);
        response["history_file"] = serde_json::json!(super::file_for(peer));
        return Some(response.to_string());
    }
    let raw = key.strip_prefix("contact-inbox:")?;
    let result = (|| -> Result<_, &'static str> {
        if raw.len() > 32768 {
            return Err("contact list too large");
        }
        let peers: Vec<String> = serde_json::from_str(raw).map_err(|_| "invalid contact list")?;
        if peers.len() > 500 {
            return Err("too many contacts");
        }
        if peers.iter().any(|id| id.is_empty() || id.len() > 512) {
            return Err("invalid contact");
        }
        Ok(inbox::read(&peers))
    })();
    Some(match result {
        Ok(inbox) => inbox,
        Err(error) => serde_json::json!({"error": error}).to_string(),
    })
}

pub fn received_text(peer: &str, text: &str) {
    if let Err(error) = super::append(
        peer,
        ConversationRecord {
            dir: super::DIR_IN.into(),
            kind: super::KIND_TEXT.into(),
            text: text.into(),
            status: super::STATUS_RECEIVED.into(),
            ..Default::default()
        },
    ) {
        log::warn!("Could not save received conversation message: {error}");
    }
}

/// The connection manager runs as the interactive user. Windows' privileged server
/// has a different config directory, which the contact windows must never depend on.
#[derive(Default)]
pub struct CmHistory {
    peer: String,
    incoming_profile: (String, String, String),
    files: IncomingFiles,
}

impl CmHistory {
    pub fn receive_chat(&self, id: &str, text: &str, markdown: bool, device_key: &str) -> hbb_common::ResultType<bool> {
        if verified_chat_key(&self.peer)?.is_some_and(|key| hex::encode(key) != device_key) {
            hbb_common::bail!("联系人设备签名不匹配");
        }
        super::outbox::receive(&self.peer, id, text, markdown)
    }

    #[cfg(not(target_os = "ios"))]
    pub fn incoming(&mut self, data: &crate::ipc::Data) {
        use crate::ipc::{Data, FS};
        if let Data::Login { peer_id, name, peer_platform, peer_ip, authorized, .. } = data {
            if self.peer != *peer_id {
                self.files = IncomingFiles::default();
                self.peer.clone_from(peer_id);
            }
            self.incoming_profile = (name.clone(), peer_platform.clone(), peer_ip.clone());
            if *authorized { self.remember_contact(); }
            return;
        }
        if self.peer.is_empty() {
            return;
        }
        match data {
            Data::ChatMessage { text } => received_text(&self.peer, text),
            Data::FS(FS::NewWrite {
                id,
                path,
                files,
                total_size,
                ..
            }) => {
                let mut items: Vec<_> = files
                    .iter()
                    .map(|(name, _)| name.clone())
                    .filter(|name| !name.is_empty())
                    .collect();
                if items.is_empty() {
                    if let Some(name) = std::path::Path::new(path).file_name() {
                        items.push(name.to_string_lossy().into_owned());
                    }
                }
                let folder = items.len() > 1 || items.iter().any(|name| name.contains(['/', '\\']));
                self.files.begin(
                    &self.peer,
                    *id,
                    if folder {
                        super::KIND_FOLDER
                    } else {
                        super::KIND_FILE
                    },
                    items,
                    *total_size,
                );
            }
            Data::FS(FS::CancelWrite { id }) => self.files.cancel(*id),
            _ => (),
        }
    }

    fn remember_contact(&self) {
        let (name, platform, ip) = &self.incoming_profile;
        crate::peer_history::remember_incoming(&self.peer, name, platform, ip);
    }

    pub fn capture_file_destination(&mut self, job: &base::fs::TransferJob) {
        if let Some((index, path)) = job.finalized_destination() {
            if self.files.pending.contains_key(&job.id) {
                self.files.destinations.entry(job.id).or_default().insert(*index, path.clone());
            }
        }
    }

    pub fn finish_write(&mut self, id: i32, done: bool, cancelled: bool) {
        let status = if done { super::STATUS_RECEIVED } else if cancelled {
            super::STATUS_INTERRUPTED
        } else { super::STATUS_FAILED };
        self.files.finish(id, status);
    }

    pub fn sample_receive_speeds(&self, jobs: &[base::fs::TransferJob]) {
        if self.files.pending.is_empty() || jobs.is_empty() { return; }
        let now = Instant::now();
        let mut rates = RECEIVING.lock().unwrap();
        for job in jobs {
            if let Some(rate) = self.files.pending.get(&job.id).and_then(|key| rates.get_mut(key)) {
                rate.sample(now, job.transferred(), job.finished_size());
            }
        }
    }

    /// Called after IPC accepts an outgoing message; file records follow disk acknowledgements.
    #[cfg(not(target_os = "ios"))]
    pub fn outgoing(&mut self, data: &crate::ipc::Data) {
        use crate::ipc::Data;
        if self.peer.is_empty() {
            return;
        }
        match data {
            Data::Authorize => self.remember_contact(),
            Data::RawMessage(bytes) => self.files.reply(bytes),
            Data::ChatMessage { text } => {
                if let Err(error) = super::append(
                    &self.peer,
                    ConversationRecord {
                        dir: super::DIR_OUT.into(),
                        kind: super::KIND_TEXT.into(),
                        text: text.clone(),
                        status: super::STATUS_SENT.into(),
                        ..Default::default()
                    },
                ) {
                    log::warn!("Could not save outgoing conversation message: {error}");
                }
            }
            _ => (),
        }
    }
}

/// Receive history follows the CM's disk-write acknowledgement, not the sender's request.
#[derive(Default)]
pub struct IncomingFiles {
    pending: HashMap<i32, (String, String)>,
    destinations: HashMap<i32, BTreeMap<i32, std::path::PathBuf>>,
}
impl IncomingFiles {
    pub fn begin(&mut self, peer: &str, job: i32, kind: &str, items: Vec<String>, size: u64) {
        self.finish(job, super::STATUS_INTERRUPTED);
        match super::append(
            peer,
            ConversationRecord {
                dir: super::DIR_IN.into(),
                kind: kind.into(),
                items,
                size,
                status: "receiving".into(),
                ..Default::default()
            },
        ) {
            Ok(record) => {
                let key = (peer.to_owned(), record.id);
                RECEIVING.lock().unwrap().insert(key.clone(), ReceiveSpeed { time: Instant::now(), bytes: 0, progress: ReceiveProgress::default() });
                self.pending.insert(job, key);
            }
            Err(error) => log::warn!("Could not save incoming file record: {error}"),
        }
    }
    pub fn reply(&mut self, bytes: &[u8]) {
        if self.pending.is_empty() {
            return;
        }
        use base::message_proto::{file_response, message, Message};
        use hbb_common::protobuf::Message as _;
        let Ok(reply) = Message::parse_from_bytes(bytes) else {
            return;
        };
        if let Some(message::Union::FileResponse(response)) = reply.union {
            match response.union {
                Some(file_response::Union::Done(done)) => {
                    self.finish(done.id, super::STATUS_RECEIVED)
                }
                Some(file_response::Union::Error(error)) => {
                    self.finish(error.id, super::STATUS_FAILED)
                }
                _ => (),
            }
        }
    }
    pub fn cancel(&mut self, job: i32) {
        self.finish(job, super::STATUS_INTERRUPTED);
    }
    fn finish(&mut self, job: i32, status: &str) {
        let destinations = self.destinations.remove(&job).unwrap_or_default();
        if let Some(key) = self.pending.remove(&job) {
            RECEIVING.lock().unwrap().remove(&key);
            let (peer, entry) = key;
            if status == super::STATUS_RECEIVED {
                #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                if let Err(error) = super::agent::save_attachments(&peer, &entry, destinations.into_values()) {
                    log::warn!("Could not save received file destinations: {error}");
                }
            }
            if let Err(error) = super::set_status(&peer, &entry, status) {
                log::warn!("Could not update incoming file record: {error}");
            }
        }
    }
}
impl Drop for IncomingFiles {
    fn drop(&mut self) {
        let jobs: Vec<_> = self.pending.keys().copied().collect();
        for job in jobs {
            self.cancel(job);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_title_uses_only_hostnames_even_when_an_alias_or_incoming_username_exists() {
        let profile: ContactProfile = hbb_common::toml::from_str(
            "[info]\nhostname = 'desktop-kj27al7'\n[options]\nalias = 'Desk'\nneardesk-incoming-contact-name = 'Admin'",
        ).unwrap();
        let id = "1500395235";
        assert_eq!(profile.auth_name(id, || Some("older-name".into())), "desktop-kj27al7");
        let profile = ContactProfile { info: Default::default(), ..profile };
        assert_eq!(profile.auth_name(id, || Some("desktop-kj27al7".into())), "desktop-kj27al7");
        assert_eq!(profile.auth_name(id, || None), "");
        assert_eq!(display_name(id, id), None);
        assert_eq!(display_name("1 500 395 235", id), None);
        assert_eq!(display_name("wrong\u{202e}name", id), None);
    }

    #[test]
    fn auth_title_uses_only_unambiguous_hints_for_the_target_in_shared_current_folders() {
        let raw = serde_json::json!([
            { "participants": [{"peer":"office", "hostname":"office-pc"}, {"peer":"home", "hostname":"home-pc"}] },
            { "participants": [{"peer":"other"}, {"peer":"home", "hostname":"unrelated-name"}] },
            { "deleted":true, "participants": [{"peer":"office"}, {"peer":"home","hostname":"old"}] }
        ]);
        assert_eq!(shared_folder_hostname(&raw.to_string(), "office", "home").as_deref(), Some("home-pc"));
        assert_eq!(shared_folder_hostname(&raw.to_string(), "office", "office"), None);
        assert_eq!(shared_folder_hostname(&raw.to_string(), "office", "unknown"), None);
        let mut conflict = raw;
        conflict.as_array_mut().unwrap().push(serde_json::json!({
            "participants": [{"peer":"office"},{"peer":"home","hostname":"different-name"}]
        }));
        assert_eq!(shared_folder_hostname(&conflict.to_string(), "office", "home"), None);
    }

    #[test]
    fn receiving_rate_uses_its_own_interval_and_expires_with_the_job() {
        let _store = super::super::test_support::StoreDir::new("incoming-speed");
        let peer = "receive-speed-test";
        let mut files = IncomingFiles::default();
        files.begin(peer, 11, "file", vec!["sample".into()], 8192);
        let key = files.pending[&11].clone();
        let mut rates = RECEIVING.lock().unwrap();
        let sample = rates.get_mut(&key).unwrap();
        let start = sample.time;
        sample.sample(start + Duration::from_secs(2), 1024, 4096);
        drop(rates);
        assert_eq!(receive_progress(peer)[&key.1], ReceiveProgress { bps: 512, finished: 4096 });
        RECEIVING.lock().unwrap().get_mut(&key).unwrap().sample(start + Duration::from_secs(3), 1024, 4096);
        assert_eq!(receive_progress(peer)[&key.1], ReceiveProgress { bps: 0, finished: 4096 });
        files.cancel(11);
        assert!(receive_progress(peer).is_empty());
    }

    struct TestPeer(String);
    impl TestPeer {
        fn new() -> Self {
            static PROFILE: std::sync::Once = std::sync::Once::new();
            PROFILE.call_once(|| {
                // The Rust test harness does not initialize the application identity.
                // Never write these fixtures into an installed RustDesk user's profile.
                let profile = format!("NearDeskContactsTest-{}", uuid::Uuid::new_v4().simple());
                // Windows resolves roaming AppData through Known Folders, independently
                // of the test runner's APPDATA. Keep the synthetic peer in its temp root.
                #[cfg(windows)]
                let profile = std::env::temp_dir().join(profile).to_string_lossy().into_owned();
                *hbb_common::config::APP_NAME.write().unwrap() = profile;
                let _ = hbb_common::env_logger::Builder::new()
                    .filter_level(log::LevelFilter::Error).is_test(true).try_init();
            });
            let peer = Self(format!("neardesk-test-{}", uuid::Uuid::new_v4().simple()));
            assert!(crate::common::is_valid_untrusted_peer_id(&peer.0));
            assert!(!PeerConfig::exists(&peer.0));
            peer
        }
    }
    impl Drop for TestPeer {
        fn drop(&mut self) { PeerConfig::remove(&self.0); }
    }

    #[test]
    fn accepting_incoming_contact_never_saves_a_reverse_password() {
        let peer = TestPeer::new();
        let mut history = CmHistory {
            peer: peer.0.clone(),
            incoming_profile: ("Controller".into(), "Windows".into(), "192.0.2.20".into()),
            ..Default::default()
        };
        assert!(!PeerConfig::exists(&peer.0));
        history.outgoing(&crate::ipc::Data::Authorize);
        let profile = PeerConfig::load(&peer.0);
        assert_eq!(profile.options[crate::peer_history::INCOMING_NAME], "Controller");
        assert_eq!(crate::peer_history::stored_addresses(&peer.0, &profile), "192.0.2.20");
        assert!(profile.password.is_empty());
    }

    #[test]
    fn inbox_refreshes_history_and_preferences_and_isolates_read_failures() {
        let _store = super::super::test_support::StoreDir::new("inbox-query");
        let peer = TestPeer::new();
        let other = TestPeer::new();
        let key = format!("contact-inbox:{}", serde_json::json!([peer.0, other.0]));
        let read = || serde_json::from_str::<serde_json::Value>(&query(&key).unwrap()).unwrap();
        assert_eq!(read()["contacts"][0]["unread"], 0);
        received_text(&peer.0, "ready");
        let first = read();
        assert_eq!(first["contacts"][0]["unread"], 1);
        assert_eq!(first["contacts"][0]["latest"]["text"], "ready");
        let mut profile = PeerConfig::default();
        let versions = snapshot(&peer.0).unwrap().versions;
        profile.options.insert(SEEN_OPTION.into(), serde_json::to_string(&versions).unwrap());
        profile.options.insert(MUTE_OPTION.into(), "Y".into());
        profile.store(&peer.0);
        // Old profiles can have non-string values in unrelated option keys.
        let profile_path = PeerConfig::path(&peer.0);
        let raw = std::fs::read_to_string(&profile_path).unwrap()
            .replace("[options]", "[options]\nlegacy = true");
        std::fs::write(profile_path, raw).unwrap();
        assert_eq!(read()["contacts"][0]["muted"], true);
        assert_eq!(read()["contacts"][0]["unread"], 0);

        let path = super::super::file_for(&other.0);
        std::fs::create_dir(&path).unwrap();
        event_log::post(event_log::Event::remote(&peer.0, event_log::KIND_BLOCKED, "disconnected")).unwrap();
        let failed = read();
        assert!(failed["contacts"][1]["error"].is_string());
        assert_eq!(failed["contacts"][0]["attention"], true);
        assert_eq!(failed["contacts"][0]["unread"], 1);
        std::fs::remove_dir(path).unwrap();
        assert_eq!(read()["contacts"][1]["unread"], 0);
    }

    #[test]
    fn contact_list_bounds_long_previews_and_keeps_the_full_thread() {
        use std::fmt::Write;
        let _store = super::super::test_support::StoreDir::new("long-inbox");
        let peer = TestPeer::new();
        let mut history = String::new();
        let long_text = "测试🖥".repeat(3000);
        let mut entry = ConversationRecord {
            dir: "in".into(), kind: "text".into(), status: "received".into(), ..Default::default()
        };
        for i in 1..=MAX_ENTRIES {
            entry.id = i.to_string();
            entry.ts = i as i64;
            entry.text = if i == MAX_ENTRIES { long_text.clone() } else { format!("note {i}") };
            writeln!(history, "{}", serde_json::to_string(&entry).unwrap()).unwrap();
        }
        std::fs::write(super::super::file_for(&peer.0), history).unwrap();
        let key = format!("contact-inbox:{}", serde_json::json!([peer.0]));
        let start = Instant::now();
        let first = query(&key).unwrap();
        let cold = start.elapsed();
        let start = Instant::now();
        for _ in 0..20 {
            assert_eq!(query(&key).unwrap(), first);
        }
        eprintln!("inbox fixture ({} records), cold {:?}, repeat average {:?}",
                  MAX_ENTRIES, cold, start.elapsed() / 20);
        let response: serde_json::Value = serde_json::from_str(&first).unwrap();
        assert_eq!(response["contacts"][0]["unread"], MAX_ENTRIES);
        assert_eq!(response["contacts"][0]["latest"]["text"].as_str().unwrap().chars().count(), 161);
        assert_eq!(thread(&peer.0).unwrap().last().unwrap().text, long_text);
        entry.id = "attachments".into();
        entry.ts += 1;
        entry.kind = "file".into();
        entry.text.clear();
        entry.items = (0..40).map(|i| format!("file-{i}")).collect();
        super::super::append(&peer.0, entry).unwrap();
        let response: serde_json::Value = serde_json::from_str(&query(&key).unwrap()).unwrap();
        assert_eq!(response["contacts"][0]["latest"]["items"][6], "…");
        assert_eq!(thread(&peer.0).unwrap().last().unwrap().items.len(), 40);
    }

    #[test]
    fn badges_use_record_revisions_not_remote_clocks_and_do_not_ack_unseen_arrivals() {
        let first = ConversationRecord {
            id: "one".into(),
            ts: 20,
            dir: "in".into(),
            kind: "text".into(),
            text: "first".into(),
            status: "received".into(),
            ..Default::default()
        };
        let read = project("peer", vec![first.clone()], &BTreeMap::new(), false);
        assert_eq!(read.unread, 1);
        let older = ConversationRecord {
            id: "two".into(),
            ts: 10,
            ..first.clone()
        };
        let mut failed = first.clone();
        failed.status = "failed".into();
        assert_eq!(
            project("peer", vec![first.clone()], &read.versions, false).unread,
            0
        );
        assert_eq!(
            project("peer", vec![first, older], &read.versions, false).unread,
            1
        );
        let updated = project("peer", vec![failed], &read.versions, false);
        assert_eq!(updated.unread, 1);
        assert!(updated.attention);
    }

    #[test]
    fn opening_contacts_does_not_interrupt_active_transfers_and_includes_remote_events() {
        let _store = super::super::test_support::StoreDir::new("contacts");
        let pending = super::super::append(
            "peer",
            ConversationRecord {
                dir: "out".into(),
                kind: "file".into(),
                status: "sending".into(),
                ..Default::default()
            },
        )
        .unwrap();
        event_log::post(event_log::Event::remote(
            "peer",
            event_log::KIND_BLOCKED,
            "probe disconnected",
        ))
        .unwrap();
        for _ in 0..2 {
            let records = thread("peer").unwrap();
            assert_eq!(
                records.iter().find(|r| r.id == pending.id).unwrap().status,
                "sending"
            );
            let summary = project("peer", records, &BTreeMap::new(), false);
            assert_eq!(summary.unread, 1);
            assert!(summary.attention);
        }
        assert_eq!(
            super::super::fold_file(&super::super::file_for("peer"))[0].status,
            "sending"
        );
    }

    #[test]
    fn received_files_complete_only_on_matching_disk_ack_and_disconnect_marks_pending() {
        use hbb_common::protobuf::Message as _;
        let _store = super::super::test_support::StoreDir::new("receive-history");
        let mut transfer = IncomingFiles::default();
        transfer.begin("peer", 7, "file", vec!["log.bin".into()], 1024);
        assert_eq!(thread("peer").unwrap()[0].status, "receiving");
        transfer.reply(&base::fs::new_done(8, 0).write_to_bytes().unwrap());
        assert_eq!(thread("peer").unwrap()[0].status, "receiving");
        transfer.reply(&base::fs::new_done(7, 0).write_to_bytes().unwrap());
        assert_eq!(thread("peer").unwrap()[0].status, "received");
        transfer.begin("peer", 9, "file", vec!["pending.bin".into()], 8);
        drop(transfer);
        assert_eq!(thread("peer").unwrap()[1].status, "interrupted");
    }
    #[test]
    fn user_cm_records_incoming_messages_files_and_replies_in_the_ui_store() {
        use crate::ipc::{Data, FS};
        use hbb_common::protobuf::Message as _;
        let _store = super::super::test_support::StoreDir::new("cm-contact-history");
        let peer = TestPeer::new();
        let mut history = CmHistory::default();
        history.incoming(&Data::ChatMessage {
            text: "no peer yet".into(),
        });
        assert!(thread("").unwrap().is_empty());
        let mut login = Data::Login {
            id: 1,
            peer_id: peer.0.clone(),
            name: "controller".into(),
            hostname: String::new(),
            peer_platform: "Windows".into(),
            peer_ip: "192.0.2.1".into(),
            stream_type: "TCP/IPv4".into(),
            avatar: String::new(),
            is_file_transfer: true,
            is_view_camera: false,
            is_terminal: false,
            authorized: false,
            port_forward: String::new(),
            keyboard: false,
            clipboard: false,
            audio: false,
            file: true,
            file_transfer_enabled: true,
            restart: false,
            recording: false,
            block_input: false,
            privacy_mode: false,
            from_switch: false,
        };
        history.incoming(&login);
        assert!(!PeerConfig::exists(&peer.0), "a pending login is not a contact");
        if let Data::Login { authorized, .. } = &mut login { *authorized = true; }
        history.incoming(&login);
        let remembered = PeerConfig::load(&peer.0);
        assert_eq!(remembered.options[crate::peer_history::INCOMING_NAME], "controller");
        assert_eq!(remembered.info.platform, "Windows");
        assert!(remembered.password.is_empty(), "inbound trust does not grant reverse access");
        history.incoming(&Data::ChatMessage {
            text: "send the log".into(),
        });
        history.incoming(&Data::FS(FS::NewWrite {
            path: "received".into(),
            id: 3,
            file_num: 0,
            files: vec![("boot.log".into(), 0), ("flight.log".into(), 0)],
            overwrite_detection: false,
            auto_dedup: true,
            quick_resume_owner: None,
            total_size: 4096,
            conn_id: 1,
        }));
        assert_eq!(thread(&peer.0).unwrap()[1].status, "receiving");
        history.outgoing(&Data::RawMessage(
            base::fs::new_done(3, 1).write_to_bytes().unwrap(),
        ));
        history.outgoing(&Data::ChatMessage {
            text: "logs received".into(),
        });
        let records = thread(&peer.0).unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].text, "send the log");
        assert_eq!(records[1].kind, "folder");
        assert_eq!(records[1].status, "received");
        assert_eq!(records[2].dir, "out");
        assert_eq!(records[2].text, "logs received");
        assert_eq!(records[2].status, "sent");
        assert_eq!(
            project("controller", records, &BTreeMap::new(), false).unread,
            2
        );
    }
}

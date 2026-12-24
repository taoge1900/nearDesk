use crate::{
    files::Landing,
    release::{self, BuildRequest, ReleaseRuntime, SignRequest, StatusRequest},
    rollout::{self, FleetDeployer},
    transfer, Remote,
};
#[path = "fleet_view.rs"]
mod view;
#[path = "file_operations.rs"]
mod operations;
#[path = "device_logs.rs"]
mod device_logs;
use nearlink_fleet::{agent::AgentTools, CallError, FleetLink, Request};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

const MAX_PEERS: usize = 32;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Collection {
    /// Exact program already granted on the laptop; args are passed individually.
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub cwd: Option<String>,
    /// The command must create/refresh this closed archive or log before it exits successfully.
    pub result_path: String,
    #[serde(default = "command_timeout")]
    pub timeout_ms: u64,
}
fn command_timeout() -> u64 {
    60_000
}
fn transfer_timeout() -> u64 {
    300_000
}
fn state_timeout() -> u64 {
    30_000
}
fn default_managed_dry_run() -> bool {
    true
}
fn max_bytes() -> u64 {
    4 * 1024 * 1024 * 1024
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Download {
    peer: String,
    path: String,
    destination: PathBuf,
    #[serde(default = "transfer_timeout")]
    timeout_ms: u64,
    #[serde(default = "max_bytes")]
    max_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    operation_id: Option<String>,
    peer: String,
    source: PathBuf,
    destination: String,
    #[serde(default = "transfer_timeout")]
    timeout_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Collect {
    peer: String,
    collection: String,
    destination: PathBuf,
    #[serde(default = "transfer_timeout")]
    timeout_ms: u64,
    #[serde(default = "max_bytes")]
    max_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PushRelease {
    peers: Vec<String>,
    /// Absolute path of a locally signed release directory (manifest.json + objects/<sha256>).
    release: PathBuf,
    #[serde(default = "transfer_timeout")]
    timeout_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateStateQuery {
    peers: Vec<String>,
    #[serde(default = "state_timeout")]
    timeout_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RolloutRequest {
    peers: Vec<String>,
    /// Absolute path of a locally signed release directory (manifest.json + objects/<sha256>).
    release: PathBuf,
    /// The machine that goes first; defaults to the first entry of peers.
    canary: Option<String>,
    /// Groups after the canary, in order; defaults to one wave with every remaining peer.
    waves: Option<Vec<Vec<String>>>,
    #[serde(default = "transfer_timeout")]
    timeout_ms: u64,
}

pub(super) struct FileTools {
    peers: BTreeMap<String, Arc<Remote>>,
    root: PathBuf,
    collections: BTreeMap<String, Collection>,
    release: Option<ReleaseRuntime>,
    session: String,
    local: Option<crate::host_tools::Local>,
    managed: crate::managed_hosts::Manager,
}

impl FileTools {
    pub(super) fn new(
        peers: BTreeMap<String, Arc<Remote>>,
        root: PathBuf,
        collections: BTreeMap<String, Collection>,
        release: Option<ReleaseRuntime>,
        session: String,
    ) -> Result<Self, String> {
        for collection in collections.values() {
            if collection.program.is_empty()
                || collection.result_path.is_empty()
                || !(100..=600_000).contains(&collection.timeout_ms)
            {
                return Err("collection program, result_path or timeout is invalid".into());
            }
        }
        Ok(Self {
            peers,
            root,
            collections,
            release,
            session,
            local: None,
            managed: crate::managed_hosts::Manager::new(crate::managed_hosts::Settings::default()),
        })
    }

    pub(crate) fn with_local(mut self, local: Option<crate::host_tools::Local>) -> Self {
        self.local = local;
        self
    }

    pub(crate) fn with_managed_hosts(mut self, managed: crate::managed_hosts::Manager) -> Self {
        self.managed = managed;
        self
    }

    fn session_download(&self, args: crate::host_tools::Download) -> Result<Value, String> {
        let identity = self.hosts().resolve(&args.peer).map_err(|e| e.to_string())?.identity();
        let peer = args.peer.clone();
        let id = args.request_id.clone();
        crate::host_tools::download(args, &self.root, &identity, |offset,budget| {
            if budget < 100 { return Err("session download timed out; retry to resume".into()); }
            self.development("session_poll", &json!({"peer":peer,"request_id":id,"stdout_offset":offset,"max_bytes":32768,"timeout_ms":budget.min(60000)}))
        })
    }

    fn upload(&self, args: Upload) -> Result<Value, String> {
        operations::upload(self, args)
    }

    fn development(&self, op: &str, args: &Value) -> Result<Value, String> {
        let mut args = args.as_object().ok_or("arguments must be an object")?.clone();
        let peer = args.remove("peer").and_then(|v| v.as_str().map(str::to_owned)).ok_or("peer is required")?;
        let timeout = match args.remove("timeout_ms") {
            Some(value) => value.as_u64().filter(|ms| (100..=60_000).contains(ms)).ok_or("timeout_ms must be 100..60000")?,
            None => 30_000,
        };
        self.hosts().resolve(&peer).map_err(|e| e.to_string())?
            .call(op, Value::Object(args), Duration::from_millis(timeout))
            .map_err(|e| e.to_string())
    }

    fn managed_policy(&self) -> Result<Value, String> {
        let policy = self.managed.read()?;
        Ok(json!({"policy":policy,"paths":self.managed.paths()}))
    }

    fn distributed_group(&self, args: &Value) -> Result<Value, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Query {
            #[serde(default)]
            include_revoked: bool,
        }
        let query: Query = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        let policy = self.managed.read()?;
        let hosts = policy
            .distributed_pc
            .hosts
            .values()
            .filter(|host| query.include_revoked || !host.revoked)
            .map(|host| {
                json!({
                    "host_id":host.host_id,
                    "alias":host.alias,
                    "mutually_authenticated":host.mutually_authenticated,
                    "user_confirmed":host.user_confirmed,
                    "revoked":host.revoked,
                    "permissions_enabled":host.permissions.values().filter(|enabled| **enabled).count(),
                    "permissions_total":crate::distributed_pc::PERMISSIONS.len(),
                    "last_path":host.last_path,
                })
            })
            .collect::<Vec<_>>();
        let event_id = self.managed.audit_event("distributed_pc_group_read", None, json!({"host_count":hosts.len()}))?;
        Ok(json!({
            "product":crate::distributed_pc::PRODUCT_NAME,
            "trust_group_id":policy.distributed_pc.trust_group_id,
            "trust_group_name":policy.distributed_pc.trust_group_name,
            "control_center_id":policy.distributed_pc.control_center_id,
            "emergency_stopped":policy.distributed_pc.emergency_stopped,
            "hosts":hosts,
            "audit_event_id":event_id,
        }))
    }

    fn distributed_pair_host(&self, args: &Value) -> Result<Value, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Pair {
            host_id: String,
            alias: Option<String>,
            device_public_key: String,
            peer_public_key: String,
            certificate: Option<String>,
            #[serde(default)]
            mutual_auth_verified: bool,
            mutual_auth_proof: Option<String>,
            trust_group_id: Option<String>,
        }
        let pair: Pair = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        validate_distributed_material(&pair.host_id, &pair.device_public_key, "device_public_key")?;
        validate_distributed_material(&pair.host_id, &pair.peer_public_key, "peer_public_key")?;
        if let Some(certificate) = &pair.certificate {
            validate_distributed_material(&pair.host_id, certificate, "certificate")?;
        }
        if pair.mutual_auth_verified && pair.mutual_auth_proof.as_deref().is_none_or(str::is_empty) {
            return Err("mutual_auth_proof is required when mutual_auth_verified is true".into());
        }
        let _lock = self.managed.lock()?;
        let mut policy = self.managed.read()?;
        let group_id = pair.trust_group_id.unwrap_or_else(|| policy.distributed_pc.trust_group_id.clone());
        if group_id != policy.distributed_pc.trust_group_id {
            return Err("host belongs to a different private trust group".into());
        }
        let host_id = pair.host_id;
        let alias = pair.alias.unwrap_or_else(|| host_id.clone());
        validate_distributed_alias(&alias)?;
        let now = crate::managed_hosts::now_ms_for_tools();
        let host = policy.distributed_pc.hosts.entry(host_id.clone()).or_insert_with(|| crate::distributed_pc::Host {
            host_id:host_id.clone(), alias:alias.clone(), trust_group_id:group_id.clone(), device_public_key:pair.device_public_key.clone(), peer_public_key:pair.peer_public_key.clone(), certificate:pair.certificate.clone().unwrap_or_default(), joined_at_ms:now, ..Default::default()
        });
        if host.device_public_key != pair.device_public_key || host.peer_public_key != pair.peer_public_key {
            return Err("identity_mismatch: use neardesk_rotate_host_keys after verifying the new device identity".into());
        }
        if host.revoked {
            return Err("host_revoked: revoke state must be cleared by a new verified pairing".into());
        }
        host.alias = alias;
        if let Some(certificate) = pair.certificate { host.certificate = certificate; }
        host.mutually_authenticated |= pair.mutual_auth_verified;
        let response_host = host.clone();
        drop(host);
        self.managed.write(&policy)?;
        let event_id = self.managed.audit_event("distributed_pc_pair_host", Some(&host_id), json!({
            "mutual_auth_verified":response_host.mutually_authenticated,
            "user_confirmed":response_host.user_confirmed,
            "trust_group_id":policy.distributed_pc.trust_group_id,
        }))?;
        Ok(json!({
            "status":if response_host.user_confirmed {"trusted"} else if response_host.mutually_authenticated {"paired_pending_confirmation"} else {"paired_pending_mutual_auth"},
            "host_id":host_id,
            "target_host":response_host.alias,
            "mutual_authentication":"verified_by_pairing_layer",
            "user_confirmation_required":!response_host.user_confirmed,
            "permissions":response_host.permissions,
            "audit_event_id":event_id,
        }))
    }

    fn distributed_confirm_host(&self, args: &Value) -> Result<Value, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Confirm { host_id: String, confirmed_by: String, confirm: bool }
        let confirm: Confirm = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        if !confirm.confirm || confirm.confirmed_by.trim().is_empty() {
            return Err("confirm=true and a non-empty confirmed_by are required".into());
        }
        let _lock = self.managed.lock()?;
        let mut policy = self.managed.read()?;
        let host_id = crate::distributed_pc::resolve_host_id(&policy.distributed_pc, &confirm.host_id)?;
        let host = policy.distributed_pc.hosts.get_mut(&host_id).ok_or("distributed PC host is unknown")?;
        if !host.mutually_authenticated { return Err("mutual_auth_required: complete device authentication first".into()); }
        if host.revoked { return Err("host_revoked: the host must be paired again".into()); }
        let now = crate::managed_hosts::now_ms_for_tools();
        host.user_confirmed = true;
        host.confirmed_at_ms = Some(now);
        host.confirmed_by = Some(confirm.confirmed_by.clone());
        host.permissions = crate::distributed_pc::default_permissions(true);
        host.permissions_updated_at_ms = Some(now);
        host.permissions_updated_by = Some(confirm.confirmed_by.clone());
        let response_host = host.clone();
        drop(host);
        if let Some(managed) = policy.hosts.get_mut(&host_id) {
            managed.trusted = true;
            if matches!(managed.state, crate::managed_hosts::ManagedState::Discovered | crate::managed_hosts::ManagedState::Paired | crate::managed_hosts::ManagedState::Suspended) {
                managed.state = crate::managed_hosts::ManagedState::Trusted;
            }
            managed.updated_at_ms = now;
        }
        self.managed.write(&policy)?;
        let event_id = self.managed.audit_event("distributed_pc_confirm_host", Some(&host_id), json!({"confirmed_by":confirm.confirmed_by,"default_permissions_enabled":true}))?;
        Ok(json!({"status":"trusted","host_id":host_id,"target_host":response_host.alias,"permissions":response_host.permissions,"audit_event_id":event_id}))
    }

    fn distributed_host_permissions(&self, args: &Value) -> Result<Value, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Query { host_id: String, permission: Option<String> }
        let query: Query = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        let policy = self.managed.read()?;
        let host_id = crate::distributed_pc::resolve_host_id(&policy.distributed_pc, &query.host_id)?;
        let host = policy.distributed_pc.hosts.get(&host_id).ok_or("distributed PC host is unknown")?;
        let check = query.permission.as_deref().map(|permission| crate::distributed_pc::permission_check(&policy.distributed_pc, &host_id, permission));
        let event_id = self.managed.audit_event("distributed_pc_host_permissions_read", Some(&host_id), json!({"permission":query.permission}))?;
        Ok(json!({"host_id":host_id,"target_host":host.alias,"permissions":host.permissions,"supported_permissions":crate::distributed_pc::PERMISSIONS,"permission_check":check,"audit_event_id":event_id}))
    }

    fn distributed_set_host_permissions(&self, args: &Value) -> Result<Value, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Update {
            host_id: String,
            preset: Option<String>,
            permissions: Option<BTreeMap<String, bool>>,
            permission: Option<String>,
            enabled: Option<bool>,
            confirm_all: Option<bool>,
            changed_by: String,
            reason: Option<String>,
        }
        let update: Update = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        if update.changed_by.trim().is_empty() { return Err("changed_by is required".into()); }
        if update.preset.is_none() && update.permissions.is_none() && update.permission.is_none() { return Err("preset, permissions or permission+enabled is required".into()); }
        if update.permission.is_some() != update.enabled.is_some() { return Err("permission and enabled must be supplied together".into()); }
        if update.preset.as_deref() == Some("all") && update.confirm_all != Some(true) { return Err("confirm_all=true is required when enabling all permissions".into()); }
        let _lock = self.managed.lock()?;
        let mut policy = self.managed.read()?;
        let host_id = crate::distributed_pc::resolve_host_id(&policy.distributed_pc, &update.host_id)?;
        let host = policy.distributed_pc.hosts.get_mut(&host_id).ok_or("distributed PC host is unknown")?;
        if host.revoked { return Err("host_revoked: permissions cannot be changed for a revoked host".into()); }
        if let Some(preset) = update.preset.as_deref() { crate::distributed_pc::apply_preset(host, preset)?; }
        if let Some(permissions) = update.permissions {
            for (name, enabled) in permissions {
                if !crate::distributed_pc::PERMISSIONS.contains(&name.as_str()) { return Err(format!("unknown distributed PC permission: {name}")); }
                host.permissions.insert(name, enabled);
            }
        }
        if let (Some(permission), Some(enabled)) = (update.permission, update.enabled) {
            if !crate::distributed_pc::PERMISSIONS.contains(&permission.as_str()) { return Err(format!("unknown distributed PC permission: {permission}")); }
            host.permissions.insert(permission, enabled);
        }
        let now = crate::managed_hosts::now_ms_for_tools();
        host.permissions_updated_at_ms = Some(now);
        host.permissions_updated_by = Some(update.changed_by.clone());
        let response_host = host.clone();
        drop(host);
        self.managed.write(&policy)?;
        let event_id = self.managed.audit_event("distributed_pc_set_host_permissions", Some(&host_id), json!({"changed_by":update.changed_by,"reason":update.reason,"enabled":response_host.permissions.values().filter(|enabled| **enabled).count()}))?;
        Ok(json!({"status":"saved","host_id":host_id,"target_host":response_host.alias,"permissions":response_host.permissions,"audit_event_id":event_id}))
    }

    fn distributed_emergency_stop(&self, args: &Value) -> Result<Value, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Stop { enabled: bool, actor: String, local_confirmation: Option<bool>, reason: Option<String> }
        let stop: Stop = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        if stop.actor.trim().is_empty() { return Err("actor is required".into()); }
        if !stop.enabled && stop.local_confirmation != Some(true) { return Err("local_confirmation=true is required to clear emergency stop".into()); }
        let _lock = self.managed.lock()?;
        let mut policy = self.managed.read()?;
        policy.distributed_pc.emergency_stopped = stop.enabled;
        policy.distributed_pc.emergency_stopped_at_ms = Some(crate::managed_hosts::now_ms_for_tools());
        policy.distributed_pc.emergency_stopped_by = Some(stop.actor.clone());
        self.managed.write(&policy)?;
        let event_id = self.managed.audit_event(if stop.enabled {"distributed_pc_emergency_stop"} else {"distributed_pc_emergency_resume"}, None, json!({"actor":stop.actor,"reason":stop.reason,"local_only":true}))?;
        Ok(json!({"status":if stop.enabled {"emergency_stopped"} else {"running"},"product":crate::distributed_pc::PRODUCT_NAME,"emergency_stopped":stop.enabled,"audit_event_id":event_id,"recovery":"Only a local user-controlled MCP session may clear this state."}))
    }

    fn distributed_revoke_host(&self, args: &Value) -> Result<Value, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Revoke { host_id: String, revoked_by: String, reason: Option<String> }
        let revoke: Revoke = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        if revoke.revoked_by.trim().is_empty() { return Err("revoked_by is required".into()); }
        let _lock = self.managed.lock()?;
        let mut policy = self.managed.read()?;
        let host_id = crate::distributed_pc::resolve_host_id(&policy.distributed_pc, &revoke.host_id)?;
        let host = policy.distributed_pc.hosts.get_mut(&host_id).ok_or("distributed PC host is unknown")?;
        host.revoked = true;
        host.user_confirmed = false;
        host.revoked_at_ms = Some(crate::managed_hosts::now_ms_for_tools());
        host.permissions = crate::distributed_pc::default_permissions(false);
        drop(host);
        if let Some(managed) = policy.hosts.get_mut(&host_id) {
            managed.trusted = false;
            managed.state = crate::managed_hosts::ManagedState::Suspended;
            managed.updated_at_ms = crate::managed_hosts::now_ms_for_tools();
        }
        self.managed.write(&policy)?;
        let event_id = self.managed.audit_event("distributed_pc_revoke_host", Some(&host_id), json!({"revoked_by":revoke.revoked_by,"reason":revoke.reason,"sessions_should_terminate":true}))?;
        Ok(json!({"status":"revoked","host_id":host_id,"audit_event_id":event_id,"recovery":"Verify the device identity and use neardesk_pair_host to re-enroll it."}))
    }

    fn distributed_rotate_host_keys(&self, args: &Value) -> Result<Value, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Rotate { host_id: String, new_device_public_key: String, new_peer_public_key: String, certificate: Option<String>, rotated_by: String, grace_period_ms: Option<u64> }
        let rotate: Rotate = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        validate_distributed_material(&rotate.host_id, &rotate.new_device_public_key, "new_device_public_key")?;
        validate_distributed_material(&rotate.host_id, &rotate.new_peer_public_key, "new_peer_public_key")?;
        if rotate.rotated_by.trim().is_empty() { return Err("rotated_by is required".into()); }
        if let Some(certificate) = &rotate.certificate { validate_distributed_material(&rotate.host_id, certificate, "certificate")?; }
        let grace = rotate.grace_period_ms.unwrap_or(24 * 60 * 60 * 1000);
        if grace > 30 * 24 * 60 * 60 * 1000 { return Err("grace_period_ms cannot exceed 30 days".into()); }
        let _lock = self.managed.lock()?;
        let mut policy = self.managed.read()?;
        let host_id = crate::distributed_pc::resolve_host_id(&policy.distributed_pc, &rotate.host_id)?;
        let now = crate::managed_hosts::now_ms_for_tools();
        let host = policy.distributed_pc.hosts.get_mut(&host_id).ok_or("distributed PC host is unknown")?;
        host.previous_device_public_key = Some(host.device_public_key.clone());
        host.previous_peer_public_key = Some(host.peer_public_key.clone());
        host.previous_key_valid_until_ms = Some(now.saturating_add(grace));
        host.device_public_key = rotate.new_device_public_key;
        host.peer_public_key = rotate.new_peer_public_key;
        if let Some(certificate) = rotate.certificate { host.certificate = certificate; }
        host.last_key_rotation_at_ms = Some(now);
        host.mutually_authenticated = false;
        host.user_confirmed = false;
        host.permissions = crate::distributed_pc::default_permissions(false);
        host.permissions_updated_at_ms = Some(now);
        host.permissions_updated_by = Some(rotate.rotated_by.clone());
        drop(host);
        if let Some(managed) = policy.hosts.get_mut(&host_id) {
            managed.trusted = false;
            managed.state = crate::managed_hosts::ManagedState::Paired;
            managed.updated_at_ms = now;
        }
        self.managed.write(&policy)?;
        let event_id = self.managed.audit_event("distributed_pc_rotate_host_keys", Some(&host_id), json!({"rotated_by":rotate.rotated_by,"old_key_grace_period_ms":grace,"reconfirmation_required":true}))?;
        Ok(json!({"status":"key_rotation_pending_confirmation","host_id":host_id,"old_key_valid_until_ms":now.saturating_add(grace),"audit_event_id":event_id,"recovery":"Complete mutual authentication and local confirmation before using the new identity."}))
    }

    fn distributed_host_routes(&self, args: &Value) -> Result<Value, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Query { host_id: String }
        let query: Query = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        let policy = self.managed.read()?;
        let host_id = crate::distributed_pc::resolve_host_id(&policy.distributed_pc, &query.host_id)?;
        let result = self.distributed_route_report(&policy, &host_id)?;
        let event_id = self.managed.audit_event("distributed_pc_host_routes", Some(&host_id), json!({"selected":result["selected_path"]}))?;
        Ok(json!({"host_id":host_id,"route":result,"audit_event_id":event_id}))
    }

    fn distributed_pc_context(&self, args: &Value) -> Result<Value, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Query { host_id: Option<String>, permission: Option<String> }
        let query: Query = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        let policy = self.managed.read()?;
        let target = query.host_id.as_deref().map(|host_id| crate::distributed_pc::resolve_host_id(&policy.distributed_pc, host_id)).transpose()?;
        let route = target.as_deref().map(|host_id| self.distributed_route_report(&policy, host_id)).transpose()?;
        let permission_check = match (target.as_deref(), query.permission.as_deref()) {
            (Some(host_id), Some(permission)) => Some(crate::distributed_pc::permission_check(&policy.distributed_pc, host_id, permission)),
            _ => None,
        };
        let target_host = target.as_deref().and_then(|host_id| policy.distributed_pc.hosts.get(host_id)).map(|host| json!({"host_id":host.host_id,"alias":host.alias,"mutually_authenticated":host.mutually_authenticated,"user_confirmed":host.user_confirmed,"revoked":host.revoked,"permissions":host.permissions}));
        let event_id = self.managed.audit_event("distributed_pc_context", target.as_deref(), json!({"permission":query.permission}))?;
        Ok(json!({
            "product":crate::distributed_pc::PRODUCT_NAME,
            "control_center_id":policy.distributed_pc.control_center_id,
            "trust_group_id":policy.distributed_pc.trust_group_id,
            "emergency_stopped":policy.distributed_pc.emergency_stopped,
            "target_host":target_host,
            "current_working_directory":self.root,
            "route":route,
            "permission_check":permission_check,
            "audit_event_id":event_id,
        }))
    }

    fn distributed_route_report(&self, policy: &crate::managed_hosts::ManagedPolicy, host_id: &str) -> Result<Value, String> {
        let trust = policy.distributed_pc.hosts.get(host_id).ok_or("distributed PC host is unknown")?;
        let managed = policy.hosts.get(host_id);
        let mut candidates = Vec::new();
        if let Some(address) = managed.and_then(|host| host.profile.ssh.lan_address.as_deref()) {
            candidates.push(json!({"path":"lan_direct","configured":true,"address":address,"status":"candidate"}));
        } else {
            candidates.push(json!({"path":"lan_direct","configured":false,"status":"unavailable","reason":"no LAN address configured"}));
        }
        if let Some(address) = managed.and_then(|host| host.profile.ssh.tailnet_address.as_deref()) {
            candidates.push(json!({"path":"overlay_direct","configured":true,"address":address,"status":"candidate"}));
        } else {
            candidates.push(json!({"path":"overlay_direct","configured":false,"status":"unavailable","reason":"no overlay address configured"}));
        }
        if let Some(peer) = managed.map(|host| host.peer.as_str()).filter(|peer| !peer.is_empty()) {
            candidates.push(json!({"path":"neardesk_proxy","configured":true,"peer":peer,"status":"candidate"}));
        } else {
            candidates.push(json!({"path":"neardesk_proxy","configured":false,"status":"unavailable","reason":"no paired NearDesk peer"}));
        }
        candidates.push(json!({"path":"proxy_jump","configured":false,"status":"not_configured","reason":"no user-supplied ProxyJump or ProxyCommand"}));
        candidates.push(json!({"path":"relay","configured":false,"status":"disabled","reason":"no separate relay service is configured"}));
        let preferred = trust.selected_route.as_deref().unwrap_or("automatic");
        let selected = if preferred != "automatic" && candidates.iter().any(|candidate| candidate["path"].as_str() == Some(preferred) && candidate["configured"] == true) {
            Some(preferred.to_owned())
        } else {
            candidates.iter().find(|candidate| candidate["configured"] == true).and_then(|candidate| candidate["path"].as_str()).map(str::to_owned)
        };
        Ok(json!({"selection":"configured_route_plan","preferred":preferred,"selected_path":selected,"active_path":trust.last_path,"candidates":candidates,"delivery_confirmation":"not_probed"}))
    }

    fn managed_hosts(&self, args: &Value) -> Result<Value, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Query {
            #[serde(default)]
            include_live: bool,
            #[serde(default = "state_timeout")]
            timeout_ms: u64,
        }
        let query: Query = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        if !(100..=60_000).contains(&query.timeout_ms) { return Err("timeout_ms must be between 100 and 60000".into()); }
        let policy = self.managed.read()?;
        let mut rows = Vec::with_capacity(policy.hosts.len());
        for host in policy.hosts.values() {
            let mut row = serde_json::to_value(host).map_err(|e| e.to_string())?;
            row["configured"] = json!(true);
            if query.include_live {
                row["live"] = if policy.distributed_pc.emergency_stopped {
                    json!({"status":"emergency_stopped","code":"emergency_stopped","recovery":"Clear the local emergency stop before probing a remote host."})
                } else {
                    match self.development("managed_probe", &json!({"peer":host.peer,"timeout_ms":query.timeout_ms})) {
                        Ok(value) => value,
                        Err(error) => json!({"status":"unavailable","error":error}),
                    }
                };
            }
            rows.push(row);
        }
        Ok(json!({"schema_version":1,"product":crate::distributed_pc::PRODUCT_NAME,"control_center":policy.control_center,"distributed_pc":policy.distributed_pc,"hosts":rows,"retry":policy.retry,"paths":self.managed.paths()}))
    }

    fn managed_set_policy(&self, args: &Value) -> Result<Value, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Update { patch: Value, reason: Option<String> }
        let update: Update = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        let _lock = self.managed.lock()?;
        let mut policy = self.managed.read()?;
        let patch = update.patch.as_object().ok_or("patch must be an object")?;
        if let Some(value) = patch.get("control_center") {
            policy.control_center = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
        }
        if let Some(value) = patch.get("retry") {
            policy.retry = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
        }
        if let Some(value) = patch.get("distributed_pc") {
            policy.distributed_pc = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
        }
        if let Some(hosts) = patch.get("hosts").and_then(Value::as_object) {
            for (host_id, value) in hosts {
                let object = value.as_object().ok_or("each hosts patch must be an object")?;
                let mut current = policy.hosts.get(host_id).cloned().unwrap_or_else(|| crate::managed_hosts::HostRecord {
                    host_id: host_id.clone(), state: crate::managed_hosts::ManagedState::Discovered, ..Default::default()
                });
                let mut merged = serde_json::to_value(&current).map_err(|e| e.to_string())?;
                let merged_object = merged.as_object_mut().ok_or("host record serialization failed")?;
                for (key, value) in object { merged_object.insert(key.clone(), value.clone()); }
                current = serde_json::from_value(merged).map_err(|e| e.to_string())?;
                current.host_id = host_id.clone();
                if current.trusted && matches!(current.state, crate::managed_hosts::ManagedState::Discovered | crate::managed_hosts::ManagedState::Paired) {
                    current.state = crate::managed_hosts::ManagedState::Trusted;
                }
                if !current.trusted { current.state = crate::managed_hosts::ManagedState::Suspended; }
                current.updated_at_ms = crate::managed_hosts::now_ms_for_tools();
                policy.hosts.insert(host_id.clone(), current);
            }
        }
        self.managed.write(&policy)?;
        self.managed.audit("set_policy", None, json!({"reason":update.reason,"patch":update.patch}))?;
        Ok(json!({"status":"saved","policy":policy,"paths":self.managed.paths()}))
    }

    fn managed_action(&self, name: &str, args: &Value) -> Result<Value, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Action {
            host_id: String,
            #[serde(default = "default_managed_dry_run")]
            dry_run: bool,
            #[serde(default)]
            allowed_operations: Vec<String>,
            request_id: Option<String>,
            #[serde(default = "transfer_timeout")]
            timeout_ms: u64,
            new_public_key: Option<String>,
            remove_old: Option<bool>,
        }
        let action: Action = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        if action.host_id.is_empty() || action.host_id.len() > 128 { return Err("host_id is invalid".into()); }
        if !(100..=600_000).contains(&action.timeout_ms) { return Err("timeout_ms must be between 100 and 600000".into()); }
        let _lock = self.managed.lock()?;
        let mut policy = self.managed.read()?;
        if policy.distributed_pc.emergency_stopped {
            return Err("emergency_stopped: local emergency stop blocks Managed Host operations; clear it locally before retrying".into());
        }
        let host = policy.hosts.get(&action.host_id).cloned().ok_or("managed host is not registered")?;
        if !host.trusted { return Err("managed host is not explicitly trusted".into()); }
        if matches!(host.state, crate::managed_hosts::ManagedState::Suspended) { return Err("managed host is suspended".into()); }
        let required_permission = match name {
            "neardesk_bootstrap_host" | "neardesk_rollback_host" => "agent_system",
            "neardesk_verify_host" => "agent_command",
            "neardesk_rotate_keys" => "agent_ssh_config",
            _ => return Err("unknown managed host action".into()),
        };
        let distributed_permission_check = if policy.distributed_pc.hosts.contains_key(&action.host_id) {
            Some(crate::distributed_pc::ensure_permission(&policy.distributed_pc, &action.host_id, required_permission)?)
        } else {
            None
        };
        if name == "neardesk_rollback_host" && action.request_id.is_none() {
            return Err("request_id is required for rollback".into());
        }
        let request_id = action.request_id.clone().unwrap_or_else(|| format!("managed-{}-{}", action.host_id, crate::managed_hosts::now_ms_for_tools()));
        let dry_run = name == "neardesk_bootstrap_host" && action.dry_run;
        let mut remote = json!({
            "request_id":request_id,
            "host_id":action.host_id,
            "bootstrap_version":host.profile.bootstrap_version,
            "profile":crate::managed_hosts::remote_profile(&host.profile),
            "dry_run":dry_run,
            "allowed_operations":action.allowed_operations,
            "timeout_ms":action.timeout_ms,
            "distributed_pc_permission":required_permission,
            "distributed_pc_permission_check":distributed_permission_check,
        });
        let operation = match name {
            "neardesk_bootstrap_host" => "managed_bootstrap",
            "neardesk_verify_host" => "managed_verify",
            "neardesk_rollback_host" => "managed_rollback",
            "neardesk_rotate_keys" => {
                let new_key = action.new_public_key.ok_or("new_public_key is required")?;
                remote["new_public_key"] = json!(new_key);
                remote["remove_old"] = json!(action.remove_old.unwrap_or(false));
                "managed_rotate_keys"
            }
            _ => return Err("unknown managed host action".into()),
        };
        if name == "neardesk_bootstrap_host" && !dry_run {
            self.managed.set_state(&mut policy, &action.host_id, crate::managed_hosts::ManagedState::Bootstrapping, None, None)?;
            self.managed.write(&policy)?;
        }
        remote["peer"] = json!(host.peer);
        remote["timeout_ms"] = json!(action.timeout_ms);
        let mut result = match self.development(operation, &remote) {
            Ok(result) => result,
            Err(error) => {
                if name == "neardesk_bootstrap_host" && !dry_run {
                    let _ = self.managed.set_state(&mut policy, &action.host_id, crate::managed_hosts::ManagedState::Failed, None, Some(error.clone()));
                    let _ = self.managed.write(&policy);
                }
                return Err(error);
            }
        };
        let status = result["status"].as_str().unwrap_or("unknown").to_owned();
        if name == "neardesk_bootstrap_host" && !dry_run {
            let state = if status == "healthy" { crate::managed_hosts::ManagedState::Healthy } else { crate::managed_hosts::ManagedState::Failed };
            let error = (status != "healthy").then_some(status.to_owned());
            self.managed.set_state(&mut policy, &action.host_id, state, Some(result.clone()), error)?;
            self.managed.write(&policy)?;
            if status == "healthy" {
                if let Ok(aliases) = self.managed.ensure_ssh_aliases(&policy) { result["ssh_aliases"] = aliases; }
            }
        } else if name == "neardesk_verify_host" {
            let state = if status == "healthy" { crate::managed_hosts::ManagedState::Healthy } else { crate::managed_hosts::ManagedState::Drifted };
            let error = (status != "healthy").then_some(status.to_owned());
            self.managed.set_state(&mut policy, &action.host_id, state, Some(result.clone()), error)?;
            self.managed.write(&policy)?;
        } else if name == "neardesk_rollback_host" {
            self.managed.set_state(&mut policy, &action.host_id, crate::managed_hosts::ManagedState::Managed, Some(result.clone()), None)?;
            self.managed.write(&policy)?;
            if let Ok(aliases) = self.managed.remove_ssh_aliases() { result["ssh_aliases"] = aliases; }
        } else if name == "neardesk_rotate_keys" && status == "healthy" {
            if let Some(new_key) = remote["new_public_key"].as_str() {
                if let Some(host) = policy.hosts.get_mut(&action.host_id) { host.profile.ssh.public_key = new_key.to_owned(); host.updated_at_ms = crate::managed_hosts::now_ms_for_tools(); }
                self.managed.write(&policy)?;
            }
        }
        self.managed.audit(name, Some(&action.host_id), json!({"request_id":request_id,"status":status,"result":result}))?;
        Ok(result)
    }

    fn hosts(&self) -> crate::endpoints::Hosts<'_> {
        crate::endpoints::Hosts::new(&self.peers, self.local.as_ref())
    }

    fn download(&self, args: Download) -> Result<Value, String> {
        if !(100..=600_000).contains(&args.timeout_ms) || args.max_bytes == 0 {
            return Err("timeout_ms must be 100..600000 and max_bytes must be positive".into());
        }
        let peer = self.peers.get(&args.peer).ok_or("unknown peer")?;
        let source = format!("{}:{}", hex::encode(peer.key), args.path);
        let landing = Landing::open(&self.root, &args.destination, &source)?;
        peer.download(
            &args.path,
            landing,
            args.max_bytes,
            Duration::from_millis(args.timeout_ms),
        )
    }

    fn collect(&self, args: Collect) -> Result<Value, String> {
        let peer = self.peers.get(&args.peer).ok_or("unknown peer")?;
        let collection = self
            .collections
            .get(&args.collection)
            .ok_or("unknown collection profile")?;
        // Validate and reserve the local destination before invoking the remote command.
        let source = format!("{}:{}", hex::encode(peer.key), collection.result_path);
        let landing = Landing::open(&self.root, &args.destination, &source)?;
        if landing.offset != 0 {
            return Err("partial collection exists: use fleet_download_file to resume without rerunning collection".into());
        }
        if !(100..=600_000).contains(&args.timeout_ms) || args.max_bytes == 0 {
            return Err("invalid transfer timeout or size limit".into());
        }
        let result = peer
            .call(
                &Request::new(
                    "term",
                    "exec",
                    json!({"program":collection.program,
            "args":collection.args, "cwd":collection.cwd, "timeout_ms":collection.timeout_ms}),
                ),
                Duration::from_millis(collection.timeout_ms + 10_000),
            )
            .map_err(|e| e.to_string())?;
        if !result.ok {
            return Err(format!("collection was refused: {:?}", result.error));
        }
        let command = result.data.unwrap_or(Value::Null);
        if command["timed_out"] != false || command["exit_code"] != 0 {
            return Err(format!(
                "collection command failed; no old artifact downloaded: {command}"
            ));
        }
        let mut delivered = peer.download(
            &collection.result_path,
            landing,
            args.max_bytes,
            Duration::from_millis(args.timeout_ms),
        )?;
        delivered["collection"] = json!(args.collection);
        delivered["peer"] = json!(args.peer);
        delivered["command"] = command;
        Ok(delivered)
    }

    /// Copies one release to every named peer and reports one row per peer.
    ///
    /// The matrix is returned whole: an unreachable peer is a row with arrived=false, not a tool
    /// error that hides whether the other peers received the release.
    fn push(&self, args: PushRelease) -> Result<Value, String> {
        if args.peers.is_empty()
            || args.peers.len() > MAX_PEERS
            || args.peers.iter().any(String::is_empty)
        {
            return Err(format!(
                "peers must contain 1..{MAX_PEERS} explicit device names"
            ));
        }
        if !(100..=600_000).contains(&args.timeout_ms) {
            return Err("timeout_ms must be between 100 and 600000".into());
        }
        let (release, files) =
            transfer::release_files(&args.release).map_err(|error| format!("release: {error}"))?;
        let bytes: u64 = files.iter().map(|file| file.size).sum();
        let mut requested: Vec<&String> = Vec::new();
        let mut outcomes = Vec::new();
        let mut succeeded = 0usize;
        for peer in &args.peers {
            if requested.contains(&peer) {
                continue;
            }
            requested.push(peer);
            let row = match self.peers.get(peer) {
                None => json!({"peer": peer, "arrived": false, "files": 0, "bytes": 0,
                    "error": "not_registered"}),
                Some(remote) => {
                    match remote.upload(&release, &files, Duration::from_millis(args.timeout_ms)) {
                        Ok(receipt) => {
                            succeeded += 1;
                            let mut row = receipt;
                            row["peer"] = json!(peer);
                            row
                        }
                        Err(error) => json!({"peer": peer, "arrived": false, "files": 0,
                            "bytes": 0, "error": error}),
                    }
                }
            };
            outcomes.push(row);
        }
        let failed = outcomes.len() - succeeded;
        let total = outcomes.len();
        let audited_args = json!({
            "peers": &args.peers,
            "release": &release,
            "timeout_ms": args.timeout_ms,
        });
        let release_identity = json!({"name": &release});
        let mut result = json!({
            "release": release,
            "source": args.release.display().to_string(),
            "files": files.len(),
            "bytes": bytes,
            "outcomes": outcomes,
            "succeeded": succeeded,
            "failed": failed,
        });
        let outcome = if failed == 0 {
            json!({"ok": true})
        } else {
            json!({"ok": false, "error": format!("{failed} of {total} peers did not receive the release")})
        };
        let peers_outcomes = result["outcomes"].clone();
        if let Some(audit_error) = self.audit(
            "push",
            audited_args,
            outcome,
            release_identity,
            Some(peers_outcomes),
        ) {
            result["audit_error"] = json!(audit_error);
        }
        Ok(result)
    }

    /// Reads each named peer's update state and reports one row per peer.
    ///
    /// This is a read-only matrix: a peer that is down, refuses the request, or has no update
    /// store is a row, not a tool error that would hide the other peers.
    fn update_state(&self, args: UpdateStateQuery) -> Result<Value, String> {
        if args.peers.is_empty()
            || args.peers.len() > MAX_PEERS
            || args.peers.iter().any(String::is_empty)
        {
            return Err(format!(
                "peers must contain 1..{MAX_PEERS} explicit device names"
            ));
        }
        if !(100..=600_000).contains(&args.timeout_ms) {
            return Err("timeout_ms must be between 100 and 600000".into());
        }
        let timeout = Duration::from_millis(args.timeout_ms);
        let mut requested: Vec<&String> = Vec::new();
        let mut outcomes = Vec::new();
        let mut succeeded = 0usize;
        for peer in &args.peers {
            if requested.contains(&peer) {
                continue;
            }
            requested.push(peer);
            let row = match self.peers.get(peer) {
                None => json!({"peer": peer, "status": "not_registered", "elapsed_ms": 0}),
                Some(remote) => {
                    let started = Instant::now();
                    let mut row = match remote
                        .call(&Request::new("update", "state", Value::Null), timeout)
                    {
                        Ok(response) if response.ok => {
                            succeeded += 1;
                            json!({"peer": peer, "status": "ok",
                                "state": response.data.unwrap_or(Value::Null)})
                        }
                        Ok(response) => json!({"peer": peer, "status": "remote_error",
                            "error": response.error.map(|error| json!({
                                "code": error.code, "message": error.message,
                            })).unwrap_or_else(|| json!({
                                "code": "internal",
                                "message": "the peer reported failure without a code",
                            }))}),
                        Err(CallError::Timeout) => json!({"peer": peer, "status": "timeout"}),
                        Err(CallError::Link(detail)) => {
                            json!({"peer": peer, "status": "unreachable", "detail": detail})
                        }
                        Err(CallError::Protocol(detail)) => json!({"peer": peer,
                            "status": "unreachable", "detail": format!("protocol: {detail}")}),
                    };
                    row["elapsed_ms"] = json!(started.elapsed().as_millis() as u64);
                    row
                }
            };
            outcomes.push(row);
        }
        let failed = outcomes.len() - succeeded;
        Ok(json!({"outcomes": outcomes, "succeeded": succeeded, "failed": failed}))
    }

    /// Deploys one release with the fleet's canary/wave policy and returns its report verbatim.
    ///
    /// Only parameter and local release-directory errors are tool errors. A machine that cannot
    /// take the release or does not run it afterwards is a report row, so one bad gate cannot hide
    /// whether the other machines were reached (they are recorded as not attempted).
    fn rollout(&self, request: RolloutRequest) -> Result<Value, String> {
        if request.peers.is_empty()
            || request.peers.len() > MAX_PEERS
            || request.peers.iter().any(String::is_empty)
        {
            return Err(format!(
                "peers must contain 1..{MAX_PEERS} explicit device names"
            ));
        }
        if !(100..=600_000).contains(&request.timeout_ms) {
            return Err("timeout_ms must be between 100 and 600000".into());
        }
        let plan = rollout::plan(
            request.peers.clone(),
            request.canary.clone(),
            request.waves.clone(),
        )?;
        let (release, files) = transfer::release_files(&request.release)
            .map_err(|error| format!("release: {error}"))?;
        let (version, sequence, digest) = rollout::release_identity(&request.release)?;
        let deployer = Arc::new(FleetDeployer::new(
            self.peers.clone(),
            release.clone(),
            files,
            version.clone(),
            sequence,
            digest,
            Duration::from_millis(request.timeout_ms),
        ));
        let report = rollout::run(&plan, deployer, rollout::ROLLOUT_CONCURRENCY);
        let mut result = report.to_json();
        let audited_args = json!({
            "peers": &request.peers,
            "release": &release,
            "canary": &plan.canary,
            "waves": &plan.waves,
            "timeout_ms": request.timeout_ms,
        });
        let outcome = match report.stopped_at {
            None => json!({"ok": true}),
            Some(stage) => json!({
                "ok": false,
                "error": format!(
                    "rollout stopped at {}: {} of {} attempted peer(s) failed",
                    stage.label(),
                    report.failed().len(),
                    report.attempts().len(),
                ),
            }),
        };
        let peers_outcomes: Vec<Value> = report
            .attempts()
            .iter()
            .map(|attempt| attempt.to_json())
            .collect();
        let release_identity = json!({
            "name": &release,
            "version": &version,
            "sequence": sequence,
        });
        if let Some(audit_error) = self.audit(
            "rollout",
            audited_args,
            outcome,
            release_identity,
            Some(json!(peers_outcomes)),
        ) {
            result["audit_error"] = json!(audit_error);
        }
        Ok(result)
    }

    fn release_tools(&self) -> Result<&ReleaseRuntime, String> {
        self.release.as_ref().ok_or_else(|| {
            "not_configured: release tooling is not configured in this controller".to_owned()
        })
    }

    /// Appends one audit line. `None` means the action is not audited because the controller has
    /// no release tooling at all; a failed append is returned so the caller can surface it.
    fn audit(
        &self,
        action: &str,
        audited_args: Value,
        outcome: Value,
        release_identity: Value,
        peers_outcomes: Option<Value>,
    ) -> Option<String> {
        let tools = self.release.as_ref()?;
        let record = release::audit_record(
            &self.session,
            action,
            audited_args,
            outcome,
            release_identity,
            peers_outcomes,
        );
        release::append_audit(&tools.audit_file, &record).err()
    }

    fn release_sign(&self, request: SignRequest) -> Result<Value, String> {
        request.validate()?;
        let tools = self.release_tools()?;
        let Some(program) = tools.publish_program.as_deref() else {
            return Err("not_configured: release.publish_program is not configured".into());
        };
        let timeout = release::timeout(request.timeout_ms)?;
        let argv = release::sign_argv(tools, &request);
        let audited_args = release::sign_audit_args(tools, &request);
        let release_identity = release::sign_release(&request);
        match release::run_json_program(program, &argv, timeout) {
            Ok(mut output) => {
                let audit_error = self.audit(
                    "sign",
                    audited_args,
                    json!({"ok": true}),
                    release::with_digest(release_identity, &output),
                    None,
                );
                if let Some(audit_error) = audit_error {
                    output["audit_error"] = json!(audit_error);
                }
                Ok(output)
            }
            Err(error) => {
                let audit_error = self.audit(
                    "sign",
                    audited_args,
                    json!({"ok": false, "error": &error}),
                    release_identity,
                    None,
                );
                Err(release::with_audit_error(error, audit_error))
            }
        }
    }

    fn release_build(&self, request: BuildRequest) -> Result<Value, String> {
        let tools = self.release_tools()?;
        let Some(program) = tools.build_program.as_deref() else {
            return Err("not_configured: release.build_program is not configured".into());
        };
        let timeout = release::timeout(request.timeout_ms)?;
        let argv = release::build_argv(tools);
        let audited_args = release::build_audit_args(tools, request.timeout_ms);
        match release::run_json_program(program, &argv, timeout) {
            Ok(mut output) => {
                let audit_error = self.audit(
                    "build",
                    audited_args,
                    json!({"ok": true}),
                    release::with_digest(json!({}), &output),
                    None,
                );
                if let Some(audit_error) = audit_error {
                    output["audit_error"] = json!(audit_error);
                }
                Ok(output)
            }
            Err(error) => {
                let audit_error = self.audit(
                    "build",
                    audited_args,
                    json!({"ok": false, "error": &error}),
                    json!({}),
                    None,
                );
                Err(release::with_audit_error(error, audit_error))
            }
        }
    }

    fn release_status(&self, request: StatusRequest) -> Result<Value, String> {
        let tools = self.release_tools()?;
        release::status(&tools.audit_file, &request)
    }
}

fn validate_distributed_material(host_id: &str, value: &str, name: &str) -> Result<(), String> {
    if host_id.is_empty() || host_id.len() > 128 || !host_id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_..".contains(&b)) {
        return Err("host_id must contain 1..128 simple characters".into());
    }
    if value.is_empty() || value.len() > 4096 || value.contains(['\r', '\n']) {
        return Err(format!("{name} is empty, too long or contains a line break"));
    }
    Ok(())
}

fn validate_distributed_alias(alias: &str) -> Result<(), String> {
    if alias.is_empty() || alias.len() > 128 || alias.contains(['\r', '\n']) {
        return Err("host alias must contain 1..128 characters without line breaks".into());
    }
    Ok(())
}

impl AgentTools for FileTools {
    fn definitions(&self) -> Vec<Value> {
        let properties = json!({"peer":{"type":"string"}, "path":{"type":"string"},
            "destination":{"type":"string","description":"Absolute desktop path under configured download_root; never overwrites an existing file."},
            "timeout_ms":{"type":"integer","minimum":100,"maximum":600000},
            "max_bytes":{"type":"integer","minimum":1}});
        let mut collection = properties.clone();
        if let Some(map) = collection.as_object_mut() {
            map.remove("path");
            map.insert(
                "collection".into(),
                json!({"type":"string","enum":self.collections.keys().collect::<Vec<_>>() }),
            );
        }
        let push = json!({
            "peers":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":MAX_PEERS},
            "release":{"type":"string","description":"Absolute path of a local signed release directory; manifest.json and objects/<sha256> are copied byte for byte."},
            "timeout_ms":{"type":"integer","minimum":100,"maximum":600000},
        });
        let update_state = json!({
            "peers":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":MAX_PEERS},
            "timeout_ms":{"type":"integer","minimum":100,"maximum":600000,"default":30000},
        });
        let rollout = json!({
            "peers":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":MAX_PEERS},
            "release":{"type":"string","description":"Absolute path of a local signed release directory; manifest.json and objects/<sha256> are pushed byte for byte."},
            "canary":{"type":"string","description":"Peer that goes first; defaults to the first entry of peers."},
            "waves":{"type":"array","items":{"type":"array","items":{"type":"string"}},"description":"Groups after the canary, in order. Defaults to one wave with every remaining peer; explicit waves must cover each remaining peer exactly once."},
            "timeout_ms":{"type":"integer","minimum":100,"maximum":600000,"default":300000,"description":"Per-peer budget for the push and the wait for that machine to report running the release."},
        });
        let sign = json!({
            "source":{"type":"string","description":"Local path handed to the publisher unchanged."},
            "version":{"type":"string"},
            "sequence":{"type":"integer","minimum":1},
            "kind":{"type":"string","enum":["host","strategy","wasm-plugin"]},
            "timeout_ms":{"type":"integer","minimum":100,"maximum":600000,"default":600000},
        });
        let build = json!({
            "timeout_ms":{"type":"integer","minimum":100,"maximum":600000,"default":600000},
        });
        let status = json!({
            "limit":{"type":"integer","minimum":1,"maximum":200,"default":20},
        });
        let mut definitions = vec![
            json!({"name":"fleet_upload_file","description":"Upload to the peer's granted upload_roots with a durable operation_id. Supply a stable ID before dispatch; repeat queries the original receipt without resending. Inspect state and verified. A definite rejection returns an MCP error with a failed receipt and operation_id. Only completed confirms the destination, bytes and SHA-256. A lost final reply is completion_unknown, never success. Query fleet_operation_status after reconnecting. Uploading never executes or flashes the file.",
                "inputSchema":{"type":"object","properties":{"peer":{"type":"string"},"source":{"type":"string"},"destination":{"type":"string"},"operation_id":{"type":"string","description":"Caller-selected durable ID; reused IDs never replay the upload."},"timeout_ms":{"type":"integer","minimum":100,"maximum":600000}},"required":["peer","source","destination"],"additionalProperties":false}}),
            json!({"name":"fleet_workflows","description":"List this controller's host-configured board or optional AI workflows and writable artifact directories. Ordinary remote exec and log collection do not require remote AI.",
                "inputSchema":{"type":"object","properties":{"peer":{"type":"string"},"timeout_ms":{"type":"integer","minimum":100,"maximum":60000}},"required":["peer"],"additionalProperties":false}}),
            json!({"name":"fleet_submit_task","description":"Start one host-authorized workflow, which may access a board or delegate to an optional remote AI worker. Returns a durable task ID immediately. Repeating the same request_id and inputs returns the existing task without executing again, including after a disconnect. Mutating workflows require expected readback values keyed by JSON pointer; only a matching separate verify command sets verified=true. Inspect fleet_task_status until completed, verification_failed or completion_unknown; never infer success from accepted.",
                "inputSchema":{"type":"object","properties":{"peer":{"type":"string"},"request_id":{"type":"string"},"workflow":{"type":"string"},"inputs":{"type":"object"},"expected":{"type":"object","description":"JSON pointer to expected value, e.g. /firmware_sha256 or /parameters/gain."},"timeout_ms":{"type":"integer","minimum":100,"maximum":60000}},"required":["peer","request_id","workflow"],"additionalProperties":false}}),
            json!({"name":"fleet_task_status","description":"Read a durable remote task's state, output and independent readback. verified=true requires exact expected values. A task interrupted by executor restart is completion_unknown and is never automatically rerun.",
                "inputSchema":{"type":"object","properties":{"peer":{"type":"string"},"request_id":{"type":"string"},"timeout_ms":{"type":"integer","minimum":100,"maximum":60000}},"required":["peer","request_id"],"additionalProperties":false}}),
            json!({"name":"fleet_download_file","description":"Download a complete binary file/log archive over the authenticated direct stream. Verify SHA-256 and size; interrupted downloads resume from the same destination. Returns the local path for analysis, not file bytes.",
                "inputSchema":{"type":"object","properties":properties,"required":["peer","path","destination"],"additionalProperties":false}}),
            json!({"name":"fleet_collect_logs","description":"Run one explicitly configured collection command on the laptop, then download and verify its resulting log/archive. If interrupted after collection, resume with fleet_download_file instead of rerunning the command.",
                "inputSchema":{"type":"object","properties":collection,"required":["peer","collection","destination"],"additionalProperties":false}}),
            json!({"name":"fleet_push_release","description":"Copy a locally signed release directory (manifest.json + objects/<sha256>) into the updates-incoming inbox of each selected peer over the authenticated direct stream. The receiver verifies every file's SHA-256, refuses a release that is already there, and renames the release into place only after every file arrived. This tool neither signs nor verifies: trust comes from the publisher signature the receiver checks, not from the transfer channel. Returns one row per peer; inspect arrived on each row instead of assuming the whole call succeeded. When release tooling is configured, every push is also appended to the local release audit log with the peer matrix; an append failure is reported as audit_error and does not change the push result.",
                "inputSchema":{"type":"object","properties":push,"required":["peers","release"],"additionalProperties":false}}),
            json!({"name":"fleet_update_state","description":"Read each selected peer's local update state: whether its update store is present, the active and staged release identity (sequence/digest, plus version when the stored signed manifest can be read), the runtime receipts that name a running release, and the directories waiting in updates-incoming or retired into accepted/rejected. The client supplies its update directory; a standalone host uses the directory next to its identity. live/fresh fields distinguish current process receipts from historical files; a missing store is not_configured and an unreadable file is unknown/null, never a guess. Every peer is a row, including an unknown name; this tool installs and changes nothing.",
                "inputSchema":{"type":"object","properties":update_state,"required":["peers"],"additionalProperties":false}}),
            json!({"name":"fleet_rollout","description":"Deploy one local signed release directory with the fleet's staged policy: the canary peer first, then waves in order, stopping at the first machine that does not end up running the release. deploy is the same push into updates-incoming as fleet_push_release; verify asks the machine for its update state and waits within the per-peer budget for a fresh receipt from a live process naming the exact version, sequence and digest, because the client switches over asynchronously. Installed-but-not-running is a failure, never a success. Returns the orchestration report JSON directly: completed, stopped_at, attempted/succeeded/failed, not_attempted, and one stage row per group with each peer's installed and running versions or error. Peer failures stay in the report; only argument or local release-directory errors fail the tool. When release tooling is configured, the whole action is appended to the local release audit log (action=rollout) with every peer row.",
                "inputSchema":{"type":"object","properties":rollout,"required":["peers","release"],"additionalProperties":false}}),
            json!({"name":"fleet_release_sign","description":"Sign and publish one release component by running the configured local publisher with an argument vector; the agent never reads key material and never builds a shell command line. For kind=host the publisher itself runs the host boundary gate before signing: this tool neither performs nor skips that gate. The publisher's stdout must be exactly one JSON object, which becomes the tool result; a publisher refusal is an error with its stderr tail. A timeout means completion is unknown, so inspect the publication root before retrying. Reports not_configured without release.publish_program.",
                "inputSchema":{"type":"object","properties":sign,"required":["source","version","sequence","kind"],"additionalProperties":false}}),
            json!({"name":"fleet_release_build","description":"Build a release with the configured local build program and return its JSON result. timeout_ms is capped at 600000 because that is the MCP call limit, while a full host build normally takes longer: a timeout is reported honestly and the processes the build started may keep running, so inspect before retrying. Reports not_configured without release.build_program.",
                "inputSchema":{"type":"object","properties":build,"required":[],"additionalProperties":false}}),
            json!({"name":"fleet_release_status","description":"Read the append-only release audit log, newest record first: session, action, sanitized arguments, outcome, release identity and, for pushes, each peer's result. History is only appended; no tool can rewrite or delete it. Reports not_configured without release tooling.",
                "inputSchema":{"type":"object","properties":status,"required":[],"additionalProperties":false}}),
            json!({"name":"neardesk_managed_hosts","description":"List the control center's AI Managed Host records. Explicit trust, management state, last bootstrap result and optional live probe are returned per host. This never changes a remote machine.",
                "inputSchema":{"type":"object","properties":{"include_live":{"type":"boolean","default":false},"timeout_ms":{"type":"integer","minimum":100,"maximum":60000,"default":30000}},"required":[],"additionalProperties":false}}),
            json!({"name":"neardesk_get_policy","description":"Read the AI Managed Host policy and the exact policy, audit and SSH configuration paths. Reading does not create or change files.",
                "inputSchema":{"type":"object","properties":{},"required":[],"additionalProperties":false}}),
            json!({"name":"neardesk_trusted_group","description":"Read the private trust group for AI时代的分布式PC, including the 7950 control center, mutual-authentication state, local confirmation and permission counts. This never changes a host.",
                "inputSchema":{"type":"object","properties":{"include_revoked":{"type":"boolean","default":false}},"required":[],"additionalProperties":false}}),
            json!({"name":"neardesk_pair_host","description":"Register one device identity in the private trust group. Pairing can remain pending until the pairing layer proves mutual authentication and the local user confirms the host. It never enables permissions by itself.",
                "inputSchema":{"type":"object","properties":{"host_id":{"type":"string"},"alias":{"type":"string"},"device_public_key":{"type":"string"},"peer_public_key":{"type":"string"},"certificate":{"type":"string"},"mutual_auth_verified":{"type":"boolean","default":false},"mutual_auth_proof":{"type":"string"},"trust_group_id":{"type":"string"}},"required":["host_id","device_public_key","peer_public_key"],"additionalProperties":false}}),
            json!({"name":"neardesk_confirm_host","description":"Confirm a mutually authenticated host on this local control center. Confirmation enables the complete default permission set and is recorded in the audit log.",
                "inputSchema":{"type":"object","properties":{"host_id":{"type":"string"},"confirmed_by":{"type":"string"},"confirm":{"type":"boolean"}},"required":["host_id","confirmed_by","confirm"],"additionalProperties":false}}),
            json!({"name":"neardesk_host_permissions","description":"Read one trusted-group host's local permission switches and optionally evaluate one permission through emergency stop, trust, confirmation and local switch checks.",
                "inputSchema":{"type":"object","properties":{"host_id":{"type":"string"},"permission":{"type":"string"}},"required":["host_id"],"additionalProperties":false}}),
            json!({"name":"neardesk_set_host_permissions","description":"Change one host's local permission switches. Presets are all, none, files, command, desktop and diagnostics. Enabling all requires confirm_all=true and every change is audited.",
                "inputSchema":{"type":"object","properties":{"host_id":{"type":"string"},"preset":{"type":"string","enum":["all","none","files","command","desktop","diagnostics"]},"permissions":{"type":"object","additionalProperties":{"type":"boolean"}},"permission":{"type":"string"},"enabled":{"type":"boolean"},"confirm_all":{"type":"boolean"},"changed_by":{"type":"string"},"reason":{"type":"string"}},"required":["host_id","changed_by"],"additionalProperties":false}}),
            json!({"name":"neardesk_emergency_stop","description":"Set or clear the local highest-priority emergency stop for AI时代的分布式PC. It blocks new remote operations immediately. Clearing requires local_confirmation=true.",
                "inputSchema":{"type":"object","properties":{"enabled":{"type":"boolean"},"actor":{"type":"string"},"local_confirmation":{"type":"boolean"},"reason":{"type":"string"}},"required":["enabled","actor"],"additionalProperties":false}}),
            json!({"name":"neardesk_revoke_host","description":"Revoke a trusted-group host, disable its permissions, suspend its Managed Host record and return the recovery path for re-enrollment.",
                "inputSchema":{"type":"object","properties":{"host_id":{"type":"string"},"revoked_by":{"type":"string"},"reason":{"type":"string"}},"required":["host_id","revoked_by"],"additionalProperties":false}}),
            json!({"name":"neardesk_rotate_host_keys","description":"Rotate a trusted-group host's device and peer keys. The old identity is retained with a bounded grace timestamp, while the new identity must complete mutual authentication and local confirmation before permissions return.",
                "inputSchema":{"type":"object","properties":{"host_id":{"type":"string"},"new_device_public_key":{"type":"string"},"new_peer_public_key":{"type":"string"},"certificate":{"type":"string"},"rotated_by":{"type":"string"},"grace_period_ms":{"type":"integer","minimum":0,"maximum":2_592_000_000_u64}},"required":["host_id","new_device_public_key","new_peer_public_key","rotated_by"],"additionalProperties":false}}),
            json!({"name":"neardesk_host_routes","description":"Report the unified route plan for a trusted-group host. It distinguishes LAN direct, overlay direct, NearDesk proxy, user ProxyJump and the intentionally unconfigured relay path. The result is a route plan until a live operation confirms delivery.",
                "inputSchema":{"type":"object","properties":{"host_id":{"type":"string"}},"required":["host_id"],"additionalProperties":false}}),
            json!({"name":"neardesk_distributed_pc_context","description":"Return the AI时代的分布式PC context for the local control center and an optional target host, including host identity, working directory, route plan, emergency stop and a requested permission check.",
                "inputSchema":{"type":"object","properties":{"host_id":{"type":"string"},"permission":{"type":"string"}},"required":[],"additionalProperties":false}}),
            json!({"name":"neardesk_set_policy","description":"Apply a small declarative patch to the NearDesk-owned AI Managed Host policy. Host trust changes are explicit and audited. This does not rewrite sshd_config, Codex config or other user files.",
                "inputSchema":{"type":"object","properties":{"patch":{"type":"object"},"reason":{"type":"string","maxLength":512}},"required":["patch"],"additionalProperties":false}}),
            json!({"name":"neardesk_bootstrap_host","description":"Bootstrap one explicitly trusted Windows Managed Host. dry_run defaults to true. Apply mode requires a non-empty allowed_operations list and a remote grant for each selected operation. The result contains permission checks, actions, backup id, verification and errors.",
                "inputSchema":{"type":"object","properties":{"host_id":{"type":"string"},"dry_run":{"type":"boolean","default":true},"allowed_operations":{"type":"array","items":{"type":"string","enum":["install_openssh","configure_sshd","authorized_keys","firewall","codex","restart_sshd"]}},"request_id":{"type":"string"},"timeout_ms":{"type":"integer","minimum":100,"maximum":600000,"default":300000}},"required":["host_id"],"additionalProperties":false}}),
            json!({"name":"neardesk_verify_host","description":"Run read-only Managed Host verification through the paired NearDesk channel and update the local state to healthy or drifted. It never repairs anything.",
                "inputSchema":{"type":"object","properties":{"host_id":{"type":"string"},"request_id":{"type":"string"},"timeout_ms":{"type":"integer","minimum":100,"maximum":600000,"default":120000}},"required":["host_id"],"additionalProperties":false}}),
            json!({"name":"neardesk_rollback_host","description":"Rollback the NearDesk backup identified by the request id on one explicitly trusted host. The remote engine refuses to overwrite files changed after bootstrap and reports rollback_conflict.",
                "inputSchema":{"type":"object","properties":{"host_id":{"type":"string"},"request_id":{"type":"string"},"timeout_ms":{"type":"integer","minimum":100,"maximum":600000,"default":120000}},"required":["host_id","request_id"],"additionalProperties":false}}),
            json!({"name":"neardesk_rotate_keys","description":"Prepare a new Ed25519 public key on one trusted host and verify it before the local policy switches to it. The old key is retained unless remove_old=true is explicitly requested.",
                "inputSchema":{"type":"object","properties":{"host_id":{"type":"string"},"new_public_key":{"type":"string"},"remove_old":{"type":"boolean","default":false},"request_id":{"type":"string"},"timeout_ms":{"type":"integer","minimum":100,"maximum":600000,"default":120000}},"required":["host_id","new_public_key"],"additionalProperties":false}}),
        ];
        definitions.extend(crate::embedded::definitions());
        definitions.push(crate::host_tools::download_definition());
        definitions.push(device_logs::definition());
        definitions.extend(view::definitions());
        definitions.extend(operations::definitions());
        definitions
    }

    fn call(&self, name: &str, args: &Value) -> Option<Result<Value, String>> {
        if let Some(op) = crate::embedded::operation(name) { return Some(self.development(op, args)); }
        match name {
            "neardesk_managed_hosts" => Some(self.managed_hosts(args)),
            "neardesk_get_policy" => Some(if args.as_object().is_some_and(|object| object.is_empty()) { self.managed_policy() } else { Err("expected an empty object".into()) }),
            "neardesk_trusted_group" => Some(self.distributed_group(args)),
            "neardesk_pair_host" => Some(self.distributed_pair_host(args)),
            "neardesk_confirm_host" => Some(self.distributed_confirm_host(args)),
            "neardesk_host_permissions" => Some(self.distributed_host_permissions(args)),
            "neardesk_set_host_permissions" => Some(self.distributed_set_host_permissions(args)),
            "neardesk_emergency_stop" => Some(self.distributed_emergency_stop(args)),
            "neardesk_revoke_host" => Some(self.distributed_revoke_host(args)),
            "neardesk_rotate_host_keys" => Some(self.distributed_rotate_host_keys(args)),
            "neardesk_host_routes" => Some(self.distributed_host_routes(args)),
            "neardesk_distributed_pc_context" => Some(self.distributed_pc_context(args)),
            "neardesk_set_policy" => Some(self.managed_set_policy(args)),
            "neardesk_bootstrap_host" | "neardesk_verify_host" | "neardesk_rollback_host" | "neardesk_rotate_keys" => Some(self.managed_action(name, args)),
            "fleet_device_logs" => Some(device_logs::collect(self, args)),
            "fleet_operation_status" => Some(operations::status(self, args)),
            "fleet_preflight" => Some(view::preflight(self, args)),
            "fleet_hosts" => Some(view::hosts(self, args)),
            "fleet_observe" => Some(view::observe(self, args)),
            "fleet_session_download" => Some(serde_json::from_value(args.clone()).map_err(|e| e.to_string()).and_then(|args|self.session_download(args))),
            "fleet_upload_file" => Some(serde_json::from_value(args.clone()).map_err(|e| e.to_string()).and_then(|args| self.upload(args))),
            "fleet_workflows" => Some(self.development("workflows", args)),
            "fleet_submit_task" => Some(self.development("submit", args)),
            "fleet_task_status" => Some(self.development("status", args)),
            "fleet_download_file" => Some(
                serde_json::from_value(args.clone())
                    .map_err(|e| e.to_string())
                    .and_then(|args| self.download(args)),
            ),
            "fleet_collect_logs" => Some(
                serde_json::from_value(args.clone())
                    .map_err(|e| e.to_string())
                    .and_then(|args| self.collect(args)),
            ),
            "fleet_push_release" => Some(
                serde_json::from_value(args.clone())
                    .map_err(|e| e.to_string())
                    .and_then(|args| self.push(args)),
            ),
            "fleet_update_state" => Some(
                serde_json::from_value(args.clone())
                    .map_err(|e| e.to_string())
                    .and_then(|args| self.update_state(args)),
            ),
            "fleet_rollout" => Some(
                serde_json::from_value(args.clone())
                    .map_err(|e| e.to_string())
                    .and_then(|args| self.rollout(args)),
            ),
            "fleet_release_sign" => Some(
                serde_json::from_value(args.clone())
                    .map_err(|e| e.to_string())
                    .and_then(|request| self.release_sign(request)),
            ),
            "fleet_release_build" => Some(
                serde_json::from_value(args.clone())
                    .map_err(|e| e.to_string())
                    .and_then(|request| self.release_build(request)),
            ),
            "fleet_release_status" => Some(
                serde_json::from_value(args.clone())
                    .map_err(|e| e.to_string())
                    .and_then(|request| self.release_status(request)),
            ),
            _ => None,
        }
    }
}

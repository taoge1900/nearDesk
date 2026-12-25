//! Per-contact limits supplement password/confirmation and the machine-wide permissions.
//! A signed login challenge binds a rule to the device key, not its self-reported name.
use base::message_proto::{login_request, Hash, LoginRequest};
use hbb_common::{
    config::{self, Config, PeerConfig},
    serde_json,
    sodiumoxide::crypto::sign,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Mutex};

static STORED: Mutex<Option<Result<String, String>>> = Mutex::new(None);
fn read_rules() -> Result<String, String> {
    let mut stored = STORED.lock().unwrap();
    if let Some(value) = stored.as_ref() {
        return value.clone();
    }
    let value = load_rules();
    *stored = Some(value.clone());
    value
}
fn load_rules() -> Result<String, String> {
    let path = Config::path("contact-access.json");
    match std::fs::read_to_string(&path) {
        Ok(raw) if raw.len() <= 1_048_576 => Ok(raw),
        Ok(_) => Err("联系人权限数据过大".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("无法读取联系人权限：{e}")),
    }
}
pub const IDENTITY: &str = "contact-verified-key-v1";
const PREFIX: &str = "contact-access:";
pub const CAPABILITIES: &[&str] = &[
    "desktop",
    "keyboard",
    "clipboard",
    "file",
    "audio",
    "terminal",
    "tunnel",
    "camera",
    "restart",
    "recording",
    "block-input",
    "privacy-mode",
    "printer",
];
static EDIT: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    key: String,
    allowed: bool,
    permissions: BTreeMap<String, bool>,
    // Forwarding consumes this computer's bandwidth and is a separate opt-in.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    device_relay: bool,
}
impl Rule {
    fn validate(&self) -> Result<(), String> {
        if hex::decode(&self.key).map_or(true, |k| k.len() != sign::PUBLICKEYBYTES)
            || self.permissions.len() != CAPABILITIES.len()
            || CAPABILITIES
                .iter()
                .any(|k| !self.permissions.contains_key(*k))
        {
            return Err("无效的联系人权限或设备身份".into());
        }
        Ok(())
    }
}
type Rules = BTreeMap<String, Rule>;

#[cfg(windows)]
pub(crate) fn relay_member(id: &str, key: &[u8]) -> bool {
    read_rules().and_then(|raw| parse(&raw)).is_ok_and(|rules| {
        relay_allowed(&rules, id, key)
    })
}

/// Only the helper can resolve a route hint against its own explicitly enrolled contacts.
#[cfg(windows)]
pub(crate) fn relay_target(hint: &[u8]) -> Option<String> {
    let rules = parse(&read_rules().ok()?).ok()?;
    match_target(&rules, hint)
}

#[cfg(windows)]
fn match_target(rules: &Rules, hint: &[u8]) -> Option<String> {
    if hint.len() != 64 { return None; }
    let (salt, tag) = hint.split_at(32);
    rules.iter().find_map(|(id, rule)| {
        if !rule.device_relay || !rule.allowed { return None; }
        let key = hex::decode(&rule.key).ok()?;
        let expected = relay_tag(salt, id, &key);
        (expected == tag && relay_allowed(rules, id, &key)).then(|| id.clone())
    })
}

#[cfg(windows)]
pub(crate) fn relay_tag(salt: &[u8], id: &str, key: &[u8]) -> [u8;32] {
    Sha256::new().chain_update(b"NearDesk relay target v1\0").chain_update(salt)
        .chain_update(key).chain_update(id.as_bytes()).finalize().into()
}

#[cfg(windows)]
fn relay_allowed(rules: &Rules, id: &str, key: &[u8]) -> bool {
    let encoded = hex::encode(key);
    rules.get(id).is_some_and(|r| r.allowed && r.device_relay && r.key == encoded
        && r.permissions.get("tunnel") == Some(&true))
        && rules.iter().all(|(other, r)| other == id || r.key != encoded)
}

#[cfg(windows)]
pub(crate) fn relay_login(lr: &LoginRequest, challenge: &Hash, id: &str, key: &[u8]) -> bool {
    lr.my_id == id && !lr.ssh_login && lr.ssh_login_key.is_empty()
        && matches!(lr.union, None | Some(login_request::Union::FileTransfer(_)))
        && verified_key(lr, challenge).as_deref() == Some(hex::encode(key).as_str())
}

pub(super) fn allow_lan_chat(peer: &str, device_key: &[u8]) -> Result<(), String> {
    lan_chat_policy(&read_rules()?, peer, device_key)
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) fn allow_agent_contact(peer: &str, device_key: &[u8], capability: Option<&str>) -> Result<(), String> {
    let request = agent_check_request(peer, &hex::encode(device_key), capability);
    agent_check_reply(crate::ipc::get_config(&request))
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn agent_check_request(peer: &str, key: &str, capability: Option<&str>) -> String {
    let payload = serde_json::json!({"op":"agent_check","peer":peer,"verified_key":key,"capability":capability});
    format!("{PREFIX}{payload}")
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn agent_check_reply(reply: hbb_common::ResultType<Option<String>>) -> Result<(), String> {
    let raw = reply.map_err(|e| format!("permission_unavailable: 无法连接本机权限服务：{e}"))?
        .ok_or("permission_unavailable: 本机权限服务未应答")?;
    let value: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|_| "permission_unavailable: 本机权限服务应答无效")?;
    if let Some(error) = value["error"].as_str() {
        return Err(error.to_owned());
    }
    if value["allowed"] != true {
        return Err("permission_denied: 本机权限服务未授权".into());
    }
    Ok(())
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) async fn allow_agent_chat_delivery(peer: &str, key: &str) -> Result<(), String> {
    let id = peer.to_owned();
    let current = hbb_common::tokio::task::spawn_blocking(move || crate::conversation::contacts::verified_chat_key(&id))
        .await.map_err(|e| e.to_string())?.map_err(|e| e.to_string())?;
    if current.map(hex::encode).as_deref() != Some(key) {
        return Err("identity_mismatch: 联系人设备身份已改变".into());
    }
    let request = agent_check_request(peer, key, None);
    agent_check_reply(crate::ipc::get_config_async(&request, 1000).await)
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub(crate) fn allow_agent_contact(peer: &str, device_key: &[u8], capability: Option<&str>) -> Result<(), String> {
    agent_check(&parse(&read_rules()?)?, peer, &hex::encode(device_key), capability)
}

fn agent_check(rules: &Rules, peer: &str, key: &str, capability: Option<&str>) -> Result<(), String> {
    if key.len() != sign::PUBLICKEYBYTES * 2 || !key.bytes().all(|b| b.is_ascii_hexdigit())
        || !matches!(capability, None | Some("file" | "tunnel")) {
        return Err("permission_denied: 无效的设备身份或操作".into());
    }
    if rules.is_empty() { return Ok(()); }
    if rules.get(peer).is_some_and(|rule| rule.key != key) {
        return Err("identity_mismatch: 联系人设备身份已改变".into());
    }
    let mut matches = rules.values().filter(|rule| rule.key == key).peekable();
    if matches.peek().is_none() || matches.any(|rule| !rule.allowed ||
        capability.is_some_and(|name| rule.permissions.get(name) != Some(&true))) {
        return Err("permission_denied: 联系人当前权限不允许此操作".into());
    }
    Ok(())
}

fn contact_for_system_info<'a>(rules: &'a Rules, key: &str) -> Option<&'a str> {
    let mut matches = rules.iter().filter(|(_, r)| r.key == key);
    let (peer, rule) = matches.next()?;
    (matches.next().is_none() && rule.allowed && rule.permissions.get("tunnel") == Some(&true))
        .then_some(peer.as_str())
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) fn permits_contact_system_info(key: [u8; 32]) -> bool {
    let encoded = hex::encode(key);
    let request = serde_json::json!({"op":"contact_info","verified_key":encoded});
    let Ok(Some(reply)) = crate::ipc::get_config(&format!("{PREFIX}{request}")) else { return false; };
    let Ok(reply) = serde_json::from_str::<serde_json::Value>(&reply) else { return false; };
    reply["peer"].as_str().is_some_and(|peer| crate::common::is_valid_untrusted_peer_id(peer)
        && crate::conversation::contacts::verified_chat_key(peer).ok().flatten().as_deref() == Some(key.as_slice()))
}

fn lan_chat_policy(raw: &str, peer: &str, device_key: &[u8]) -> Result<(), String> {
    if raw.is_empty() { return Ok(()); }
    let rules = parse(raw)?;
    if rules.is_empty() { return Ok(()); }
    let key = hex::encode(device_key);
    if rules.get(peer).is_some_and(|r| r.key != key)
        || !rules.values().any(|r| r.key == key && r.allowed)
    {
        return Err("联系人身份或访问权限不允许接收此消息".into());
    }
    Ok(())
}

fn parse(raw: &str) -> Result<Rules, String> {
    if raw.is_empty() {
        return Ok(BTreeMap::new());
    }
    if raw.len() > 1_048_576 {
        return Err("联系人权限数据过大".into());
    }
    let rules: Rules = serde_json::from_str(raw).map_err(|_| "联系人权限数据无效")?;
    if rules.len() > 1000 {
        return Err("联系人权限数量过多".into());
    }
    for (peer, rule) in &rules {
        if peer.is_empty() || peer.len() > 512 {
            return Err("联系人无效".into());
        }
        rule.validate()?;
    }
    Ok(rules)
}
fn revision(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

fn proof_message(lr: &LoginRequest, challenge: &Hash) -> Vec<u8> {
    let mut out = b"NearDesk contact login v1\0".to_vec();
    let mut push = |value: &[u8]| {
        out.extend_from_slice(&(value.len() as u64).to_le_bytes());
        out.extend_from_slice(value);
    };
    for value in [
        &lr.username,
        &lr.my_id,
        &challenge.salt,
        &challenge.challenge,
    ] {
        push(value.as_bytes());
    }
    push(&lr.session_id.to_le_bytes());
    push(&lr.password);
    match &lr.union {
        Some(login_request::Union::FileTransfer(v)) => {
            push(b"file");
            push(v.dir.as_bytes());
            push(&[v.show_hidden as u8]);
        }
        Some(login_request::Union::PortForward(v)) => {
            push(b"tunnel");
            push(v.host.as_bytes());
            push(&v.port.to_le_bytes());
            push(&[v.multiplex as u8]);
        }
        Some(login_request::Union::Terminal(v)) => {
            push(b"terminal");
            push(v.service_id.as_bytes());
        }
        Some(login_request::Union::ViewCamera(_)) => push(b"camera"),
        _ => push(b"desktop"),
    }
    out
}
pub fn sign_login(lr: &mut LoginRequest, challenge: &Hash) {
    let (secret, public) = Config::get_key_pair();
    if let Some(secret) = sign::SecretKey::from_slice(&secret) {
        lr.contact_key = public.into();
        // sodium's signed-message form includes the exact challenge, avoiding signature API variations.
        lr.contact_proof = sign::sign(&proof_message(lr, challenge), &secret).into();
        if lr.ssh_pair || lr.ssh_login || !lr.ssh_login_key.is_empty() {
            lr.ssh_login_proof = sign::sign(&ssh_proof(lr, challenge), &secret).into();
        }
    }
}
fn ssh_proof(lr: &LoginRequest, challenge: &Hash) -> Vec<u8> {
    let mut message = b"NearDesk SSH user certificate v1\0".to_vec();
    message.extend(proof_message(lr, challenge));
    message.extend([lr.ssh_pair as u8, lr.ssh_login as u8]);
    message.extend(lr.ssh_login_key.as_bytes());
    message
}
fn verified_key(lr: &LoginRequest, challenge: &Hash) -> Option<String> {
    let key = sign::PublicKey::from_slice(&lr.contact_key)?;
    if lr.contact_proof.len() > 16384 {
        return None;
    }
    let message = sign::verify(&lr.contact_proof, &key).ok()?;
    (message == proof_message(lr, challenge)).then(|| hex::encode(key.0))
}

pub fn remember_verified_peer(peer: &str, key: &[u8]) {
    if key.len() != sign::PUBLICKEYBYTES {
        return;
    }
    let mut config = PeerConfig::load(peer);
    let encoded = hex::encode(key);
    if config.options.get(IDENTITY) != Some(&encoded) {
        config.options.insert(IDENTITY.into(), encoded);
        config.store(peer);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Decision {
    rule: Option<Rule>,
    approval: bool,
}
fn decide(raw: &str, lr: &LoginRequest, challenge: &Hash) -> Result<Decision, String> {
    let rules = parse(raw)?;
    if rules.is_empty() {
        return Ok(Decision::default());
    }
    let key = verified_key(lr, challenge);
    let named = rules.get(&lr.my_id);
    if let Some(rule) = named {
        if key.as_ref() != Some(&rule.key) {
            return Err("Contact device identity could not be verified. Update both clients or verify the contact again.".into());
        }
    }
    // Renaming an ID cannot escape a restriction on the same device key.
    let rule = named.or_else(|| rules.values().find(|r| Some(&r.key) == key.as_ref()));
    if let Some(rule) = rule {
        if !rule.allowed {
            return Err("Contact access is blocked on this computer".into());
        }
        Ok(Decision {
            rule: Some(rule.clone()),
            approval: false,
        })
    } else {
        // Shared passwords must not let a restricted device reappear as an unknown identity.
        Ok(Decision {
            rule: None,
            approval: true,
        })
    }
}

#[derive(Default)]
pub struct Session {
    raw: Option<String>,
    decision: Decision,
    pub(crate) file_device_key: Option<String>,
}
impl Session {
    pub async fn login(&mut self, lr: &LoginRequest, challenge: &Hash) -> Result<(), String> {
        let raw = hbb_common::tokio::task::spawn_blocking(read_rules)
            .await
            .map_err(|e| e.to_string())??;
        self.login_with(&raw, lr, challenge)
    }
    fn login_with(&mut self, raw: &str, lr: &LoginRequest, challenge: &Hash) -> Result<(), String> {
        self.decision = decide(&raw, lr, challenge)?;
        self.raw = Some(raw.to_owned());
        let capability = match lr.union {
            Some(login_request::Union::FileTransfer(_)) => "file",
            Some(login_request::Union::PortForward(_)) => "tunnel",
            Some(login_request::Union::Terminal(_)) => "terminal",
            Some(login_request::Union::ViewCamera(_)) => "camera",
            _ => "desktop",
        };
        self.file_device_key = if capability == "file" { verified_key(lr, challenge) } else { None };
        if !self.allows(capability) {
            return Err("This operation is disabled in the contact's permissions".into());
        }
        Ok(())
    }
    pub fn requires_approval(&self) -> bool {
        self.decision.approval
    }
    pub fn ssh_identity(&self, lr: &LoginRequest, challenge: &Hash) -> Option<String> {
        if !self.allows("terminal") || !self.allows("tunnel")
            || lr.ssh_login_key.len() > 128 || lr.ssh_login_proof.len() > 16384
            || !crate::common::is_valid_untrusted_peer_id(&lr.my_id) {
            return None;
        }
        let key = sign::PublicKey::from_slice(&lr.contact_key)?;
        if verified_key(lr, challenge).as_deref() != Some(hex::encode(key.0).as_str()) { return None; }
        if !sign::verify(&lr.ssh_login_proof, &key).is_ok_and(|proof| proof == ssh_proof(lr, challenge)) {
            return None;
        }
        let encoded = hex::encode(key.0);
        if let Some(rule) = &self.decision.rule {
            if !rule.allowed || rule.key != encoded { return None; }
        }
        Some(encoded)
    }
    pub fn allows(&self, name: &str) -> bool {
        self.decision
            .rule
            .as_ref()
            .is_none_or(|r| r.permissions.get(name).copied().unwrap_or(false))
    }
    pub fn changed(&mut self, lr: &LoginRequest, challenge: &Hash) -> bool {
        let Some(before) = self.raw.as_ref() else {
            return false;
        };
        let Ok(raw) = read_rules() else {
            return true;
        };
        if *before == raw {
            return false;
        }
        match decide(&raw, lr, challenge) {
            Ok(next) if next == self.decision => {
                self.raw = Some(raw);
                false
            }
            _ => true,
        }
    }
}

/// Called by the existing local IPC config request/reply path, in the server process.
pub fn service_request(name: &str) -> Option<String> {
    let payload = name.strip_prefix(PREFIX)?;
    let result = (|| -> Result<serde_json::Value, String> {
        if payload.len() > 16384 {
            return Err("权限请求过大".into());
        }
        let request: serde_json::Value =
            serde_json::from_str(payload).map_err(|_| "权限请求无效")?;
        if request["op"] == "contact_info" {
            let rules = parse(&read_rules()?)?;
            let peer = request["verified_key"].as_str().and_then(|key| contact_for_system_info(&rules, key))
                .ok_or("permission_denied: 此联系人未获授权查看设备信息")?;
            return Ok(serde_json::json!({"peer":peer}));
        }
        let peer = request["peer"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 512)
            .ok_or("联系人无效")?;
        let op = request["op"].as_str().ok_or("权限操作无效")?;
        let _guard = EDIT.lock().unwrap();
        let mut raw = read_rules()?;
        let mut rules = parse(&raw)?;
        let key = request["verified_key"].as_str().unwrap_or("");
        if op == "agent_check" {
            let capability = match &request["capability"] {
                serde_json::Value::Null => None,
                serde_json::Value::String(value) => Some(value.as_str()),
                _ => return Err("permission_denied: 无效的操作".into()),
            };
            agent_check(&rules, peer, key, capability)?;
            return Ok(serde_json::json!({"allowed":true}));
        } else if op == "save" || op == "reset" {
            if config::is_disable_settings() {
                return Err("管理员已禁用设置修改".into());
            }
            if request["revision"].as_str() != Some(&revision(&raw)) {
                return Err("权限已在另一窗口修改，请重新加载".into());
            }
            if op == "reset" {
                rules.remove(peer);
            } else {
                let mut rule: Rule =
                    serde_json::from_value(request["rule"].clone()).map_err(|_| "权限配置无效")?;
                if rule.device_relay && rule.key != key {
                    return Err("设备身份已变更，请重新加载后确认借道权限".into());
                }
                rule.key = key.into();
                rule.validate()?;
                #[cfg(windows)]
                if rule.device_relay && !rules.get(peer).is_some_and(|r| r.device_relay)
                    && !crate::agent_bridge::peer_relay::paired(peer, key) {
                    return Err("请先从本机连接这台设备，验证身份并记住密码，配对后再开启借道。".into());
                }
                if let Some(current) = rules.get(peer) {
                    if current.key != rule.key {
                        return Err("设备身份已变更，请先恢复默认权限并重新核实设备".into());
                    }
                }
                if rules.iter().any(|(id, r)| id != peer && r.key == rule.key) {
                    return Err("此设备已有权限配置，请使用原联系人修改".into());
                }
                rules.insert(peer.into(), rule);
            }
            raw = if rules.is_empty() {
                String::new()
            } else {
                serde_json::to_string(&rules).map_err(|e| e.to_string())?
            };
            parse(&raw)?;
            neardesk_update::atomic_write(&Config::path("contact-access.json"), raw.as_bytes())
                .map_err(|e| format!("无法保存联系人权限：{e}"))?;
            *STORED.lock().unwrap() = Some(Ok(raw.clone()));
        } else if op != "load" {
            return Err("未知权限操作".into());
        }
        Ok(
            serde_json::json!({"rule": rules.get(peer), "revision": revision(&raw), "verified_key": key,
            "managed": !rules.is_empty(), "capabilities": CAPABILITIES, "device_relay_supported": cfg!(windows)}),
        )
    })();
    Some(match result {
        Ok(value) => value.to_string(),
        Err(error) => serde_json::json!({"error":error}).to_string(),
    })
}

#[cfg(all(feature = "flutter", target_os = "ios"))]
pub fn ui_request(name: &str) -> Option<String> {
    name.strip_prefix(PREFIX)?;
    Some(serde_json::json!({"error": "iOS 不提供本机权限服务"}).to_string())
}

#[cfg(all(feature = "flutter", not(target_os = "ios")))]
pub fn ui_request(name: &str) -> Option<String> {
    let raw = name.strip_prefix(PREFIX)?;
    let result = (|| -> Result<String, String> {
        if raw.len() > 16384 {
            return Err("权限请求过大".into());
        }
        let mut request: serde_json::Value =
            serde_json::from_str(raw).map_err(|_| "权限请求无效")?;
        let peer = request["peer"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 512)
            .ok_or("联系人无效")?;
        if request["op"] != "load"
            && crate::ui_interface::is_remote_modify_enabled_by_control_permissions() == Some(false)
        {
            return Err("当前策略禁止远程修改本机权限".into());
        }
        let config = PeerConfig::load(peer);
        request["verified_key"] = config
            .options
            .get(IDENTITY)
            .cloned()
            .unwrap_or_default()
            .into();
        let response = crate::ipc::get_config(&format!("{PREFIX}{request}"))
            .map_err(|e| format!("无法连接本机权限服务：{e}"))?;
        response.ok_or_else(|| "本机服务尚不支持联系人权限，请升级 NearDesk".into())
    })();
    Some(result.unwrap_or_else(|error| serde_json::json!({"error":error}).to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (LoginRequest, Hash, sign::SecretKey, Rule) {
        let (pk, sk) = sign::gen_keypair();
        let mut lr = LoginRequest {
            my_id: "peer".into(),
            username: "host".into(),
            contact_key: pk.0.to_vec().into(),
            ..Default::default()
        };
        let hash = Hash {
            salt: "salt".into(),
            challenge: "unique challenge".into(),
            ..Default::default()
        };
        lr.contact_proof = sign::sign(&proof_message(&lr, &hash), &sk).into();
        let rule = Rule {
            key: hex::encode(pk.0),
            allowed: true,
            device_relay: false,
            permissions: CAPABILITIES.iter().map(|k| ((*k).into(), true)).collect(),
        };
        (lr, hash, sk, rule)
    }
    #[cfg(windows)]
    #[test]
    fn relay_requires_explicit_device_consent_and_the_original_login_identity() {
        let (mut lr, hash, sk, mut rule) = fixture();
        let old = serde_json::to_string(&rule).unwrap();
        assert!(!old.contains("device_relay"));
        assert!(!serde_json::from_str::<Rule>(&old).unwrap().device_relay);
        let allowed = |r: &Rule| relay_allowed(&Rules::from([("peer".into(), r.clone())]), "peer", &lr.contact_key);
        assert!(!allowed(&rule));
        rule.device_relay = true;
        assert!(allowed(&rule));
        let salt = [7u8;32];
        let tag = relay_tag(&salt, "peer", &lr.contact_key);
        let mut hint = [salt,tag].concat();
        let contacts = Rules::from([("peer".into(),rule.clone())]);
        assert_eq!(match_target(&contacts, &hint).as_deref(), Some("peer"));
        assert_eq!(match_target(&contacts, b"peer"), None);
        hint[0] ^= 1;
        assert_eq!(match_target(&contacts, &hint), None);
        assert!(!relay_allowed(&Rules::from([("other".into(), rule.clone())]), "peer", &lr.contact_key));
        rule.allowed = false;
        assert!(!allowed(&rule));
        rule.allowed = true;
        rule.permissions.insert("tunnel".into(), false);
        assert!(!allowed(&rule));
        assert!(relay_login(&lr, &hash, "peer", &lr.contact_key));
        assert!(!relay_login(&lr, &hash, "other", &lr.contact_key));
        assert!(!relay_login(&lr, &hash, "peer", &[7; 32]));
        lr.set_port_forward(Default::default());
        lr.contact_proof = sign::sign(&proof_message(&lr, &hash), &sk).into();
        assert!(!relay_login(&lr, &hash, "peer", &lr.contact_key));
    }
    #[test]
    fn chat_obeys_named_rules_and_restrictions_follow_the_device_key() {
        let (lr, _, _, mut rule) = fixture();
        let other = sign::gen_keypair().0;
        let rules = |rule| serde_json::to_string(&BTreeMap::from([("peer", rule)])).unwrap();
        let raw = rules(rule.clone());
        assert!(lan_chat_policy(&raw, "peer", &lr.contact_key).is_ok());
        assert!(lan_chat_policy(&raw, "peer", &other.0).is_err());
        assert!(lan_chat_policy(&raw, "other", &other.0).is_err());
        rule.allowed = false;
        assert!(lan_chat_policy(&rules(rule), "renamed", &lr.contact_key).is_err());
    }

    #[test]
    fn queued_agent_messages_and_files_obey_the_latest_service_rules() {
        let (_, _, _, rule) = fixture();
        let key = rule.key.clone();
        let mut rules = Rules::new();
        assert!(agent_check(&rules, "peer", &key, None).is_ok());
        assert!(agent_check(&rules, "peer", "", None).is_err());
        assert!(agent_check(&rules, "peer", &key, Some("terminal")).is_err());
        rules.insert("peer".into(), rule);
        assert!(agent_check(&rules, "renamed", &key, Some("file")).is_ok());
        rules.get_mut("peer").unwrap().permissions.insert("file".into(), false);
        assert!(agent_check(&rules, "renamed", &key, Some("file")).is_err());
        assert!(agent_check(&rules, "renamed", &key, None).is_ok());
        assert!(agent_check(&rules, "peer", &hex::encode(sign::gen_keypair().0.0), None).is_err());
        rules.get_mut("peer").unwrap().allowed = false;
        assert!(agent_check(&rules, "renamed", &key, None).is_err());
    }

    #[test]
    fn contact_system_info_requires_an_explicit_allowed_ai_channel_for_the_verified_key() {
        let (_, _, _, rule) = fixture();
        let key = rule.key.clone();
        let mut rules = Rules::new();
        assert!(contact_for_system_info(&rules, &key).is_none());
        rules.insert("peer".into(), rule.clone());
        assert_eq!(contact_for_system_info(&rules, &key), Some("peer"));
        rules.insert("renamed".into(), rule);
        assert!(contact_for_system_info(&rules, &key).is_none());
        rules.remove("renamed");
        rules.get_mut("peer").unwrap().permissions.insert("tunnel".into(), false);
        assert!(contact_for_system_info(&rules, &key).is_none());
        assert!(agent_check(&rules, "peer", &key, Some("tunnel")).is_err());
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[test]
    fn agent_requires_a_positive_permission_service_response() {
        for raw in [None, Some(""), Some("{}"), Some(r#"{"error":"revoked","allowed":true}"#),
            Some(r#"{"rule":null,"managed":false}"#), Some(r#"{"allowed":"true"}"#)] {
            assert!(agent_check_reply(Ok(raw.map(String::from))).is_err());
        }
        assert!(agent_check_reply(Err(std::io::Error::from(std::io::ErrorKind::NotConnected).into())).is_err());
        assert!(agent_check_reply(Ok(Some(r#"{"allowed":true}"#.into()))).is_ok());
    }

    #[test]
    fn workspace_identity_comes_from_the_file_login_proof() {
        let (mut lr, hash, sk, rule) = fixture();
        let mut session = Session::default();
        lr.set_file_transfer(Default::default());
        lr.contact_proof = sign::sign(&proof_message(&lr, &hash), &sk).into();
        session.login_with("", &lr, &hash).unwrap();
        assert_eq!(session.file_device_key, Some(rule.key));
        lr.contact_proof.clear();
        session.login_with("", &lr, &hash).unwrap();
        assert!(session.file_device_key.is_none());
    }

    #[test]
    fn proof_binds_device_challenge_id_and_operation() {
        let (mut lr, mut hash, sk, rule) = fixture();
        let raw = serde_json::to_string(&BTreeMap::from([("peer", rule)])).unwrap();
        assert!(decide(&raw, &lr, &hash).is_ok());
        hash.challenge.push('x');
        assert!(decide(&raw, &lr, &hash).is_err());
        hash.challenge.pop();
        lr.set_file_transfer(Default::default());
        assert!(decide(&raw, &lr, &hash).is_err());
        lr.contact_proof = sign::sign(&proof_message(&lr, &hash), &sk).into();
        assert!(decide(&raw, &lr, &hash).is_ok());
        lr.contact_key = sign::gen_keypair().0 .0.to_vec().into();
        assert!(decide(&raw, &lr, &hash).is_err());
    }
    #[test]
    fn ssh_proof_binds_the_key_flags_challenge_and_tunnel() {
        let (mut lr, hash, sk, _) = fixture();
        lr.ssh_pair = true;
        lr.ssh_login = true;
        lr.ssh_login_key = "ssh-ed25519 requested-key".into();
        lr.set_port_forward(base::message_proto::PortForward {
            host: "127.0.0.1".into(), port: 0, multiplex: true, ..Default::default()
        });
        lr.contact_proof = sign::sign(&proof_message(&lr, &hash), &sk).into();
        lr.ssh_login_proof = sign::sign(&ssh_proof(&lr, &hash), &sk).into();
        let session = Session::default();
        assert!(session.ssh_identity(&lr, &hash).is_some());
        for change in 0..6 {
            let mut altered = lr.clone();
            match change {
                0 => altered.ssh_login_key.push('x'),
                1 => altered.ssh_pair = false,
                2 => altered.ssh_login = false,
                3 => altered.my_id.push('x'),
                4 => altered.contact_key = sign::gen_keypair().0.0.to_vec().into(),
                _ => altered.set_port_forward(base::message_proto::PortForward {
                    host: "127.0.0.1".into(), port: 22, ..Default::default()
                }),
            }
            assert!(session.ssh_identity(&altered, &hash).is_none(), "change {change}");
        }
        let mut replay = hash.clone();
        replay.challenge.push('x');
        assert!(session.ssh_identity(&lr, &replay).is_none());
        lr.ssh_login_proof.clear();
        assert!(session.ssh_identity(&lr, &hash).is_none());
    }
    #[test]
    fn ssh_identity_requires_both_terminal_and_tunnel_permissions() {
        let (mut lr, hash, sk, mut rule) = fixture();
        lr.ssh_pair = true;
        lr.ssh_login_proof = sign::sign(&ssh_proof(&lr, &hash), &sk).into();
        for permission in ["terminal", "tunnel"] {
            rule.permissions.insert(permission.into(), false);
            let session = Session { raw: None, file_device_key: None, decision: Decision { rule: Some(rule.clone()), approval: false } };
            assert!(session.ssh_identity(&lr, &hash).is_none());
            rule.permissions.insert(permission.into(), true);
        }
        rule.allowed = false;
        let session = Session { raw: None, file_device_key: None, decision: Decision { rule: Some(rule), approval: false } };
        assert!(session.ssh_identity(&lr, &hash).is_none());
    }
    #[test]
    fn renamed_devices_keep_limits_and_unknown_devices_need_confirmation() {
        let (mut lr, hash, sk, mut rule) = fixture();
        rule.permissions.insert("file".into(), false);
        let raw = serde_json::to_string(&BTreeMap::from([("peer", rule.clone())])).unwrap();
        lr.my_id = "another name".into();
        lr.contact_proof = sign::sign(&proof_message(&lr, &hash), &sk).into();
        let result = decide(&raw, &lr, &hash).unwrap();
        assert_eq!(result.rule, Some(rule));
        assert!(!result.approval);
        lr.contact_key.clear();
        lr.contact_proof.clear();
        assert!(decide(&raw, &lr, &hash).unwrap().approval);
        assert!(!decide("", &lr, &hash).unwrap().approval);
    }
    #[test]
    fn corrupt_or_incomplete_rules_fail_closed() {
        let (lr, hash, _, mut rule) = fixture();
        assert!(decide("broken", &lr, &hash).is_err());
        rule.permissions.remove("terminal");
        assert!(decide(
            &serde_json::to_string(&BTreeMap::from([("peer", rule)])).unwrap(),
            &lr,
            &hash
        )
        .is_err());
    }
    #[test]
    fn capability_limits_never_grant_a_disabled_operation() {
        let (_, _, _, mut rule) = fixture();
        rule.permissions.insert("keyboard".into(), false);
        let session = Session {
            file_device_key: None,
            raw: None,
            decision: Decision {
                rule: Some(rule),
                approval: false,
            },
        };
        assert!(!session.allows("keyboard"));
        assert!(session.allows("desktop"));
        assert!(!session.allows("unknown"));
    }
    #[test]
    fn all_session_kinds_obey_their_capability_and_blocked_contacts_are_denied() {
        let (base, hash, sk, mut rule) = fixture();
        for capability in ["desktop", "file", "camera", "terminal", "tunnel"] {
            rule.permissions.insert(capability.into(), false);
            let raw = serde_json::to_string(&BTreeMap::from([("peer", rule.clone())])).unwrap();
            let mut lr = base.clone();
            match capability {
                "file" => lr.set_file_transfer(Default::default()),
                "camera" => lr.set_view_camera(Default::default()),
                "terminal" => lr.set_terminal(Default::default()),
                "tunnel" => lr.set_port_forward(Default::default()),
                _ => (),
            }
            lr.contact_proof = sign::sign(&proof_message(&lr, &hash), &sk).into();
            assert!(
                Session::default().login_with(&raw, &lr, &hash).is_err(),
                "{capability}"
            );
            assert!(Session::default().login_with("", &lr, &hash).is_ok());
            rule.permissions.insert(capability.into(), true);
        }
        rule.allowed = false;
        let raw = serde_json::to_string(&BTreeMap::from([("peer", rule)])).unwrap();
        assert!(Session::default().login_with(&raw, &base, &hash).is_err());
    }
}

//! Operator input only. Validate the complete tuple before enabling any
//! pilot state, including background retention. Never accept HTTP input.
use super::*;
use std::path::PathBuf;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    owner: String,
    agent: String,
    host_key_hex: String,
    host_pin_hex: String,
    receipt_pin_hex: String,
    client: String,
    resource: String,
    redirect: String,
    socket: PathBuf,
    adapter_uid: u32,
    adapter_gid: u32,
    bridge_socket: PathBuf,
    bridge_uid: u32,
    bridge_gid: u32,
}

pub struct Startup {
    pub pilot: Pilot,
    pub proof: PrivateProof,
    pub socket: PathBuf,
    pub adapter_uid: u32,
    pub adapter_gid: u32,
    pub bridge_socket: PathBuf,
    pub bridge_uid: u32,
    pub bridge_gid: u32,
}

fn digest(s: &str) -> XResult<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(s, &mut bytes).map_err(|_| deny())?;
    Ok(bytes)
}

impl Startup {
    pub fn parse(input: Option<&str>, issuer: &str, limits: bool) -> XResult<Option<Self>> {
        let Some(raw) = input else { return Ok(None) };
        let s: Settings = serde_json::from_str(raw).map_err(|_| deny())?;
        if !limits
            || !vlatproto::plc::valid_plc_did(&s.owner)
            || !vlatproto::plc::valid_plc_did(&s.agent)
            || s.adapter_uid == 0
            || s.adapter_gid == 0
            || s.bridge_uid == 0
            || s.bridge_gid == 0
            || s.bridge_uid == s.adapter_uid
            || s.bridge_gid == s.adapter_gid
            || s.bridge_socket.parent() == s.socket.parent()
            || !s.bridge_socket.is_absolute()
            || s.bridge_socket.file_name() != Some("proof.sock".as_ref())
            || s.bridge_socket.components().any(|c| matches!(c, std::path::Component::ParentDir))
            || !s.socket.is_absolute()
            || s.socket.file_name() != Some("proof.sock".as_ref())
            || s.socket.components().any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(deny());
        }
        let pilot = Pilot { owner: s.owner, agent: s.agent, host_spki_sha256: digest(&s.host_pin_hex)? };
        let host_key = digest(&s.host_key_hex)?;
        HostPolicy::new(&pilot.owner, &pilot.agent, issuer, host_key, pilot.host_spki_sha256)?;
        dedicated_key(&pilot.host_spki_sha256, &digest(&s.receipt_pin_hex)?)?;
        let origin = reqwest::Url::parse(&s.resource).map_err(|_| deny())?.origin();
        for value in [&s.client, &s.resource, &s.redirect] {
            let u = reqwest::Url::parse(value).map_err(|_| deny())?;
            if u.scheme() != "https"
                || !u.username().is_empty()
                || u.password().is_some()
                || u.fragment().is_some()
                || u.origin() != origin
            {
                return Err(deny());
            }
        }
        Ok(Some(Self {
            pilot,
            proof: PrivateProof {
                host_key,
                receipt_pin_hex: s.receipt_pin_hex,
                client: s.client,
                resource: s.resource,
                redirect: s.redirect,
            },
            socket: s.socket,
            adapter_uid: s.adapter_uid,
            adapter_gid: s.adapter_gid,
            bridge_uid: s.bridge_uid,
            bridge_gid: s.bridge_gid,
            bridge_socket: s.bridge_socket,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn startup_is_opt_in_and_checks_pins_before_enabling() {
        let parse = |input, limits| Startup::parse(input, "https://pds.example", limits);
        assert!(matches!(parse(None, false), Ok(None)));
        let key = [8u8; 32];
        let pin = Sha256::digest(
            [&[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00][..], &key].concat(),
        );
        let config = serde_json::json!({
            "owner":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
            "agent":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb",
            "host_key_hex":hex::encode(key),
            "host_pin_hex":hex::encode(pin),
            "receipt_pin_hex":hex::encode([9;32]),
            "client":"https://chat.example/client",
            "resource":"https://chat.example/mcp",
            "redirect":"https://chat.example/return",
            "socket":"/run/example/proof.sock",
            "adapter_uid":1,
            "adapter_gid":1,
            "bridge_socket":"/run/bridge/proof.sock",
            "bridge_uid":2,
            "bridge_gid":2
        });
        let raw = config.to_string();
        assert!(matches!(parse(Some(&raw), true), Ok(Some(_))));
        assert!(parse(Some(&raw), false).is_err());
        assert!(parse(Some(""), true).is_err());
        for field in ["bridge_uid", "bridge_gid", "bridge_socket"] {
            let mut bad = config.clone();
            bad[field] = config[match field {
                "bridge_uid" => "adapter_uid",
                "bridge_gid" => "adapter_gid",
                _ => "socket",
            }]
            .clone();
            assert!(Startup::parse(Some(&bad.to_string()), "https://pds.example", true).is_err());
        }
        for field in ["adapter_uid", "adapter_gid", "bridge_uid", "bridge_gid"] {
            let mut bad = config.clone();
            bad[field] = 0.into();
            assert!(Startup::parse(Some(&bad.to_string()), "https://pds.example", true).is_err());
        }
        for (field, value) in [
            ("owner", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"),
            ("agent", "did:web:agent.example"),
            ("receipt_pin_hex", &hex::encode(pin)),
            ("host_pin_hex", &hex::encode([9; 32])),
            ("socket", "relative/proof.sock"),
            ("redirect", "https://other.example/return"),
            ("unknown", "unexpected"),
        ] {
            let mut bad = config.clone();
            bad[field] = value.into();
            assert!(Startup::parse(Some(&bad.to_string()), "https://pds.example", true).is_err());
        }
    }
}

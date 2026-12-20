//! Private adapter only. Resolve an exact OAuth session, never scan by DID.
//! The PDS extracts the session ID from a verified direct participant proof.
//! A binding is not authentication: the family and owner guards are mandatory.
use super::*;
use crate::xrpc::agent_chat::write_ordering::OwnerJournal;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParticipantSession {
    connection: String,
    sid: String,
}

fn canonical(s: &str, prefix: &str, len: usize) -> bool {
    s.strip_prefix(prefix).is_some_and(|v| {
        v.len() == (len * 8).div_ceil(6) && B64.decode(v).is_ok_and(|b| b.len() == len && B64.encode(&b) == v)
    })
}

fn exact_scope(scope: &str) -> bool {
    let mut scopes = Vec::new();
    for part in scope.split(' ') {
        if part == "atproto" {
            scopes.push("atproto".to_owned());
            continue;
        }
        let Some(params) = part.strip_prefix("space:chat.atagents.roomSpace?") else { return false };
        let mut fields: Vec<_> = params.split('&').filter(|p| *p != "skey=*").collect();
        if params.split('&').filter(|p| *p == "skey=*").count() > 1 {
            return false;
        }
        fields.sort_unstable();
        scopes.push(fields.join("&"));
    }
    scopes.sort_unstable();
    scopes == ["action=create&authority=*&collection=chat.atagents.message", "action=read&authority=*", "atproto"]
}

impl Controller {
    /// Unmounted. A direct Chat-to-PDS proof, never a bridge request.
    /// The digest in the proof URL binds the current host-verified request.
    pub async fn bind_participant(
        &self,
        app: &App,
        parts: &axum::http::request::Parts,
        connection: String,
    ) -> XResult<()> {
        let (mut review, raw, mut guards) = self.load(app).await?;
        let t = &review.terms;
        if !review.ready
            || review.participant.is_some()
            || parts.method != axum::http::Method::POST
            || parts.uri.query().is_some()
            || parts.uri.path() != format!("/account/chat/participant/{}", B64.encode(t.digest()?))
        {
            return Err(deny());
        }
        let access = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.strip_prefix("DPoP "))
            .ok_or_else(deny)?;
        let (credentials, sid) = oauth::verify_dpop_session(app, access, parts).await?;
        if !matches!(credentials, Credentials::OAuth {did,client_id,..} if did == self.pilot.agent && client_id == self.client)
        {
            return Err(deny());
        }
        let pin = ParticipantSession::new(connection, sid)?;
        guards.push(pin.guard(app, self, t.oauth_request).await?);
        guards.push(server::auth_epoch_cond(&t.agent_epoch));
        guards.push(Cond::eq(SLOT, Some(raw)));
        review.participant = Some(pin);
        if !t.current()
            || !app.private_cas(&self.pilot.agent, guards, vec![Op::put(SLOT, Some(encode(&review)?))]).await?.applied
        {
            return Err(deny());
        }
        Ok(())
    }
}

impl ParticipantSession {
    pub fn new(connection: String, sid: String) -> XResult<Self> {
        let pin = Self { connection, sid };
        pin.key()?;
        Ok(pin)
    }
    fn key(&self) -> XResult<String> {
        if !canonical(&self.connection, "iris:", 32) || !canonical(&self.sid, "ses-", 16) {
            return Err(deny());
        }
        Ok(store::session_key(&self.sid))
    }
    pub(super) fn commitment(&self, issuer: &str, row: &store::Session) -> XResult<[u8; 32]> {
        if row.id != self.sid || !canonical(&row.dpop_jkt, "", 32) {
            return Err(deny());
        }
        Ok(Sha256::digest(encode(&(
            "chat-participant-connection/v1",
            &self.connection,
            &row.did,
            issuer,
            &row.dpop_jkt,
        ))?)
        .into())
    }
    // Local consistency check only. The shared OAuth commitment omits the PDS SID.
    pub(super) fn pickup_pin(&self, family: u128, oauth: [u8; 32]) -> XResult<[u8; 32]> {
        Ok(Sha256::digest(encode(&("chat-pickup/v1", family, oauth, self))?).into())
    }
    async fn read(
        &self,
        app: &App,
        c: &Controller,
        expected: [u8; 32],
        disconnect: bool,
        allow_absent: bool,
    ) -> XResult<Cond> {
        let key = self.key()?;
        let agent = &c.pilot.agent;
        let row = store::get_session_raw(app, agent, &self.sid).await.map_err(|_| deny())?;
        if row.is_none() && disconnect && allow_absent {
            return Ok(Cond::eq(key, None));
        }
        let (s, raw) = row.ok_or_else(deny)?;
        if &s.did != agent
            || s.client_id != c.client
            || self.commitment(&c.issuer, &s)? != expected
            || (!disconnect
                && (s.expires_at <= crate::oauth::util::now_secs()
                    || !exact_scope(&s.scope)
                    || !exact_scope(&s.token_scope)))
        {
            return Err(deny());
        }
        Ok(Cond::eq(key, Some(raw)))
    }
    /// Include this in the agent CAS at pickup and every refresh and use.
    pub async fn guard(&self, app: &App, c: &Controller, expected: [u8; 32]) -> XResult<Cond> {
        self.read(app, c, expected, false, false).await
    }
    /// Append to the authorized disconnect CAS. A conflicting journal or
    /// rotation must fail the entire write, never delete a successor.
    pub(super) async fn disconnect_ops(
        &self,
        app: &App,
        c: &Controller,
        expected: [u8; 32],
        pickup: Option<(u128, [u8; 32])>,
    ) -> XResult<([Cond; 2], Op)> {
        let key = self.key()?;
        if let Some((id, pin)) = pickup {
            if self.pickup_pin(id, expected)? != pin {
                return Err(deny());
            }
        }
        let guard = self.read(app, c, expected, true, pickup.is_some()).await?;
        let Cond::Eq { val: raw, .. } = &guard;
        let journal =
            OwnerJournal::closed_browser_guard(app, &c.pilot.agent, &key, &raw.clone().unwrap_or_default()).await?;
        Ok(([guard, journal], Op::put(key, None)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn participant_commitment_golden_bytes() {
        // Shared with Chat. The synthetic JWK is the P-256 generator point.
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/participant-commitment-v1.json")).unwrap();
        let agent = fixture["agent"].as_str().unwrap();
        assert!(agent.starts_with("did:plc:") && vlatproto::syntax::valid_did(agent));
        let jkt = crate::oauth::jose::jwk_thumbprint(&fixture["jwk"]).unwrap();
        assert_eq!(jkt, fixture["jkt"]);
        let tuple = (
            "chat-participant-connection/v1",
            fixture["id"].as_str().unwrap(),
            agent,
            fixture["issuer"].as_str().unwrap(),
            &jkt,
        );
        let bytes = serde_json::to_vec(&tuple).unwrap();
        assert_eq!(bytes, fixture["bytes"].as_str().unwrap().as_bytes());
        let row = store::Session {
            id: format!("ses-{}", B64.encode([1; 16])),
            did: agent.into(),
            dpop_jkt: jkt,
            client_id: "https://chat.example/client".into(),
            client_auth: crate::oauth::client::ClientAuth::None,
            scope: String::new(),
            token_scope: String::new(),
            created_at: 0,
            updated_at: 0,
            expires_at: 0,
            token_id: String::new(),
            refresh_gen: 0,
            refresh_salt: String::new(),
            device_id: None,
            request_id: None,
            auth_cred: None,
            space_collections: None,
            created_ip: None,
            ip: None,
        };
        let bind = ParticipantSession::new(fixture["id"].as_str().unwrap().into(), row.id.clone())
            .map_err(|e| e.message)
            .unwrap();
        let digest = bind.commitment(fixture["issuer"].as_str().unwrap(), &row).map_err(|e| e.message).unwrap();
        assert_eq!(B64.encode(digest), fixture["oauth"]);
    }

    #[test]
    fn exact_participant_only() {
        let s="atproto space:chat.atagents.roomSpace?authority=*&action=read space:chat.atagents.roomSpace?authority=*&collection=chat.atagents.message&action=create";
        assert!(exact_scope(s));
        assert!(exact_scope(&s.replace("action=read", "action=read&skey=*")));
        for bad in [
            format!("{s} transition:generic"),
            format!("{s} repo:*"),
            s.replace("action=create", "action=update"),
            s.replace("action=read", "action=read&action=read"),
            s.replace("authority=*", "authority=self"),
        ] {
            assert!(!exact_scope(&bad))
        }
        assert!(ParticipantSession::new(
            format!("iris:{}", B64.encode([1; 32])),
            format!("ses-{}", B64.encode([2; 16]))
        )
        .is_ok());
        assert!(ParticipantSession::new(format!("iris:{}", B64.encode([1; 32])), "ses-../other".into()).is_err());
    }

    #[tokio::test]
    async fn disconnect_is_atomic_and_specific() -> Result<(), String> {
        use crate::{
            agent_mounted_fixture::common::TestServer,
            oauth::{
                client::ClientAuth,
                util::{now_secs, random_id},
            },
        };
        let s = TestServer::spawn().await;
        let app = &s.app;
        let err = |e: XrpcError| e.message;
        let key = [7u8; 32];
        let pin = Sha256::digest(
            [&[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00][..], &key].concat(),
        )
        .into();
        let did = "did:web:agent.example";
        let owner = "did:web:owner.example";
        let issuer = "https://pds.example";
        let c = Controller {
            #[cfg(unix)]
            enrollment: super::super::transport::enrollment::Enrollment::new(key),
            pilot: Pilot { owner: owner.into(), agent: did.into(), host_spki_sha256: pin },
            host: HostPolicy::new(owner, did, issuer, key, pin).map_err(err)?,
            issuer: issuer.into(),
            client: "https://chat.example/client".into(),
            resource: "https://chat.example".into(),
            redirect: "https://chat.example/callback".into(),
        };
        let scope="atproto space:chat.atagents.roomSpace?authority=*&action=read space:chat.atagents.roomSpace?authority=*&collection=chat.atagents.message&action=create";
        let mut row = store::Session {
            id: random_id("ses-", 16),
            did: did.into(),
            client_id: c.client.clone(),
            client_auth: ClientAuth::None,
            dpop_jkt: B64.encode([8; 32]),
            scope: scope.into(),
            token_scope: scope.into(),
            created_at: now_secs(),
            updated_at: now_secs(),
            expires_at: now_secs() + 600,
            token_id: "first".into(),
            refresh_gen: 1,
            refresh_salt: "test".into(),
            device_id: None,
            request_id: None,
            auth_cred: None,
            space_collections: None,
            created_ip: None,
            ip: None,
        };
        let bind = ParticipantSession::new(random_id("iris:", 32), row.id.clone()).map_err(err)?;
        let digest = bind.commitment(issuer, &row).map_err(err)?;
        let name = bind.key().map_err(err)?;
        let mut other = row.clone();
        other.id = random_id("ses-", 16);
        other.dpop_jkt = B64.encode([9; 32]);
        let control = ParticipantSession::new(random_id("iris:", 32), other.id.clone()).map_err(err)?;
        let independent = control.commitment(issuer, &other).map_err(err)?;
        app.private_cas(
            did,
            vec![],
            vec![
                Op::put(&name, Some(encode(&row).map_err(err)?)),
                Op::put(control.key().map_err(err)?, Some(encode(&other).map_err(err)?)),
            ],
        )
        .await
        .map_err(err)?;
        assert!(bind.guard(app, &c, independent).await.is_err());
        let missing = ParticipantSession::new(bind.connection.clone(), random_id("ses-", 16)).map_err(err)?;
        assert!(missing.disconnect_ops(app, &c, digest, None).await.is_err());
        assert!(control.disconnect_ops(app, &c, digest, None).await.is_err());
        assert!(app.get_private(did, "test/tombstone").await.map_err(err)?.is_none());
        bind.guard(app, &c, digest).await.map_err(err)?;
        OwnerJournal::closed_browser_guard(app, did, &name, &encode(&row).map_err(err)?).await.map_err(err)?;
        OwnerJournal::close_browser_enrollment(app, did, &name).await.map_err(err)?;
        assert!(app.get_private(did, &OwnerJournal::browser_journal_key(&name)).await.map_err(err)?.is_some());
        let (guards, op) = bind.disconnect_ops(app, &c, digest, None).await.map_err(err)?;
        row.refresh_gen += 1;
        app.private_cas(did, vec![], vec![Op::put(&name, Some(encode(&row).map_err(err)?))]).await.map_err(err)?;
        let commit = |guards: [Cond; 2], op| {
            app.private_cas(did, guards.into(), vec![op, Op::put("test/tombstone", Some(Bytes::new()))])
        };
        assert!(!commit(guards, op).await.map_err(err)?.applied);
        assert!(app.get_private(did, "test/tombstone").await.map_err(err)?.is_none());
        let (guards, op) = bind.disconnect_ops(app, &c, digest, None).await.map_err(err)?;
        assert!(commit(guards, op).await.map_err(err)?.applied);
        assert!(bind.guard(app, &c, digest).await.is_err());
        let pin = Some((1, bind.pickup_pin(1, digest).map_err(err)?));
        let (guards, op) = bind.disconnect_ops(app, &c, digest, pin).await.map_err(err)?;
        // A row reappearing after the absence read must defeat the CAS.
        row.expires_at = 0;
        app.private_cas(did, vec![], vec![Op::put(&name, Some(encode(&row).map_err(err)?))]).await.map_err(err)?;
        assert!(!commit(guards, op).await.map_err(err)?.applied);
        assert!(bind.guard(app, &c, digest).await.is_err());
        let (guards, op) = bind.disconnect_ops(app, &c, digest, pin).await.map_err(err)?;
        assert!(commit(guards, op).await.map_err(err)?.applied);
        assert!(app.get_private(did, &name).await.map_err(err)?.is_none());
        control.guard(app, &c, independent).await.map_err(err)?;
        Ok(())
    }
}

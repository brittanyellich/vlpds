//! Private adapter boundary. Never accept a device cookie from the host.
//! The trusted callback resolves the device ID and OAuth commitment server-side.
use super::*;
use crate::agent_app_receipts::Outcome;
use crate::agent_session_fence as fence;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};

const DAY: u64 = 86400;
const MAX: u64 = 90 * DAY;
const IDLE: u64 = 30 * DAY;
const ACCESS: u64 = 3600;

pub(super) fn dedicated_key(host: &[u8; 32], receipts: &[u8; 32]) -> XResult<()> {
    if host == receipts || host == &[0; 32] || receipts == &[0; 32] {
        return Err(deny());
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Family {
    // Old unbound rows are readable only to retire them. Never infer a session by DID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    participant: Option<ParticipantSession>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pickup_pin: Option<[u8; 32]>,
    #[serde(default)]
    withheld: bool,
    terms: Terms,
    issued: u64,
    active: u64,
    access: String,
    refresh: String,
}

// Opaque to callers. Only the confidential adapter transports these values.
pub struct ChatTokens {
    pub family: u128,
    pub access: String,
    pub refresh: String,
    pub expires_at: u64,
}
// A locator is never authority. Old locators expire independently and
// cannot pass the live family check after rotation, disconnect or stop.
pub(crate) const LOCATORS: &str = "agent-access/v1/chat-locator/";
fn locator(session: &str) -> String {
    format!("{LOCATORS}{}", hex::encode(Sha256::digest(session.as_bytes())))
}
impl ChatTokens {
    fn index(&self, guards: &mut Vec<Cond>, ops: &mut Vec<Op>) -> XResult<()> {
        let key = locator(&self.access);
        guards.push(Cond::eq(&key, None));
        ops.push(Op::put(key, Some(encode(&(format!("{:032x}", self.family), self.expires_at))?)));
        Ok(())
    }
}
fn path(id: u128) -> String {
    format!("agent-access/v1/chat/{id:032x}")
}
// Covers withheld grants too. Delete only expired payloads, never the
// independent family barrier or revocation tombstone.
pub(crate) fn expired_grant(agent: &str, raw: &[u8], now: u64) -> Option<bool> {
    let row: Family = serde_json::from_slice(raw).ok()?;
    if row.terms.pilot.agent != agent || row.active < row.issued || row.active > now {
        return None;
    }
    Some(now - row.issued >= MAX || now - row.active >= IDLE || (row.withheld && now - row.active >= 300))
}

/// Private transport response. Every field comes from the authorized row.
/// Never cache or issue this as a token. Compare against the stored approval
/// before opening the encrypted participant connection. Time is Unix ms.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatAuthorization {
    did: String,
    family: String,
    digest: String,
    oauth: String,
    expires_at: u64,
}

impl Family {
    fn authorization(&self, id: u128, now: u64) -> XResult<ChatAuthorization> {
        let end = self.deadline(now)?.min(self.active.checked_add(ACCESS).ok_or_else(deny)?);
        if self.participant.is_none() || self.withheld || now >= end || self.terms.oauth_request == [0; 32] {
            return Err(deny());
        }
        Ok(ChatAuthorization {
            did: self.terms.pilot.agent.clone(),
            family: format!("{id:032x}"),
            digest: B64.encode(self.terms.digest()?),
            oauth: B64.encode(self.terms.oauth_request),
            expires_at: end.checked_mul(1000).ok_or_else(deny)?,
        })
    }

    fn deadline(&self, now: u64) -> XResult<u64> {
        let end = self.issued.checked_add(MAX).ok_or_else(deny)?;
        let idle = self.active.checked_add(IDLE).ok_or_else(deny)?;
        if self.active < self.issued || now < self.active || now >= end.min(idle) {
            return Err(deny());
        }
        Ok(end)
    }
    fn rotate(&mut self, id: u128, now: u64) -> XResult<ChatTokens> {
        let end = self.deadline(now)?;
        let access = B64.encode(rand::random::<[u8; 32]>());
        let refresh = hex::encode(rand::random::<[u8; 32]>());
        self.active = now;
        self.access = store::hash_secret(&access);
        self.refresh = store::hash_secret(&refresh);
        Ok(ChatTokens { family: id, access, refresh, expires_at: end.min(now.saturating_add(ACCESS)) })
    }
}

impl Controller {
    pub(super) async fn disconnect(&self, app: &App, id: u128) -> XResult<()> {
        self.disconnect_if(app, id, None).await
    }

    async fn disconnect_if(&self, app: &App, id: u128, cleanup: Option<&Family>) -> XResult<()> {
        let agent = &self.pilot.agent;
        let raw = app.get_private(agent, &path(id)).await?.ok_or_else(deny)?;
        let mut row: Family = serde_json::from_slice(&raw).map_err(|_| deny())?;
        let mut guards = Vec::new();
        if let Some(expected) = cleanup {
            // Internal rollback only. Stop or owner change must not block
            // deletion of this exact adopted row. No client-supplied selector.
            let mut candidate: Family = serde_json::from_slice(&raw).map_err(|_| deny())?;
            candidate.withheld = expected.withheld;
            if encode(&candidate)? != encode(expected)? {
                return Err(deny());
            }
        } else {
            let (guard, inc) = review_barrier(app, agent, &self.pilot.owner).await?;
            if row.terms.incarnation != inc {
                return Err(deny());
            }
            guards.push(guard);
        }
        if row.terms.pilot != self.pilot || row.terms.client != self.client || row.terms.resource != self.resource {
            return Err(deny());
        }
        let marker = fence::key(id);
        let prior = app.get_private(agent, &marker).await?.ok_or_else(deny)?;
        // Replay may have fenced the family without deleting its OAuth session.
        let already_fenced = prior.is_empty();
        guards.extend([Cond::eq(&marker, Some(prior)), Cond::eq(path(id), Some(raw))]);
        let mut ops = vec![Op::put(marker, Some(Bytes::new()))];
        if let Some(participant) = row.participant.take() {
            let (session, delete) = participant
                .disconnect_ops(app, self, row.terms.oauth_request, row.pickup_pin.take().map(|pin| (id, pin)))
                .await?;
            guards.extend(session);
            ops.push(delete);
            // A completed transaction retires the mapping. A retry never
            // needs to treat an absent, unverified session as a successful delete.
            ops.push(Op::put(path(id), Some(encode(&row)?)));
        }
        if !already_fenced {
            ops.push(controls::event(agent, Outcome::Disconnected)?);
        }
        if !app.private_cas(agent, guards, ops).await?.applied {
            return Err(deny());
        }
        Ok(())
    }

    // The owner epoch is non-repeating. Bracket the agent CAS with owner
    // checks so a rotation during the write prevents release of its result.
    async fn confirm_owner(app: &App, t: &Terms) -> XResult<()> {
        if !app.private_cas(&t.pilot.owner, vec![server::auth_epoch_cond(&t.owner_epoch)], vec![]).await?.applied {
            return Err(deny());
        }
        Ok(())
    }

    async fn authority(&self, app: &App, t: &Terms) -> XResult<Vec<Cond>> {
        let p = &self.pilot;
        if t.pilot != *p
            || t.client != self.client
            || t.resource != self.resource
            || t.redirect != self.redirect
            || t.policy != POLICY
            || internal::account_anywhere(app, &p.owner).await?.status.is_some()
            || !matches!(observe(app, &p.agent, &p.owner).await.status, PairStatus::Verified { .. })
        {
            return Err(deny());
        }
        let (mut guards, inc) = self.binding(app).await?;
        if inc != t.incarnation || server::auth_epoch(app, &p.owner).await? != t.owner_epoch {
            return Err(deny());
        }
        guards.push(server::auth_epoch_cond(&t.agent_epoch));
        Ok(guards)
    }

    pub async fn redeem(
        &self,
        app: &App,
        digest: [u8; 32],
        pickup_secret: [u8; 32],
        oauth: [u8; 32],
    ) -> XResult<ChatTokens> {
        let agent = &self.pilot.agent;
        let raw = app.get_private(agent, SLOT).await?.ok_or_else(deny)?;
        let review: Review = serde_json::from_slice(&raw).map_err(|_| deny())?;
        let t = &review.terms;
        if !review.ready
            || review.proposed != Some(true)
            || !t.current()
            || pickup_secret == [0; 32]
            || Sha256::digest(pickup_secret)[..] != t.pickup
            || t.digest()? != digest
            || t.oauth_request != oauth
        {
            return Err(deny());
        }
        let guards = self.authority(app, t).await?;
        self.consume(app, raw, review, guards).await
    }

    async fn consume(&self, app: &App, raw: Bytes, review: Review, mut guards: Vec<Cond>) -> XResult<ChatTokens> {
        let t = &review.terms;
        let participant = review.participant.ok_or_else(deny)?;
        guards.push(participant.guard(app, self, t.oauth_request).await?);
        let name = format!("agent-access/v1/used/{}", hex::encode(t.digest()?));
        let owner = &self.pilot.owner;
        let agent = &self.pilot.agent;
        let seal = "agent-access/v1/chat-seal";
        let completed = app.get_private(owner, &name).await?.ok_or_else(deny)?;
        let (state, expiry, device): (&str, u64, &str) = serde_json::from_slice(&completed).map_err(|_| deny())?;
        if state != "completed" || expiry != t.expires || !store::valid_device_id(device) {
            return Err(deny());
        }
        let partition = format!("oauth:dev:{device}");
        if app.get_private(&partition, seal).await?.as_ref() != Some(&raw) {
            return Err(deny());
        }
        let (browser, snapshot) = store::get_device_raw(app, device).await.map_err(|_| deny())?.ok_or_else(deny)?;
        if browser.id != device || !oauth::device_accounts(app, &browser).await.iter().any(|(did, _)| did == owner) {
            return Err(deny());
        }
        // Burn both proofs before issuing. Partial failure requires a fresh review.
        if !app
            .private_cas(
                &partition,
                vec![Cond::eq(seal, Some(raw.clone())), Cond::eq("oauth/dev", Some(snapshot))],
                vec![Op::put(seal, None)],
            )
            .await?
            .applied
            || !app
                .private_cas(
                    owner,
                    vec![server::auth_epoch_cond(&t.owner_epoch), Cond::eq(&name, Some(completed))],
                    vec![Op::put(name, None)],
                )
                .await?
                .applied
        {
            return Err(deny());
        }
        let now = server::now_secs();
        if !t.current() {
            return Err(deny());
        }
        let id = rand::random();
        let mut row = Family {
            pickup_pin: Some(participant.pickup_pin(id, t.oauth_request)?),
            participant: Some(participant),
            withheld: true,
            terms: review.terms,
            issued: now,
            active: now,
            access: String::new(),
            refresh: String::new(),
        };
        let tokens = row.rotate(id, now)?;
        guards.extend([Cond::eq(SLOT, Some(raw)), Cond::eq(path(id), None), Cond::eq(fence::key(id), None)]);
        let marker = fence::begin(app, agent).await?.prior;
        let mut ops =
            vec![Op::put(SLOT, None), Op::put(path(id), Some(encode(&row)?)), Op::put(fence::key(id), Some(marker))];
        tokens.index(&mut guards, &mut ops)?;
        if !app.private_cas(agent, guards, ops).await?.applied {
            return Err(deny());
        }
        self.release(app, id, row, Outcome::Issued).await?;
        Ok(tokens)
    }

    // A crash before release leaves an unusable row for bounded cleanup.
    // Never overwrite a concurrent disconnect or a newer rotation.
    async fn release(&self, app: &App, id: u128, mut row: Family, outcome: Outcome) -> XResult<()> {
        let result = self.try_release(app, id, &mut row, outcome).await;
        if result.is_err() {
            // The withheld CAS already adopted this exact session. A failed
            // owner check on either side of release must retire it as well.
            // Never clean up a successor rotation.
            self.disconnect_if(app, id, Some(&row)).await?;
        }
        result
    }

    async fn try_release(&self, app: &App, id: u128, row: &mut Family, outcome: Outcome) -> XResult<()> {
        let agent = &self.pilot.agent;
        let expected = Cond::eq(path(id), Some(encode(row)?));
        Self::confirm_owner(app, &row.terms).await?;
        let (barrier, inc) = review_barrier(app, agent, &self.pilot.owner).await?;
        if inc != row.terms.incarnation || !row.withheld {
            return Err(deny());
        }
        let marker = fence::begin(app, agent).await?.prior;
        let guards = vec![
            expected,
            row.participant.as_ref().ok_or_else(deny)?.guard(app, self, row.terms.oauth_request).await?,
            barrier,
            server::auth_epoch_cond(&row.terms.agent_epoch),
            Cond::eq(fence::key(id), Some(marker)),
        ];
        row.withheld = false;
        let ops = vec![Op::put(path(id), Some(encode(row)?)), controls::event(agent, outcome)?];
        if !app.private_cas(agent, guards, ops).await?.applied {
            return Err(deny());
        }
        Self::confirm_owner(app, &row.terms).await
    }

    async fn family(&self, app: &App, id: u128) -> XResult<(Family, Vec<Cond>)> {
        let agent = &self.pilot.agent;
        let raw = app.get_private(agent, &path(id)).await?.ok_or_else(deny)?;
        let row: Family = serde_json::from_slice(&raw).map_err(|_| deny())?;
        if row.withheld {
            return Err(deny());
        }
        let mut guards = self.authority(app, &row.terms).await?;
        guards.push(row.participant.as_ref().ok_or_else(deny)?.guard(app, self, row.terms.oauth_request).await?);
        let marker = fence::begin(app, agent).await?.prior;
        guards.extend([Cond::eq(path(id), Some(raw)), Cond::eq(fence::key(id), Some(marker))]);
        Ok((row, guards))
    }

    pub async fn refresh(&self, app: &App, id: u128, token: &str) -> XResult<ChatTokens> {
        let agent = &self.pilot.agent;
        let (mut row, mut guards) = self.family(app, id).await?;
        let digest = store::hash_secret(token);
        let spent = format!("agent-access/v1/spent/{id:032x}/{digest}");
        if app.get_private(agent, &spent).await?.is_some() {
            fence::revoke_connection(app, agent, id).await?;
            return Err(deny());
        }
        if row.refresh != digest {
            return Err(deny());
        }

        row.withheld = true;
        let tokens = row.rotate(id, server::now_secs())?;
        let mut ops = vec![Op::put(path(id), Some(encode(&row)?)), Op::put(&spent, Some(encode(&row.issued)?))];
        tokens.index(&mut guards, &mut ops)?;
        if !app.private_cas(agent, guards, ops).await?.applied {
            if app.get_private(agent, &spent).await?.is_some() {
                fence::revoke_connection(app, agent, id).await?;
            }
            return Err(deny());
        }
        self.release(app, id, row, Outcome::Refreshed).await?;
        Ok(tokens)
    }

    /// Resolve only a hash of the opaque handle. Never accept a caller-selected family.
    pub async fn authorize_session(&self, app: &App, session: &str, action: &str) -> XResult<ChatAuthorization> {
        if !participant(action) || session.len() != 43 || B64.encode(transport::bytes::<32>(session)?) != session {
            return Err(deny());
        }
        let raw = app.get_private(&self.pilot.agent, &locator(session)).await?.ok_or_else(deny)?;
        let (family, expiry): (&str, u64) = serde_json::from_slice(&raw).map_err(|_| deny())?;
        let id = u128::from_str_radix(family, 16).map_err(|_| deny())?;
        if expiry <= server::now_secs() || family != format!("{id:032x}") {
            return Err(deny());
        }
        self.authorize(app, id, session, action).await
    }

    /// Room membership remains a separate mandatory check in Chat.
    pub async fn authorize(&self, app: &App, id: u128, token: &str, action: &str) -> XResult<ChatAuthorization> {
        if !participant(action) {
            return Err(deny());
        }
        let (row, guards) = self.family(app, id).await?;
        let now = server::now_secs();
        row.deadline(now)?;
        if now - row.active >= ACCESS
            || row.access != store::hash_secret(token)
            || !app.private_cas(&self.pilot.agent, guards, vec![]).await?.applied
        {
            return Err(deny());
        }
        Self::confirm_owner(app, &row.terms).await?;
        row.authorization(id, server::now_secs())
    }
}
fn participant(action: &str) -> bool {
    matches!(action, "list_rooms" | "start" | "history" | "send")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_mounted_fixture::common::TestServer;

    fn terms() -> Terms {
        let created = server::now_secs();
        Terms {
            pilot: Pilot {
                owner: "did:web:owner.example".into(),
                agent: "did:web:agent.example".into(),
                host_spki_sha256: [1; 32],
            },
            client: "https://chat.example/client".into(),
            resource: "https://chat.example".into(),
            redirect: "https://chat.example/return".into(),
            policy: POLICY.into(),
            id: [2; 32],
            pickup: [3; 32],
            oauth_request: [4; 32],
            incarnation: [5; 32],
            owner_epoch: String::new(),
            agent_epoch: String::new(),
            created,
            expires: created + 300,
        }
    }

    #[test]
    fn limits_rotation_and_preflight() {
        assert!(dedicated_key(&[1; 32], &[1; 32]).is_err());
        assert!(dedicated_key(&[1; 32], &[0; 32]).is_err());
        assert!(dedicated_key(&[1; 32], &[2; 32]).is_ok());
        for action in ["join", "admin", "invite", "delete", "send.admin", ""] {
            assert!(!participant(action));
        }
        for action in ["list_rooms", "start", "history", "send"] {
            assert!(participant(action));
        }
        let mut row = Family {
            pickup_pin: None,
            participant: Some(
                ParticipantSession::new(
                    crate::oauth::util::random_id("iris:", 32),
                    crate::oauth::util::random_id("ses-", 16),
                )
                .map_err(|e| e.message)
                .unwrap(),
            ),
            withheld: false,
            terms: terms(),
            issued: 1,
            active: 1,
            access: String::new(),
            refresh: String::new(),
        };
        row.withheld = true;
        let staged = encode(&row).map_err(|e| e.message).unwrap();
        assert_eq!(expired_grant(&row.terms.pilot.agent, &staged, 300), Some(false));
        assert_eq!(expired_grant(&row.terms.pilot.agent, &staged, 301), Some(true));
        row.withheld = false;
        let first = row.rotate(1, 1).map_err(|e| e.message).unwrap();
        assert_eq!(first.expires_at, 3601);
        let mut legacy = serde_json::to_value(&row).unwrap();
        legacy.as_object_mut().unwrap().remove("participant");
        assert_eq!(expired_grant(&row.terms.pilot.agent, &serde_json::to_vec(&legacy).unwrap(), MAX + 1), Some(true));
        assert!(serde_json::from_value::<Family>(legacy).unwrap().authorization(1, 1).is_err());
        let facts = row.authorization(1, 1).map_err(|e| e.message).unwrap();
        assert_eq!(
            serde_json::to_value(facts).unwrap(),
            serde_json::json!({
                "did":row.terms.pilot.agent,"family":format!("{:032x}",1),"expiresAt":3601000,
                "digest":B64.encode(row.terms.digest().map_err(|e|e.message).unwrap()),"oauth":B64.encode([4;32])
            })
        );
        assert!(row.authorization(1, 3601).is_err());
        row.withheld = true;
        assert!(row.authorization(1, 1).is_err());
        row.withheld = false;
        assert!(row.rotate(1, 1 + IDLE).is_err());
        for day in [29, 58, 87] {
            let next = row.rotate(1, 1 + day * DAY).map_err(|e| e.message).unwrap();
            assert_ne!(first.refresh, next.refresh);
            assert_ne!(first.access, next.access);
        }
        assert_eq!(row.rotate(1, MAX).map_err(|e| e.message).unwrap().expires_at, MAX + 1);
        assert_eq!(row.authorization(1, MAX).map_err(|e| e.message).unwrap().expires_at, (MAX + 1) * 1000);
        assert!(row.rotate(1, MAX + 1).is_err());
    }

    #[tokio::test]
    async fn matched_records_consumed_once() -> Result<(), String> {
        exercise_disconnect(false).await
    }
    #[tokio::test]
    async fn disconnect_after_external_deletion() -> Result<(), String> {
        exercise_disconnect(true).await
    }
    async fn exercise_disconnect(deleted: bool) -> Result<(), String> {
        let s = TestServer::spawn().await;
        let app = &s.app;
        let mut t = terms();
        t.pilot.owner = s.create_account("principal").await.did;
        let owner = t.pilot.owner.clone();
        let agent = t.pilot.agent.clone();
        let key = [7; 32];
        t.pilot.host_spki_sha256 = Sha256::digest(
            [&[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00][..], &key].concat(),
        )
        .into();
        let err = |e: XrpcError| e.message;
        let c = Controller {
            #[cfg(unix)]
            enrollment: super::super::transport::enrollment::Enrollment::new(key),
            pilot: t.pilot.clone(),
            issuer: "https://pds.example".into(),
            host: HostPolicy::new(&owner, &agent, "https://pds.example", key, t.pilot.host_spki_sha256).map_err(err)?,
            client: t.client.clone(),
            resource: t.resource.clone(),
            redirect: t.redirect.clone(),
        };
        fence::initialize(app, &owner, &agent).await.map_err(err)?;
        t.incarnation = review_barrier(app, &agent, &owner).await.map_err(err)?.1;
        t.owner_epoch = server::auth_epoch(app, &owner).await.map_err(err)?;
        t.agent_epoch = server::auth_epoch(app, &agent).await.map_err(err)?;
        use crate::oauth::{
            client::ClientAuth,
            util::{now_secs, random_id},
        };
        let did = agent.as_str();
        let scope="atproto space:chat.atagents.roomSpace?authority=*&action=read space:chat.atagents.roomSpace?authority=*&collection=chat.atagents.message&action=create";
        let row = store::Session {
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

        let participant = ParticipantSession::new(random_id("iris:", 32), row.id.clone()).map_err(err)?;
        t.oauth_request = participant.commitment(&c.issuer, &row).map_err(err)?;
        app.private_cas(did, vec![], vec![Op::put(store::session_key(&row.id), Some(encode(&row).map_err(err)?))])
            .await
            .map_err(err)?;
        let review = Review { terms: t, ready: true, proposed: Some(true), participant: Some(participant.clone()) };
        let raw = encode(&review).map_err(err)?;
        app.private_cas(&agent, vec![], vec![Op::put(SLOT, Some(raw.clone()))]).await.map_err(err)?;
        let attempt = || async {
            let guard = review_barrier(app, &agent, &owner).await?.0;
            c.consume(
                app,
                raw.clone(),
                serde_json::from_slice(&raw).unwrap(),
                vec![guard, server::auth_epoch_cond(&review.terms.agent_epoch)],
            )
            .await
        };
        assert!(attempt().await.is_err());
        c.consume_owner(app, &review.terms).await.map_err(err)?;
        c.complete_owner(app, &review.terms, "dev-test").await.map_err(err)?;
        assert!(attempt().await.is_err());
        app.private_cas("oauth:dev:dev-test", vec![], vec![Op::put("agent-access/v1/chat-seal", Some(raw.clone()))])
            .await
            .map_err(err)?;
        let mut device = store::Device { id: "dev-test".into(), ..Default::default() };
        assert!(store::put_device(app, &device).await.is_ok());
        assert!(attempt().await.is_err(), "a seal alone cannot survive device sign-out");
        device.accounts.push(store::DeviceAccount {
            did: owner.clone(),
            authenticated_at: crate::oauth::util::now_secs(),
            auth_epoch: review.terms.owner_epoch.clone(),
            auth_cred: None,
            app_handoff_until: 0,
        });
        assert!(store::put_device(app, &device).await.is_ok());
        let (a, b) = tokio::join!(attempt(), attempt());
        assert_ne!(a.is_ok(), b.is_ok());
        let tokens = a.or(b).map_err(err)?;
        fence::check(app, &agent, tokens.family).await.map_err(err)?;
        assert!(attempt().await.is_err());
        assert!(app.get_private(&agent, SLOT).await.map_err(err)?.is_none());
        let issued = app.get_private(&agent, &path(tokens.family)).await.map_err(err)?.unwrap();
        // Even a damaged stored SID cannot turn absence into a successful revoke.
        let mut wrong: serde_json::Value = serde_json::from_slice(&issued).unwrap();
        wrong["participant"]["sid"] = random_id("ses-", 16).into();
        app.private_cas(did, vec![], vec![Op::put(path(tokens.family), Some(encode(&wrong).map_err(err)?))])
            .await
            .map_err(err)?;
        assert!(c.disconnect(app, tokens.family).await.is_err());
        fence::check(app, did, tokens.family).await.map_err(err)?;
        assert!(app.get_private(did, &store::session_key(&row.id)).await.map_err(err)?.is_some());
        app.private_cas(did, vec![], vec![Op::put(path(tokens.family), Some(issued.clone()))]).await.map_err(err)?;
        crate::xrpc::agent_chat::write_ordering::OwnerJournal::close_browser_enrollment(
            app,
            did,
            &store::session_key(&row.id),
        )
        .await
        .map_err(err)?;
        if deleted {
            app.private_cas(did, vec![], vec![Op::put(store::session_key(&row.id), None)]).await.map_err(err)?;
            assert!(app.get_private(did, &store::session_key(&row.id)).await.map_err(err)?.is_none());
            let mut legacy: Family = serde_json::from_slice(&issued).unwrap();
            legacy.pickup_pin = None;
            app.private_cas(did, vec![], vec![Op::put(path(tokens.family), Some(encode(&legacy).map_err(err)?))])
                .await
                .map_err(err)?;
            assert!(c.disconnect(app, tokens.family).await.is_err());
            fence::check(app, did, tokens.family).await.map_err(err)?;
            app.private_cas(did, vec![], vec![Op::put(path(tokens.family), Some(issued.clone()))])
                .await
                .map_err(err)?;
        }
        let before = review_barrier(app, &agent, &owner).await.map_err(err)?.1;
        c.disconnect(app, tokens.family).await.map_err(err)?;
        c.disconnect(app, tokens.family).await.map_err(err)?;
        assert!(fence::check(app, &agent, tokens.family).await.is_err());
        assert_eq!(review_barrier(app, &agent, &owner).await.map_err(err)?.1, before);
        use crate::xrpc::agent_history::{purge, History};
        let later = server::now_secs() + MAX;
        for (kind, count) in [(History::Grants, 1), (History::Receipts, 2)] {
            assert_eq!(purge(app, &agent, later, kind, None).await.map_err(err)?.removed, count);
            assert_eq!(purge(app, &agent, later, kind, None).await.map_err(err)?.removed, 0);
        }
        assert_eq!(app.get_private(&agent, &fence::key(tokens.family)).await.map_err(err)?, Some(Bytes::new()));
        app.private_cas(&owner, vec![], vec![server::new_auth_epoch_op()]).await.map_err(err)?;
        assert!(Controller::confirm_owner(app, &review.terms).await.is_err());
        let mut pending: Family = serde_json::from_slice(&issued).unwrap();
        pending.withheld = true;
        let id = rand::random();
        pending.pickup_pin = Some(participant.pickup_pin(id, pending.terms.oauth_request).map_err(err)?);
        let mut unrelated = row.clone();
        unrelated.id = random_id("ses-", 16);
        unrelated.dpop_jkt = B64.encode([9; 32]);
        app.private_cas(
            did,
            vec![],
            vec![
                Op::put(store::session_key(&unrelated.id), Some(encode(&unrelated).map_err(err)?)),
                Op::put(store::session_key(&row.id), Some(encode(&row).map_err(err)?)),
                Op::put(path(id), Some(encode(&pending).map_err(err)?)),
                Op::put(fence::key(id), Some(fence::begin(app, did).await.map_err(err)?.prior)),
            ],
        )
        .await
        .map_err(err)?;
        // Owner proof and active barrier are both gone at release.
        fence::stop(app, &Credentials::Session { did: owner.clone() }, did).await.map_err(err)?;
        assert!(c.release(app, id, pending, Outcome::Issued).await.is_err());
        assert!(app.get_private(did, &store::session_key(&row.id)).await.map_err(err)?.is_none());
        assert!(app.get_private(did, &store::session_key(&unrelated.id)).await.map_err(err)?.is_some());
        assert!(fence::check(app, did, id).await.is_err());
        crate::server::shutdown(app).await;
        Ok(())
    }
}

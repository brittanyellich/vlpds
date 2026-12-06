//! Opt-in browser access to server-pinned private rooms. Browser login
//! selects a human DID, and a separate exact-Space grant performs I/O.

use super::{credentials, oauth_client::LoopbackOAuth, runtime::Session, valid_id, App, Binding, SessionScope};
use crate::xrpc::{
    agent_dispatch::{resolve_mode, verify_participant, Grant},
    agent_provisioning::active_owner,
    authn::{Auth, Credentials},
    internal,
    space::Space,
    space_policy, XResult, XrpcError,
};
use axum::{
    extract::{Query, State},
    http::{header, HeaderValue, StatusCode},
    response::Response,
    routing::{get, post},
    Extension, Json, Router,
};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

#[derive(Clone)]
pub struct Room {
    id: String,
    title: String,
    space: String,
    owner: String,
    humans: Vec<String>,
    agents: Vec<(String, String)>,
    history_agents: Vec<String>,
}

impl Room {
    pub fn new(
        id: &str,
        title: &str,
        space: &str,
        humans: Vec<String>,
        agents: Vec<(String, String)>,
    ) -> anyhow::Result<Self> {
        let space = Space::parse(space).map_err(|error| anyhow::anyhow!(error.message))?;
        anyhow::ensure!(valid_id(id) && valid_id(&space.skey), "Invalid room identifier");
        anyhow::ensure!(!title.trim().is_empty() && title.len() <= 128, "Invalid room title");
        anyhow::ensure!(
            (1..=16).contains(&humans.len())
                && (1..=16).contains(&agents.len())
                && humans.iter().all(|did| vlatproto::syntax::valid_did(did) && did != &space.authority)
                && agents.iter().all(|(did, _)| vlatproto::syntax::valid_did(did) && !humans.contains(did)),
            "Expected separate browser and MCP agent author DIDs"
        );
        let history_agents = agents.iter().map(|(agent, _)| agent.clone()).collect();
        Ok(Self {
            id: id.into(),
            title: title.into(),
            space: space.uri,
            owner: space.authority,
            humans,
            agents,
            history_agents,
        })
    }

    fn binding(&self, did: &str) -> Binding {
        Binding { agent: did.into(), space: self.space.clone() }
    }

    async fn allows(&self, app: &App, did: &str) -> bool {
        if !self.humans.iter().any(|human| human == did) {
            return false;
        }
        let Ok(space) = Space::parse(&self.space) else { return false };
        let Ok(row) = space_policy::live_space(app, &space).await else { return false };
        matches!(row.policy, crate::space::rows::Policy::Member { public_read: false, public_write: false, .. })
            && internal::account_anywhere(app, did).await.is_ok_and(|account| account.status.is_none())
            && space_policy::authorize_repo(app, &space, &row, Some(did), "read", None).await.is_ok_and(|ok| ok)
            && space_policy::authorize_repo(app, &space, &row, Some(did), "write", None).await.is_ok_and(|ok| ok)
    }
}

#[derive(Clone)]
pub struct Mount {
    rooms: Arc<Vec<Room>>,
    issuer: String,
    resource: String,
    oauth: LoopbackOAuth,
    room_setup: bool,
}

fn unavailable() -> XrpcError {
    XrpcError { status: StatusCode::NOT_FOUND, error: "RoomUnavailable".into(), message: "Room unavailable".into() }
}

impl Mount {
    pub fn new(issuer: &str, resource: &str, oauth: LoopbackOAuth, rooms: Vec<Room>) -> anyhow::Result<Self> {
        anyhow::ensure!(
            rooms
                .iter()
                .enumerate()
                .all(|(i, room)| rooms[..i].iter().all(|prior| { prior.id != room.id && prior.space != room.space })),
            "Duplicate room ID or Space"
        );
        Ok(Self { rooms: Arc::new(rooms), issuer: issuer.into(), resource: resource.into(), oauth, room_setup: false })
    }

    /// Opt-in for locally qualifying the owner review flow.
    pub fn with_room_setup(mut self) -> Self {
        self.room_setup = true;
        self
    }

    pub(in crate::xrpc) async fn admitted_room_history(
        &self,
        app: &App,
        space: &str,
        grant: Grant<'_>,
        agents: &[String],
    ) -> Option<(String, Vec<String>)> {
        if grant.issuer != self.issuer || grant.resource != self.resource {
            return None;
        }
        let room = if let Some(room) = self.rooms.iter().find(|room| room.space == space) {
            room.clone()
        } else if self.room_setup {
            let (_, drafts) = setup_drafts(app, grant.owner).await.ok()?;
            let (id, draft) = drafts
                .iter()
                .find(|(id, _)| setup_space(grant.owner, id).is_ok_and(|candidate| candidate.uri == space))?;
            self.active_setup_room(app, grant.owner, id, draft).await.ok()??
        } else {
            return None;
        };
        if room.owner != grant.owner
            || !room.agents.iter().any(|(_, id)| id == grant.id)
            || !agents.iter().all(|did| room.agents.iter().any(|(agent, _)| agent == did))
        {
            return None;
        }
        Some((room.title.clone(), self.repositories(app, &room).await))
    }

    async fn setup_room(&self, app: &App, owner: &str, id: &str, draft: &SetupDraft) -> XResult<Room> {
        let space = setup_space(owner, id)?.uri;
        let binding = Binding { agent: owner.into(), space: space.clone() };
        let mut room = Room {
            id: id.into(),
            title: draft.title.clone(),
            space,
            owner: owner.into(),
            humans: std::iter::once(owner.to_owned()).chain(draft.humans.iter().cloned()).collect(),
            agents: Vec::new(),
            history_agents: draft.agents.clone(),
        };
        let template = Grant { issuer: &self.issuer, resource: &self.resource, owner, id: "" };
        for id in crate::xrpc::agent_grant_recovery::participant_grants(app, template, &binding).await? {
            let grant = Grant { id: &id, ..template };
            if let Some(binding) = resolve_mode(app, grant, true).await {
                if binding.space == room.space
                    && draft.agents.contains(&binding.agent)
                    && credentials::is_subject_enrolled(app, &binding.agent, &binding).await?
                {
                    room.agents.push((binding.agent, id));
                }
            }
        }
        Ok(room)
    }

    async fn active_setup_room(&self, app: &App, owner: &str, id: &str, draft: &SetupDraft) -> XResult<Option<Room>> {
        if app.get_private(owner, &active_row(id)).await?.is_none() {
            return Ok(None);
        }
        let room = self.setup_room(app, owner, id, draft).await?;
        if !room.allows(app, owner).await || !credentials::is_subject_enrolled(app, owner, &room.binding(owner)).await?
        {
            return Ok(None);
        }
        Ok(Some(room))
    }

    async fn room(&self, app: &App, did: &str, id: &str) -> XResult<Room> {
        if let Some(room) = self.rooms.iter().find(|room| room.id == id) {
            return if room.allows(app, did).await { Ok(room.clone()) } else { Err(unavailable()) };
        }
        if self.room_setup && valid_id(id) {
            let (_, drafts) = setup_drafts(app, did).await?;
            if let Some(draft) = drafts.get(id) {
                return self.active_setup_room(app, did, id, draft).await?.ok_or_else(unavailable);
            }
        }
        Err(unavailable())
    }

    async fn browser_room(&self, app: &App, did: &str, id: &str, owner: Option<String>) -> XResult<Room> {
        let Some(owner) = owner else { return self.room(app, did, id).await };
        if !self.room_setup {
            return Err(unavailable());
        }
        let invite = RoomInvitation { owner, operation_id: id.to_owned() };
        let (draft, _) = invited_room(app, &invite, did).await?;
        self.active_setup_room(app, &invite.owner, id, &draft).await?.ok_or_else(unavailable)
    }

    /// Trusted local enrollment. Requires an active full browser session
    /// and validates the human's independently approved scoped OAuth grant.
    pub async fn enroll(
        &self,
        app: &App,
        browser: &Credentials,
        room: &str,
        client: &str,
        key: &[u8],
        refresh: &str,
    ) -> XResult<bool> {
        let did = active_owner(app, browser).await?;
        let binding = if self.rooms.iter().any(|pinned| pinned.id == room) {
            self.room(app, &did, room).await?.binding(&did)
        } else if self.room_setup {
            setup_owner_binding(app, &did, room).await?
        } else {
            return Err(unavailable());
        };
        credentials::enroll_subject(app, &binding, client, key, refresh, &did).await
    }

    async fn repositories(&self, app: &App, room: &Room) -> Vec<String> {
        let mut repos = Vec::new();
        for human in &room.humans {
            if room.allows(app, human).await {
                repos.push(human.clone());
            }
        }
        for agent in &room.history_agents {
            if verify_participant(app, &room.owner, &room.binding(agent)).await.is_ok() {
                repos.push(agent.clone());
            }
        }
        repos.sort_unstable();
        repos.dedup();
        repos
    }

    async fn session(&self, app: &Arc<App>, room: &Room, did: &str) -> XResult<Session> {
        let scope = SessionScope::from_binding(room.binding(did)).ok_or_else(unavailable)?;
        // A browser disconnect must not cancel refresh after the durable rotation claim.
        let app = app.clone();
        let oauth = self.oauth.clone();
        tokio::spawn(async move { Session::open_browser(&app, scope, oauth).await })
            .await
            .ok()
            .flatten()
            .ok_or_else(unavailable)
    }

    pub fn routes(&self, app: Arc<App>) -> Router {
        let mut routes = Router::new()
            .route("/xrpc/vlpds.groupChat.listRooms", get(list_rooms))
            .route("/xrpc/vlpds.groupChat.getHistory", get(history))
            .route("/xrpc/vlpds.groupChat.send", post(send));
        if self.room_setup {
            routes = routes
                .route("/xrpc/vlpds.groupChat.listInviteableAgents", get(list_inviteable_agents))
                .route("/xrpc/vlpds.groupChat.getRoomInvitation", get(get_room_invitation))
                .route("/xrpc/vlpds.groupChat.beginInviteeChat", post(begin_invitee_chat))
                .route("/xrpc/vlpds.groupChat.finishInviteeChat", post(finish_invitee_chat))
                .route("/xrpc/vlpds.groupChat.prepareRoom", post(prepare_room))
                .route("/xrpc/vlpds.groupChat.registerRoomManagement", post(register_room_management))
                .route("/xrpc/vlpds.groupChat.createRoomSpace", post(create_room_space))
                .route("/xrpc/vlpds.groupChat.approveRoomMembers", post(approve_room_members))
                .route("/xrpc/vlpds.groupChat.beginOwnerChat", post(begin_owner_chat))
                .route("/xrpc/vlpds.groupChat.finishOwnerChat", post(finish_owner_chat))
                .route("/xrpc/vlpds.groupChat.activateRoom", post(activate_room));
        }
        let routes = crate::xrpc::oauth::with_dpop_layer(routes, &app)
            .with_state(app.clone())
            .layer(Extension(self.clone()))
            .layer(axum::middleware::map_response(|mut response: Response| async {
                response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                response
            }));
        crate::xrpc::with_http_layers(routes, &app)
    }
}

async fn list_rooms(
    State(app): State<Arc<App>>,
    Extension(mount): Extension<Mount>,
    Auth(creds): Auth,
) -> XResult<Json<Value>> {
    let room_list_scope = format!("rpc:vlpds.groupChat.listRooms?aud={}%23group_chat", app.config.service_did);
    let (did, read_only) = match &creds {
        Credentials::OAuth { did, scopes, .. } if scopes.has(&room_list_scope) => {
            if internal::account_anywhere(&app, did).await?.status.is_some() {
                return Err(unavailable());
            }
            (did.clone(), true)
        }
        _ => (active_owner(&app, &creds).await?, false),
    };
    let mut rooms = Vec::new();
    for room in mount.rooms.iter() {
        if room.allows(&app, &did).await {
            rooms.push(json!({"id": room.id, "title": room.title}));
        }
    }
    let mut result = json!({"rooms": rooms});
    if mount.room_setup {
        let (_, drafts) = setup_drafts(&app, &did).await?;
        let mut summaries = BTreeMap::new();
        for (operation, draft) in drafts {
            if !mount.rooms.iter().any(|room| room.id == operation) {
                if let Some(room) = mount.active_setup_room(&app, &did, &operation, &draft).await? {
                    let mut entry = json!({"id": room.id, "title": room.title});
                    if !read_only && !draft.humans.is_empty() {
                        entry["hasHumanInvitees"] = json!(true);
                    }
                    result["rooms"].as_array_mut().ok_or_else(unavailable)?.push(entry);
                    continue;
                }
            }
            if read_only {
                continue;
            }
            let space = setup_space(&did, &operation)?;
            let ready = space_policy::live_space(&app, &space).await.ok().filter(|row| is_setup_policy(&row.policy));
            let submitted = app.get_private(&did, &membership_row(&operation)).await?.is_some();
            let members_added = match &ready {
                Some(row) if submitted => setup_members_present(&app, &space, row, &draft).await?,
                _ => false,
            };
            let active = app.get_private(&did, &active_row(&operation)).await?.is_some();
            let can_authorize_owner_chat = members_added || (active && submitted && ready.is_some());
            let owner_chat_ready = can_authorize_owner_chat
                && credentials::is_subject_enrolled(
                    &app,
                    &did,
                    &Binding { agent: did.clone(), space: space.uri.clone() },
                )
                .await?;
            let mut approved_agents = Vec::new();
            if owner_chat_ready {
                let room = mount.setup_room(&app, &did, &operation, &draft).await?;
                approved_agents
                    .extend(draft.agents.iter().filter(|did| room.agents.iter().any(|(agent, _)| agent == *did)));
            }
            summaries.insert(
                operation,
                json!({
                    "title": draft.title, "agents": draft.agents, "spaceKey": space.skey, "space": space.uri, "spaceCreated": ready.is_some(),
                    "membershipSubmitted": submitted, "membersAdded": members_added, "ownerChatReady": owner_chat_ready,
                    "canAuthorizeOwnerChat": can_authorize_owner_chat, "approvedAgents": approved_agents,
                }),
            );
        }
        if !read_only {
            result["setupDrafts"] = json!(summaries);
            result["mcpResource"] = json!(mount.resource);
            result["humanInvitations"] =
                json!(app.config.preview_oauth_client.as_ref().is_none_or(|client| client.allows_draft_room_humans()));
        }
    }
    Ok(Json(result))
}

const SETUP_ROW: &str = "group-chat:setup-drafts:v1";
const ROOM_SPACE_TYPE: &str = "com.example.mcpchat";

fn setup_space(owner: &str, operation: &str) -> XResult<Space> {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("group-chat-space/v1\0{owner}\0{operation}"));
    let key = format!("room{}", hex::encode(&digest[..16]));
    Space::parse(&format!("{}{owner}/{ROOM_SPACE_TYPE}/{key}", vlatproto::syntax::SPACE_URI_PREFIX))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RoomInvitation {
    owner: String,
    operation_id: String,
}

async fn invited_room(app: &App, invite: &RoomInvitation, subject: &str) -> XResult<(SetupDraft, Space)> {
    if !valid_id(&invite.operation_id) || !vlatproto::syntax::valid_did(&invite.owner) {
        return Err(unavailable());
    }
    let (_, mut drafts) = setup_drafts(app, &invite.owner).await?;
    let draft = drafts
        .remove(&invite.operation_id)
        .filter(|draft| draft.humans.iter().any(|did| did == subject))
        .ok_or_else(unavailable)?;
    if app.get_private(&invite.owner, &active_row(&invite.operation_id)).await?.is_none() {
        return Err(unavailable());
    }
    let space = setup_space(&invite.owner, &invite.operation_id)?;
    let row = space_policy::live_space(app, &space).await.map_err(|_| unavailable())?;
    if !is_setup_policy(&row.policy)
        || !space_policy::authorize_repo(app, &space, &row, Some(subject), "read", None).await?
        || !space_policy::authorize_repo(app, &space, &row, Some(subject), "write", None).await?
    {
        return Err(unavailable());
    }
    Ok((draft, space))
}

async fn get_room_invitation(
    State(app): State<Arc<App>>,
    Auth(creds): Auth,
    Query(invite): Query<RoomInvitation>,
) -> XResult<Json<Value>> {
    let subject = active_owner(&app, &creds).await?;
    let (draft, space) = invited_room(&app, &invite, &subject).await?;
    let binding = Binding { agent: subject.clone(), space: space.uri.clone() };
    let ready = credentials::is_subject_enrolled(&app, &subject, &binding).await?;
    Ok(Json(json!({"title": draft.title, "space": space.uri, "chatReady": ready})))
}

async fn begin_invitee_chat(
    State(app): State<Arc<App>>,
    Extension(mount): Extension<Mount>,
    Auth(creds): Auth,
    Json(invite): Json<RoomInvitation>,
) -> XResult<Json<super::enrollment::Authorization>> {
    let subject = active_owner(&app, &creds).await?;
    let (_, space) = invited_room(&app, &invite, &subject).await?;
    let binding = Binding { agent: subject.clone(), space: space.uri };
    let redirect = browser_consent_redirect(&app, &invite.operation_id);
    super::enrollment::start_browser(&app, &mount.oauth, &subject, &binding, &redirect, &invite.operation_id)
        .await
        .map(Json)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InviteeChatCallback {
    invitation: RoomInvitation,
    state: String,
    issuer: String,
    code: String,
}

async fn finish_invitee_chat(
    State(app): State<Arc<App>>,
    Extension(mount): Extension<Mount>,
    Auth(creds): Auth,
    Json(input): Json<InviteeChatCallback>,
) -> XResult<Json<Value>> {
    let subject = active_owner(&app, &creds).await?;
    let (_, space) = invited_room(&app, &input.invitation, &subject).await?;
    let binding = Binding { agent: subject.clone(), space: space.uri };
    let callback = super::enrollment::Callback { state: &input.state, issuer: &input.issuer, code: &input.code };
    super::enrollment::finish_browser(&app, &mount.oauth, &subject, &binding, callback).await?;
    invited_room(&app, &input.invitation, &subject).await?;
    Ok(Json(json!({"chatReady": true})))
}

async fn list_inviteable_agents(State(app): State<Arc<App>>, Auth(creds): Auth) -> XResult<Json<Value>> {
    let owner = active_owner(&app, &creds).await?;
    if app.config.preview_oauth_client.as_ref().is_some_and(|client| !client.allows_draft_room_owner(&owner)) {
        return Err(unavailable());
    }
    let generation = app.repo_gen(&owner).await?;
    let prefix = crate::state::record_key(&owner, generation, "link.ident.endorsement/");
    let end = vlsync_store::keys::prefix_end(&prefix);
    let partition = app.partition(&owner)?;
    let mut records = partition.db.scan(prefix.clone()..end).await.map_err(XrpcError::from_err)?;
    let rows = records.next_batch(32).await.map_err(XrpcError::from_err)?;
    let candidates: Vec<_> = rows
        .iter()
        .filter_map(|row| {
            let did = std::str::from_utf8(&row.key[prefix.len()..]).ok()?;
            (vlatproto::plc::valid_plc_did(did)
                && app
                    .config
                    .preview_oauth_client
                    .as_ref()
                    .is_none_or(|client| client.allows_draft_room_agent(&owner, did)))
            .then(|| did.to_owned())
        })
        .collect();
    let agents: Vec<_> = futures::stream::iter(candidates)
        .map(|did| {
            let app = &app;
            let owner = &owner;
            async move {
                let account = internal::account_anywhere(app, &did).await.ok()?;
                if account.status.is_some()
                    || !matches!(
                        crate::xrpc::agent_binding::observe(app, &did, owner).await.status,
                        crate::xrpc::agent_binding::PairStatus::Verified { .. }
                    )
                {
                    return None;
                }
                Some(json!({"did": did, "handle": account.handle}))
            }
        })
        .buffered(8)
        .filter_map(futures::future::ready)
        .collect()
        .await;
    if app.repo_gen(&owner).await? != generation {
        return Err(unavailable());
    }
    Ok(Json(json!({"agents": agents})))
}

async fn verify_setup_agents(app: &App, owner: &str, draft: &SetupDraft) -> XResult<()> {
    if app.config.preview_oauth_client.as_ref().is_some_and(|client| !client.allows_draft_room(owner, &draft.agents)) {
        return Err(unavailable());
    }
    use crate::xrpc::agent_binding;
    for agent in &draft.agents {
        if !internal::account_anywhere(app, agent).await.is_ok_and(|account| account.status.is_none())
            || !matches!(
                agent_binding::observe(app, agent, owner).await.status,
                agent_binding::PairStatus::Verified { .. }
            )
        {
            return Err(XrpcError::bad(
                "ParticipantUnavailable",
                "Each agent must be active and verified for this owner",
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
struct SetupDraft {
    title: String,
    agents: Vec<String>,
    #[serde(default)]
    humans: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SetupInput {
    operation_id: String,
    title: String,
    agents: Vec<String>,
    #[serde(default)]
    humans: Vec<String>,
}

type SetupDrafts = BTreeMap<String, SetupDraft>;

async fn load_setup_drafts(app: &App, did: &str) -> XResult<(Option<bytes::Bytes>, SetupDrafts)> {
    if app.config.preview_oauth_client.as_ref().is_some_and(|client| !client.allows_draft_room_owner(did)) {
        return Err(unavailable());
    }
    let raw = app.get_private(did, SETUP_ROW).await?;
    let drafts = raw.as_deref().map(serde_json::from_slice).transpose().map_err(XrpcError::from_err)?;
    Ok((raw, drafts.unwrap_or_default()))
}

async fn setup_drafts(app: &App, did: &str) -> XResult<(Option<bytes::Bytes>, SetupDrafts)> {
    let (raw, mut drafts) = load_setup_drafts(app, did).await?;
    if let Some(client) = &app.config.preview_oauth_client {
        drafts.retain(|_, draft| {
            client.allows_draft_room(did, &draft.agents)
                && (draft.humans.is_empty() || client.allows_draft_room_humans())
        });
    }
    Ok((raw, drafts))
}

async fn prepare_room(
    State(app): State<Arc<App>>,
    Auth(creds): Auth,
    Json(input): Json<SetupInput>,
) -> XResult<Json<Value>> {
    let owner = match &creds {
        Credentials::OAuth { did, scopes, .. }
            if input.humans.is_empty()
                && scopes.has(&format!(
                    "rpc:vlpds.groupChat.prepareRoom?aud={}%23group_chat_setup",
                    app.config.service_did
                )) =>
        {
            if internal::account_anywhere(&app, did).await?.status.is_some() {
                return Err(XrpcError::auth("An active owner account is required"));
            }
            did.clone()
        }
        _ => active_owner(&app, &creds).await?,
    };
    save_room_draft(&app, &owner, input).await.map(Json)
}

async fn save_room_draft(app: &App, owner: &str, input: SetupInput) -> XResult<Value> {
    save_room_draft_checked(app, owner, input, None).await
}

/// Compare a previously authorized setup grant in the same CAS as the draft.
/// A replay also compares both rows under the CAS lock before returning.
pub(crate) async fn save_room_draft_checked(
    app: &App,
    owner: &str,
    input: SetupInput,
    grant: Option<(&str, &bytes::Bytes)>,
) -> XResult<Value> {
    use crate::xrpc::cas::{Cond, Op};

    let title = input.title.trim();
    let mut agents = input.agents;
    agents.sort_unstable();
    if !valid_id(&input.operation_id)
        || title.is_empty()
        || title.len() > 128
        || !(1..=16).contains(&agents.len())
        || agents.windows(2).any(|pair| pair[0] == pair[1])
        || agents.iter().any(|agent| agent == owner || !vlatproto::syntax::valid_did(agent))
    {
        return Err(XrpcError::bad("InvalidRequest", "Enter a title and one to sixteen distinct agent DIDs"));
    }
    let mut humans = input.humans;
    humans.sort_unstable();
    if !humans.is_empty()
        && (grant.is_some()
            || app.config.preview_oauth_client.as_ref().is_some_and(|client| !client.allows_draft_room_humans()))
    {
        return Err(unavailable());
    }
    if humans.len() > 15
        || humans.windows(2).any(|pair| pair[0] == pair[1])
        || humans.iter().any(|did| did == owner || agents.contains(did) || !vlatproto::syntax::valid_did(did))
    {
        return Err(XrpcError::bad(
            "InvalidRequest",
            "Enter up to fifteen distinct human DIDs separate from the owner and agents",
        ));
    }
    for did in &humans {
        if !internal::account_anywhere(app, did).await.is_ok_and(|account| account.status.is_none()) {
            return Err(XrpcError::bad("ParticipantUnavailable", "Each invited human must have an active account"));
        }
    }
    let draft = SetupDraft { title: title.to_owned(), agents, humans };
    let space = setup_space(owner, &input.operation_id)?;
    let result = || {
        json!({
            "operationId": input.operation_id,
            "status": "awaitingSpaceConsent",
            "spaceKey": space.skey,
            "reviewPath": format!("/account/group-chat/setup/{}", input.operation_id),
        })
    };
    verify_setup_agents(app, owner, &draft).await?;
    for _ in 0..8 {
        if let Some((key, expected)) = grant {
            if app.get_private(owner, key).await?.as_ref() != Some(expected) {
                return Err(super::setup_grant::refused());
            }
        }
        let (prior, mut drafts) = load_setup_drafts(app, owner).await?;
        if let Some(existing) = drafts.get(&input.operation_id) {
            if let Some((key, expected)) = grant {
                let unchanged = app
                    .private_cas(owner, vec![Cond::eq(key, Some(expected.clone())), Cond::eq(SETUP_ROW, prior)], vec![])
                    .await?;
                if !unchanged.applied {
                    continue;
                }
            }
            return if existing == &draft {
                Ok(result())
            } else {
                Err(XrpcError::bad("OperationConflict", "This setup operation already has different details"))
            };
        }
        if drafts.len() >= 16 {
            return Err(XrpcError::bad("SetupLimit", "This preview supports up to sixteen setup drafts"));
        }
        drafts.insert(input.operation_id.clone(), draft.clone());
        let updated = bytes::Bytes::from(serde_json::to_vec(&drafts).map_err(XrpcError::from_err)?);
        let mut conditions = vec![Cond::eq(SETUP_ROW, prior)];
        if let Some((key, expected)) = grant {
            conditions.push(Cond::eq(key, Some(expected.clone())));
            crate::xrpc::cas::pause_point("setup_draft_before_cas", owner).await;
        }
        if app.private_cas(owner, conditions, vec![Op::put(SETUP_ROW, Some(updated))]).await?.applied {
            return Ok(result());
        }
    }
    if let Some((key, expected)) = grant {
        if app.get_private(owner, key).await?.as_ref() != Some(expected) {
            return Err(super::setup_grant::refused());
        }
    }
    Err(XrpcError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        error: "SetupBusy".into(),
        message: "Room setup is busy. Retry the same operation.".into(),
    })
}

fn is_setup_policy(policy: &crate::space::rows::Policy) -> bool {
    matches!(
        policy,
        crate::space::rows::Policy::Member {
            public_read: false,
            public_write: false,
            publish_policy: false,
            publish_members: false,
            allowed_apps: None,
        }
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateRoomSpaceInput {
    operation_id: String,
}

async fn register_room_management(
    State(app): State<Arc<App>>,
    Auth(creds): Auth,
    Json(input): Json<CreateRoomSpaceInput>,
) -> XResult<Json<Value>> {
    let owner = active_owner(&app, &creds).await?;
    let client = app
        .config
        .preview_oauth_client
        .as_ref()
        .filter(|client| client.draft_rooms_enabled())
        .ok_or_else(unavailable)?;
    if !valid_id(&input.operation_id) {
        return Err(unavailable());
    }
    let (_, drafts) = setup_drafts(&app, &owner).await?;
    let draft = drafts.get(&input.operation_id).ok_or_else(unavailable)?;
    verify_setup_agents(&app, &owner, draft).await?;
    let space = setup_space(&owner, &input.operation_id)?;
    if app.get_private(&owner, &membership_row(&input.operation_id)).await?.is_some() {
        return Err(unavailable());
    }
    let phase = match space_policy::space_row_opt(&app, &space).await? {
        Some(row) if row.live() && is_setup_policy(&row.policy) => "update",
        Some(_) => return Err(unavailable()),
        None => "create",
    };
    let scope = format!(
        "atproto space:{ROOM_SPACE_TYPE}?authority=self&skey={}&collection={}&manage={phase}",
        space.skey,
        credentials::MESSAGE,
    );
    let client_id = client.scoped_client_id(&app, &owner, &scope).await.map_err(|_| unavailable())?;
    Ok(Json(json!({"clientId": client_id, "scope": scope})))
}

async fn create_room_space(
    State(app): State<Arc<App>>,
    Auth(creds): Auth,
    Json(input): Json<CreateRoomSpaceInput>,
) -> XResult<Json<Value>> {
    use crate::oauth::scopes::SpaceAccess;
    let Credentials::OAuth { did, .. } = &creds else {
        return Err(XrpcError::auth("Room creation requires Space OAuth consent"));
    };
    if !valid_id(&input.operation_id) {
        return Err(unavailable());
    }
    let space = setup_space(did, &input.operation_id)?;
    creds.need_space(&space.target(), SpaceAccess::Manage("create"))?;
    let (_, drafts) = setup_drafts(&app, did).await?;
    let draft = drafts.get(&input.operation_id).ok_or_else(unavailable)?;
    if !internal::account_anywhere(&app, did).await.is_ok_and(|account| account.status.is_none()) {
        return Err(unavailable());
    }
    verify_setup_agents(&app, did, draft).await?;
    let request = json!({
        "spaceType": ROOM_SPACE_TYPE,
        "skey": space.skey,
        "policy": {"$type": "com.atproto.memberspace.policy", "publicRead": false, "publicWrite": false,
                   "publishPolicy": false, "publishMembers": false},
    });
    match space_policy::create_space(State(app.clone()), Auth(creds), crate::xrpc::extract::Json(request)).await {
        Err(error) if error.error == "SpaceAlreadyExists" => {
            let row = space_policy::live_space(&app, &space).await?;
            if is_setup_policy(&row.policy) {
                Ok(Json(json!({"space": space.uri})))
            } else {
                Err(unavailable())
            }
        }
        result => result.map(|body| Json(body.0)),
    }
}

async fn setup_owner_binding(app: &App, owner: &str, operation: &str) -> XResult<Binding> {
    if !valid_id(operation) {
        return Err(unavailable());
    }
    let (_, drafts) = setup_drafts(app, owner).await?;
    let draft = drafts.get(operation).ok_or_else(unavailable)?;
    if app.get_private(owner, &active_row(operation)).await?.is_some() {
        let space = setup_space(owner, operation)?;
        let row = space_policy::live_space(app, &space).await?;
        if !is_setup_policy(&row.policy) || app.get_private(owner, &membership_row(operation)).await?.is_none() {
            return Err(unavailable());
        }
        return Ok(Binding { agent: owner.into(), space: space.uri });
    }
    verified_setup_binding(app, owner, operation, draft).await
}

async fn verified_setup_binding(app: &App, owner: &str, operation: &str, draft: &SetupDraft) -> XResult<Binding> {
    let space = setup_space(owner, operation)?;
    let row = space_policy::live_space(app, &space).await?;
    if !is_setup_policy(&row.policy)
        || app.get_private(owner, &membership_row(operation)).await?.is_none()
        || !setup_members_present(app, &space, &row, draft).await?
    {
        return Err(unavailable());
    }
    verify_setup_agents(app, owner, draft).await?;
    Ok(Binding { agent: owner.into(), space: space.uri })
}

pub(crate) async fn setup_participant_bindings(app: &App, owner: &str) -> XResult<Vec<Binding>> {
    let (_, drafts) = setup_drafts(app, owner).await?;
    let mut bindings = Vec::new();
    for (operation, draft) in drafts {
        if app.get_private(owner, &active_row(&operation)).await?.is_some() {
            let space = setup_space(owner, &operation)?;
            let Ok(row) = space_policy::live_space(app, &space).await else { continue };
            if !is_setup_policy(&row.policy) {
                continue;
            }
            for agent in draft.agents {
                let binding = Binding { agent, space: space.uri.clone() };
                if verify_participant(app, owner, &binding).await.is_ok() {
                    bindings.push(binding);
                }
            }
            continue;
        }
        if let Ok(owner_binding) = verified_setup_binding(app, owner, &operation, &draft).await {
            bindings
                .extend(draft.agents.into_iter().map(|agent| Binding { agent, space: owner_binding.space.clone() }));
        }
    }
    Ok(bindings)
}

fn browser_consent_redirect(app: &App, operation: &str) -> String {
    app.config
        .preview_oauth_client
        .as_ref()
        .map(|client| client.redirect().to_owned())
        .unwrap_or_else(|| format!("{}/account/group-chat/chat-consent/{operation}", app.public_url))
}

async fn begin_owner_chat(
    State(app): State<Arc<App>>,
    Extension(mount): Extension<Mount>,
    Auth(creds): Auth,
    Json(input): Json<CreateRoomSpaceInput>,
) -> XResult<Json<super::enrollment::Authorization>> {
    let owner = active_owner(&app, &creds).await?;
    let binding = setup_owner_binding(&app, &owner, &input.operation_id).await?;
    let redirect = browser_consent_redirect(&app, &input.operation_id);
    super::enrollment::start_browser(&app, &mount.oauth, &owner, &binding, &redirect, &input.operation_id)
        .await
        .map(Json)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OwnerChatCallback {
    operation_id: String,
    state: String,
    issuer: String,
    code: String,
}

async fn finish_owner_chat(
    State(app): State<Arc<App>>,
    Extension(mount): Extension<Mount>,
    Auth(creds): Auth,
    Json(input): Json<OwnerChatCallback>,
) -> XResult<Json<Value>> {
    let owner = active_owner(&app, &creds).await?;
    let binding = setup_owner_binding(&app, &owner, &input.operation_id).await?;
    let callback = super::enrollment::Callback { state: &input.state, issuer: &input.issuer, code: &input.code };
    super::enrollment::finish_browser(&app, &mount.oauth, &owner, &binding, callback).await?;
    Ok(Json(json!({"ownerChatReady": true})))
}

fn active_row(operation: &str) -> String {
    format!("group-chat:active:v1:{operation}")
}

async fn activate_room(
    State(app): State<Arc<App>>,
    Extension(mount): Extension<Mount>,
    Auth(creds): Auth,
    Json(input): Json<CreateRoomSpaceInput>,
) -> XResult<Json<Value>> {
    use crate::xrpc::cas::{Cond, Op};
    let owner = active_owner(&app, &creds).await?;
    let id = &input.operation_id;
    if mount.rooms.iter().any(|room| &room.id == id) {
        return Err(unavailable());
    }
    let binding = setup_owner_binding(&app, &owner, id).await?;
    let (_, drafts) = setup_drafts(&app, &owner).await?;
    let draft = drafts.get(id).ok_or_else(unavailable)?;
    let room = mount.setup_room(&app, &owner, id, draft).await?;
    if !credentials::is_subject_enrolled(&app, &owner, &binding).await?
        || !draft.agents.iter().all(|agent| room.agents.iter().any(|(did, _)| did == agent))
    {
        return Err(XrpcError::bad(
            "RoomGrantsPending",
            "Chat grants for the owner and every selected agent are required",
        ));
    }
    let row = active_row(id);
    app.private_cas(
        &owner,
        vec![Cond::eq(&row, None)],
        vec![Op::put(&row, Some(bytes::Bytes::from_static(b"active")))],
    )
    .await?;
    Ok(Json(json!({"id": id, "title": draft.title})))
}

fn membership_row(operation: &str) -> String {
    format!("group-chat:membership:v1:{operation}")
}

async fn setup_members_present(
    app: &App,
    space: &Space,
    row: &crate::space::rows::SpaceRow,
    draft: &SetupDraft,
) -> XResult<bool> {
    for member in draft.agents.iter().chain(&draft.humans) {
        for access in ["read", "write"] {
            if !space_policy::authorize_repo(app, space, row, Some(member), access, None).await? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

async fn approve_room_members(
    State(app): State<Arc<App>>,
    Auth(creds): Auth,
    Json(input): Json<CreateRoomSpaceInput>,
) -> XResult<Json<Value>> {
    use crate::{
        oauth::scopes::SpaceAccess,
        xrpc::cas::{Cond, Op},
    };
    let Credentials::OAuth { did, .. } = &creds else {
        return Err(XrpcError::auth("Room membership requires Space OAuth consent"));
    };
    if !valid_id(&input.operation_id) {
        return Err(unavailable());
    }
    let space = setup_space(did, &input.operation_id)?;
    creds.need_space(&space.target(), SpaceAccess::Manage("update"))?;
    let (_, drafts) = setup_drafts(&app, did).await?;
    let draft = drafts.get(&input.operation_id).ok_or_else(unavailable)?;
    if !internal::account_anywhere(&app, did).await.is_ok_and(|account| account.status.is_none()) {
        return Err(unavailable());
    }
    verify_setup_agents(&app, did, draft).await?;
    let row = space_policy::live_space(&app, &space).await?;
    if !is_setup_policy(&row.policy) {
        return Err(unavailable());
    }

    // Claim before writing. A lost response or later revocation must never
    // turn a retry into a second grant for this setup operation.
    let claim = membership_row(&input.operation_id);
    if !app
        .private_cas(
            did,
            vec![Cond::eq(&claim, None)],
            vec![Op::put(&claim, Some(bytes::Bytes::from_static(b"submitted")))],
        )
        .await?
        .applied
    {
        if setup_members_present(&app, &space, &row, draft).await? {
            return Ok(Json(json!({"membersAdded": true})));
        }
        return Err(XrpcError::bad(
            "MembershipAlreadySubmitted",
            "Use Spaces to review this room's current membership",
        ));
    }
    let members: Vec<_> =
        draft.agents.iter().chain(&draft.humans).map(|did| json!({"did": did, "read": true, "write": true})).collect();
    space_policy::put_members(
        State(app),
        Auth(creds),
        crate::xrpc::extract::Json(json!({
            "space": space.uri, "members": members,
        })),
    )
    .await?;
    Ok(Json(json!({"membersAdded": true})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryQuery {
    room: String,
    owner: Option<String>,
    cursor: Option<String>,
    #[serde(rename = "resumeCursor")]
    resume_cursor: Option<String>,
}

async fn history(
    State(app): State<Arc<App>>,
    Extension(mount): Extension<Mount>,
    Auth(creds): Auth,
    Query(input): Query<HistoryQuery>,
) -> XResult<Json<Value>> {
    let did = active_owner(&app, &creds).await?;
    let room = mount.browser_room(&app, &did, &input.room, input.owner).await?;
    let session = mount.session(&app, &room, &did).await?;
    let credential = session.credential().await.ok_or_else(unavailable)?;
    let repos = mount.repositories(&app, &room).await;
    if !room.allows(&app, &did).await {
        return Err(unavailable());
    }
    if let Some(cursor) = input.resume_cursor.as_deref() {
        if input.cursor.is_some() || cursor.len() > 16384 {
            return Err(XrpcError::bad("InvalidHistoryCursor", "Use one valid history cursor"));
        }
        let mut page = session.incremental_history(&credential, repos.iter().collect(), cursor).await.map_err(
            |code| match code {
                "invalid_history_cursor" | "history_cursor_expired" => {
                    XrpcError::bad("HistoryResyncRequired", "Reload room history to get a fresh checkpoint")
                }
                _ => unavailable(),
            },
        )?;
        crate::xrpc::cas::pause_point("browser_room_before_history_response", &did).await;
        if !room.allows(&app, &did).await {
            return Err(unavailable());
        }
        if mount.repositories(&app, &room).await != repos {
            return Err(XrpcError::bad("HistoryResyncRequired", "Room access changed. Reload room history"));
        }
        page.as_object_mut().ok_or_else(unavailable)?.remove("nextCursor");
        return Ok(Json(page));
    }
    let refs: Vec<_> = repos.iter().map(String::as_str).collect();
    let mut page =
        session.history_page(&credential, &refs, input.cursor.as_deref()).await.map_err(|_| unavailable())?;
    let messages = page["messages"].as_array_mut().ok_or_else(unavailable)?;
    let authors: BTreeSet<_> = messages.iter().filter_map(|message| message["authorDid"].as_str()).collect();
    let handles: BTreeMap<_, _> = futures::future::join_all(authors.into_iter().map(|author| {
        let app = &app;
        async move {
            let verified = crate::xrpc::identity::verified_handle(app, author);
            let handle = tokio::time::timeout(std::time::Duration::from_secs(2), verified).await.ok().flatten()?;
            Some((author.to_owned(), handle))
        }
    }))
    .await
    .into_iter()
    .flatten()
    .collect();
    crate::xrpc::cas::pause_point("browser_room_before_history_response", &did).await;
    let current = mount.repositories(&app, &room).await;
    if !room.allows(&app, &did).await {
        return Err(unavailable());
    }
    messages.retain(|message| message["authorDid"].as_str().is_some_and(|did| current.iter().any(|repo| repo == did)));
    for message in messages {
        if let Some(handle) = message["authorDid"].as_str().and_then(|author| handles.get(author)) {
            message["authorHandle"] = json!(handle);
        }
    }
    Ok(Json(page))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SendInput {
    room: String,
    owner: Option<String>,
    message_id: String,
    text: String,
}

async fn send(
    State(app): State<Arc<App>>,
    Extension(mount): Extension<Mount>,
    Auth(creds): Auth,
    Json(input): Json<SendInput>,
) -> XResult<Json<Value>> {
    let did = active_owner(&app, &creds).await?;
    let room = mount.browser_room(&app, &did, &input.room, input.owner).await?;
    if !valid_id(&input.message_id) || input.text.trim().is_empty() || input.text.chars().count() > 4096 {
        return Err(XrpcError::bad("InvalidRequest", "Expected a message ID and up to 4096 characters"));
    }
    let session = mount.session(&app, &room, &did).await?;
    session.credential().await.ok_or_else(unavailable)?;
    if !room.allows(&app, &did).await {
        return Err(unavailable());
    }
    session.send_browser_ordered(&app, &room.id, &input.message_id, &input.text).await.map(Json).map_err(|code| {
        if code == "idempotency_conflict" {
            XrpcError::bad("MessageConflict", "This message ID already contains different text")
        } else {
            unavailable()
        }
    })
}

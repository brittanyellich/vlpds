//! Opt-in browser access to server-pinned private rooms. Browser login
//! selects a human DID, and a separate exact-Space grant performs I/O.

use super::{credentials, oauth_client::LoopbackOAuth, runtime::Session, valid_id, App, Binding, SessionScope};
use crate::xrpc::{
    agent_dispatch::{resolve_mode, Grant},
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
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Clone)]
pub struct Room {
    id: String,
    title: String,
    space: String,
    owner: String,
    humans: Vec<String>,
    agents: Vec<(String, String)>,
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
        Ok(Self { id: id.into(), title: title.into(), space: space.uri, owner: space.authority, humans, agents })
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
        Ok(Self { rooms: Arc::new(rooms), issuer: issuer.into(), resource: resource.into(), oauth })
    }

    pub(in crate::xrpc) async fn current_humans(
        &self,
        app: &App,
        space: &str,
        grant: Grant<'_>,
        agents: &[String],
    ) -> Vec<String> {
        if grant.issuer != self.issuer || grant.resource != self.resource {
            return Vec::new();
        }
        let Some(room) = self.rooms.iter().find(|room| room.space == space) else { return Vec::new() };
        if room.owner != grant.owner
            || !room.agents.iter().any(|(_, id)| id == grant.id)
            || !agents.iter().all(|did| room.agents.iter().any(|(agent, _)| agent == did))
        {
            return Vec::new();
        }
        let mut humans = Vec::new();
        for human in &room.humans {
            if room.allows(app, human).await {
                humans.push(human.clone());
            }
        }
        humans
    }

    async fn room<'a>(&'a self, app: &App, did: &str, id: &str) -> XResult<&'a Room> {
        let room = self.rooms.iter().find(|room| room.id == id).ok_or_else(unavailable)?;
        if !room.allows(app, did).await {
            return Err(unavailable());
        }
        Ok(room)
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
        let room = self.room(app, &did, room).await?;
        credentials::enroll_subject(app, &room.binding(&did), client, key, refresh, &did).await
    }

    async fn repositories(&self, app: &App, room: &Room) -> Vec<String> {
        let mut repos = Vec::new();
        for human in &room.humans {
            if room.allows(app, human).await {
                repos.push(human.clone());
            }
        }
        for (agent, id) in &room.agents {
            let grant = Grant { issuer: &self.issuer, resource: &self.resource, owner: &room.owner, id };
            if resolve_mode(app, grant, true)
                .await
                .is_some_and(|binding| binding.space == room.space && binding.agent == *agent)
            {
                repos.push(agent.clone());
            }
        }
        repos.sort_unstable();
        repos.dedup();
        repos
    }

    async fn session(&self, app: &App, room: &Room, did: &str) -> XResult<Session> {
        let scope = SessionScope::from_binding(room.binding(did)).ok_or_else(unavailable)?;
        Session::open_browser(app, scope, self.oauth.clone()).await.ok_or_else(unavailable)
    }

    pub fn routes(&self, app: Arc<App>) -> Router {
        Router::new()
            .route("/xrpc/vlpds.groupChat.listRooms", get(list_rooms))
            .route("/xrpc/vlpds.groupChat.getHistory", get(history))
            .route("/xrpc/vlpds.groupChat.send", post(send))
            .with_state(app)
            .layer(Extension(self.clone()))
            .layer(axum::middleware::map_response(|mut response: Response| async {
                response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                response
            }))
    }
}

async fn list_rooms(
    State(app): State<Arc<App>>,
    Extension(mount): Extension<Mount>,
    Auth(creds): Auth,
) -> XResult<Json<Value>> {
    let did = active_owner(&app, &creds).await?;
    let mut rooms = Vec::new();
    for room in mount.rooms.iter() {
        if room.allows(&app, &did).await {
            rooms.push(json!({"id": room.id, "title": room.title}));
        }
    }
    Ok(Json(json!({"rooms": rooms})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryQuery {
    room: String,
}

async fn history(
    State(app): State<Arc<App>>,
    Extension(mount): Extension<Mount>,
    Auth(creds): Auth,
    Query(input): Query<HistoryQuery>,
) -> XResult<Json<Value>> {
    let did = active_owner(&app, &creds).await?;
    let room = mount.room(&app, &did, &input.room).await?;
    let session = mount.session(&app, room, &did).await?;
    let credential = session.credential().await.ok_or_else(unavailable)?;
    let repos = mount.repositories(&app, room).await;
    if !room.allows(&app, &did).await {
        return Err(unavailable());
    }
    let refs: Vec<_> = repos.iter().map(String::as_str).collect();
    let mut page = session.history_with_credential(&credential, &refs).await.map_err(|_| unavailable())?;
    crate::xrpc::cas::pause_point("browser_room_before_history_response", &did).await;
    let current = mount.repositories(&app, room).await;
    if !room.allows(&app, &did).await {
        return Err(unavailable());
    }
    page["messages"]
        .as_array_mut()
        .ok_or_else(unavailable)?
        .retain(|message| message["authorDid"].as_str().is_some_and(|did| current.iter().any(|repo| repo == did)));
    Ok(Json(page))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SendInput {
    room: String,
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
    let room = mount.room(&app, &did, &input.room).await?;
    if !valid_id(&input.message_id) || input.text.trim().is_empty() || input.text.chars().count() > 4096 {
        return Err(XrpcError::bad("InvalidRequest", "Expected a message ID and up to 4096 characters"));
    }
    let session = mount.session(&app, room, &did).await?;
    let credential = session.credential().await.ok_or_else(unavailable)?;
    if !room.allows(&app, &did).await {
        return Err(unavailable());
    }
    session.send_record(&input.message_id, &input.text, &credential).await.map(Json).map_err(|code| {
        if code == "idempotency_conflict" {
            XrpcError::bad("MessageConflict", "This message ID already contains different text")
        } else {
            unavailable()
        }
    })
}

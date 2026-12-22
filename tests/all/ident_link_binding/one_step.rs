//! Provisioning with `declarePrincipal`: the agent's genesis operation
//! declares its owner, and the owner's separate endorsement completes the pair.

use super::*;
use crate::common::balanced;

const PROVISION: &str = "vlpds.agent.provision";
const STATUS: &str = "vlpds.agent.getProvisioningStatus";
const QUOTA: &str = "vlpds.agent.getProvisioningQuota";
const REFRESH: &str = "com.atproto.identity.refreshIdentity";

struct Fixture {
    plc: MockPlc,
    s: TestServer,
    owner: Account,
}

async fn fixture(name: &str) -> Fixture {
    let plc = MockPlc::start().await;
    let s = node(&plc, Arc::new(Keypair::generate()), Arc::default(), name, None).await;
    let owner = account(&s, &format!("{name}owner")).await;
    Fixture { plc, s, owner }
}

async fn account(s: &TestServer, name: &str) -> Account {
    let srv = Srv {
        app: s.app.clone(),
        base: s.url.clone(),
        http: reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap(),
    };
    oauth::create_account(&srv, name).await
}

fn session(account: &Account) -> Auth {
    Auth::Bearer(account.jwt.clone())
}

fn signup(id: &str, name: &str, principal: Option<&str>) -> J {
    let mut input = json!({
        "operationId": id,
        "handle": format!("{name}.vlpds.test"),
        "email": format!("{name}@example.com"),
        "password": oauth::PASSWORD,
    });
    if let Some(principal) = principal {
        input["declarePrincipal"] = json!(principal);
    }
    input
}

fn declaration(owner: &Account) -> String {
    format!("https://ident.link/agent-of/{}", owner.did)
}

impl Fixture {
    async fn provision(&self, input: &J) -> crate::common::Resp {
        self.s.xrpc.post(PROVISION, input, &session(&self.owner)).await
    }

    async fn declared_agent(&self, name: &str) -> String {
        let ready = self.provision(&signup(name, name, Some(&self.owner.did))).await.ok();
        assert_eq!(ready["status"], "ready");
        ready["did"].as_str().unwrap().to_owned()
    }

    async fn endorse(&self, agent: &str) -> crate::common::Resp {
        self.s
            .xrpc
            .post("com.atproto.repo.createRecord", &panel_write(&self.owner.did, agent), &session(&self.owner))
            .await
    }

    /// The document the account page's confirm step reads.
    async fn refreshed(&self, agent: &str) -> crate::common::Resp {
        self.s.xrpc.post(REFRESH, &json!({"identifier": agent}), &session(&self.owner)).await
    }

    async fn external(&self, did: &str) -> bool {
        self.s.app.account(did).await.ok().unwrap().extra.get("plcExternalOps") == Some(&json!(true))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declared_at_signup_pairs_only_after_the_owner_endorses() {
    let f = fixture("onestep").await;
    let did = f.declared_agent("onestepagent").await;

    // One genesis operation carries the handle first, then the declaration.
    let ops = f.plc.ops(&did);
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0]["alsoKnownAs"], json!(["at://onestepagent.vlpds.test", declaration(&f.owner)]));
    assert!(f.external(&did).await);
    assert_eq!(f.refreshed(&did).await.ok()["didDoc"]["alsoKnownAs"], ops[0]["alsoKnownAs"]);

    // Creation alone links nothing and writes nothing to the owner's repo.
    assert_eq!(agents(&f.s, &f.owner).await, json!([]));
    assert!(matches!(verified(&f.s, &f.plc, &f.owner.did, &did).await, Ok(Outcome::Absent { .. })));

    f.endorse(&did).await.ok();
    assert!(is_verified(verified(&f.s, &f.plc, &f.owner.did, &did).await));
    assert_eq!(agents(&f.s, &f.owner).await, json!([{"did": did, "handle": "onestepagent.vlpds.test"}]));

    // A handle change keeps the declaration, so the pair holds.
    let login = f.s.create_session("onestepagent.vlpds.test", oauth::PASSWORD).await.ok();
    f.s.xrpc
        .post(
            "com.atproto.identity.updateHandle",
            &json!({"handle": "onesteprenamed.vlpds.test"}),
            &Auth::Bearer(login["accessJwt"].as_str().unwrap().to_owned()),
        )
        .await
        .ok();
    assert_eq!(
        f.plc.data(&did).unwrap()["alsoKnownAs"],
        json!(["at://onesteprenamed.vlpds.test", declaration(&f.owner)])
    );
    assert!(is_verified(verified(&f.s, &f.plc, &f.owner.did, &did).await));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declaration_is_opt_in_and_limited_to_the_session_owner() {
    let f = fixture("optin").await;
    let other = account(&f.s, "optinother").await;

    let ready = f.provision(&signup("plain", "optinplain", None)).await.ok();
    let plain = ready["did"].as_str().unwrap();
    assert_eq!(f.plc.data(plain).unwrap()["alsoKnownAs"], json!(["at://optinplain.vlpds.test"]));
    assert!(!f.external(plain).await);

    // A refusal comes before the reservation: no quota, no operation, no DID.
    let dids = f.plc.dids().len();
    for principal in [other.did.as_str(), "", "did:web:example.com", "optinowner.vlpds.test"] {
        f.provision(&signup("refused", "optinrefused", Some(principal))).await.err(400, "PrincipalMismatch");
    }
    f.s.xrpc.get(STATUS, &[("operationId", "refused")], &session(&f.owner)).await.err(400, "AgentReservationNotFound");
    assert_eq!(f.s.xrpc.get(QUOTA, &[], &session(&f.owner)).await.ok()["occupied"], 1);
    assert_eq!(f.plc.dids().len(), dids);

    // Public signup has no such input.
    let mut public = signup("unused", "optinpublic", Some(&f.owner.did));
    public.as_object_mut().unwrap().remove("operationId");
    let created = f.s.xrpc.post("com.atproto.server.createAccount", &public, &Auth::None).await.ok();
    let did = created["did"].as_str().unwrap();
    assert_eq!(f.plc.data(did).unwrap()["alsoKnownAs"], json!(["at://optinpublic.vlpds.test"]));
    assert!(!f.external(did).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declaration_needs_a_plc_directory() {
    let s = TestServer::spawn_with(|_| {}).await;
    let owner = account(&s, "noplcowner").await;
    let input = signup("noplc", "noplcagent", Some(&owner.did));
    s.xrpc.post(PROVISION, &input, &session(&owner)).await.err(400, "DeclarationUnsupported");
    assert_eq!(s.xrpc.get(QUOTA, &[], &session(&owner)).await.ok()["occupied"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_and_retried_submissions_keep_one_agent() {
    let f = fixture("race").await;
    let ticked = signup("race", "raceagent", Some(&f.owner.did));
    let unticked = signup("race", "raceagent", None);
    let before = f.plc.dids().len();
    tokio::join!(f.provision(&ticked), f.provision(&unticked));
    let ready = f.provision(&unticked).await.ok();
    assert_eq!(ready["status"], "ready");
    assert_eq!(f.plc.dids().len(), before + 1);
    let did = ready["did"].as_str().unwrap();

    // Whichever submission won, the page's read reports what PLC holds, and
    // repeating the other choice never changes it.
    let aliases = f.plc.data(did).unwrap()["alsoKnownAs"].clone();
    for input in [&ticked, &unticked] {
        assert_eq!(f.provision(input).await.ok()["did"], did);
    }
    assert_eq!(f.plc.ops(did).len(), 1);
    assert_eq!(f.refreshed(did).await.ok()["didDoc"]["alsoKnownAs"], aliases);
    let declared = aliases.as_array().unwrap().contains(&json!(declaration(&f.owner)));
    assert_eq!(f.external(did).await, declared);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_uncertain_directory_answer_stops_a_declared_signup() {
    let f = fixture("unsure").await;
    f.plc.set_down(true);
    let input = signup("unsure", "unsureagent", Some(&f.owner.did));
    let stopped = f.provision(&input).await.ok();
    assert_eq!(stopped["status"], "needsReconciliation");
    assert!(stopped.get("did").is_none());
    f.plc.set_down(false);
    assert_eq!(f.provision(&input).await.ok()["status"], "needsReconciliation");
    assert_eq!(agents(&f.s, &f.owner).await, json!([]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declaration_is_unconfirmed_while_the_directory_lags_or_is_down() {
    let f = fixture("lag").await;
    let did = f.declared_agent("lagagent").await;
    let declared = json!(["at://lagagent.vlpds.test", declaration(&f.owner)]);

    // The directory hasn't published the new DID yet. A later check isn't
    // answered from the cached miss.
    f.plc.set_lagging(true);
    f.refreshed(&did).await.err(400, "DidNotFound");
    f.plc.set_lagging(false);
    assert_eq!(f.refreshed(&did).await.ok()["didDoc"]["alsoKnownAs"], declared);

    // While it's down, the PDS answers with its own document, which can't
    // show a declaration. That is why the page never reads it as "missing".
    f.plc.set_down(true);
    assert_eq!(f.refreshed(&did).await.ok()["didDoc"]["alsoKnownAs"], json!(["at://lagagent.vlpds.test"]));
    assert_eq!(agents(&f.s, &f.owner).await, json!([]));

    // An endorsement whose check can't run isn't listed until it can.
    f.endorse(&did).await.ok();
    assert_eq!(agents(&f.s, &f.owner).await, json!([]));
    f.plc.set_down(false);
    assert_eq!(agents(&f.s, &f.owner).await[0]["did"], did);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declaration_survives_minting_for_a_local_partition() {
    let plc = MockPlc::start().await;
    let store = Arc::new(object_store::memory::InMemory::new());
    let rotation = Arc::new(Keypair::generate());
    let a = node(&plc, rotation.clone(), store.clone(), "mint-a", None).await;
    let b = node(&plc, rotation, store, "mint-b", None).await;
    balanced(&[&a, &b]).await;
    let owner = account(&a, "mintowner").await;
    // With half the partitions on each node, a DID minted once is local only
    // half the time, so eight in a row exercise the retry.
    for i in 0..4 {
        for (label, s) in [("a", &a), ("b", &b)] {
            let name = format!("mint{label}{i}");
            let ready = s.xrpc.post(PROVISION, &signup(&name, &name, Some(&owner.did)), &session(&owner)).await.ok();
            assert_eq!(ready["status"], "ready");
            let did = ready["did"].as_str().unwrap();
            let aliases = json!([format!("at://{name}.vlpds.test"), declaration(&owner)]);
            assert_eq!(plc.data(did).unwrap()["alsoKnownAs"], aliases);
        }
    }
}

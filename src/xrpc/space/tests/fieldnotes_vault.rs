// Synthetic consent cards. This module is test-only. No MCP route or client.
use super::super::*;
use crate::oauth::{client::FIRST_PARTY_SCOPE, scopes::ScopeSet};

const AGENT: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
const OWNER: &str = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
const KIND: &str = "ink.fieldnotes.vault";
const KEY: &str = "fixture";
const COLLECTIONS: [&str; 5] = [
    "ink.fieldnotes.info",
    "ink.fieldnotes.page",
    "ink.fieldnotes.block",
    "ink.fieldnotes.channel",
    "ink.fieldnotes.message",
];

fn reader(sub: &str, scope: &str) -> Credentials {
    Credentials::OAuth { did: sub.into(), client_id: "http://localhost".into(), scopes: ScopeSet::new(scope) }
}

fn card() -> String {
    format!("atproto space:{KIND}?authority={OWNER}&skey={KEY}&collection=ink.fieldnotes.page&action=read")
}

#[test]
fn collection_selectors_leave_the_same_read_permission() {
    let Ok(vault) = Space::parse(&format!("at:space/{OWNER}/{KIND}/{KEY}")) else { panic!("invalid synthetic vault") };
    for selector in COLLECTIONS {
        let user = reader(AGENT, &card().replace("ink.fieldnotes.page", selector));
        // This is the scope gate for shared sync. Membership is separately required.
        assert!(user.allows_space(&vault.target(), SpaceAccess::Read));
        // getRecord/listRecords use the same self-read gate before selecting any collection.
        assert!(matches!(assert_space_read(&user, &vault, AGENT), Ok(true)));
        assert!(assert_space_read(&user, &vault, OWNER).is_err());
        for collection in COLLECTIONS {
            for op in ["create", "update", "delete"] {
                assert!(!user.allows_space(&vault.target(), SpaceAccess::Write(op, collection)));
            }
        }
        for op in ["create", "update", "delete"] {
            assert!(!user.allows_space(&vault.target(), SpaceAccess::Manage(op)));
        }
    }
}

#[test]
fn scope_is_bound_to_the_vault_but_does_not_pin_the_reader() {
    let user = reader(AGENT, &card());
    let target = SpaceTarget { space_type: KIND, authority: OWNER, skey: KEY };
    for other in [
        SpaceTarget { skey: "neighbor", ..target },
        SpaceTarget { authority: AGENT, ..target },
        SpaceTarget { space_type: "chat.atagents.roomSpace", ..target },
    ] {
        assert!(!user.allows_space(&other, SpaceAccess::Read));
        assert!(!user.allows_space(&other, SpaceAccess::ReadSelf));
    }
    // A different subject can hold the same permission string. The trusted
    // client must pin sub separately, not compare it to the vault authority.
    let wrong = reader(OWNER, &card());
    assert_ne!(wrong.did(), Some(AGENT));
    assert!(wrong.allows_space(&target, SpaceAccess::Read));
    assert!(!reader(AGENT, "atproto").allows_space(&target, SpaceAccess::Read));
}

#[test]
fn broad_first_party_scope_is_not_a_vault_card() {
    let broad = reader(AGENT, FIRST_PARTY_SCOPE);
    for key in [KEY, "neighbor"] {
        let target = SpaceTarget { space_type: KIND, authority: OWNER, skey: key };
        assert!(broad.allows_space(&target, SpaceAccess::Read));
        assert!(broad.allows_space(&target, SpaceAccess::Write("create", "ink.fieldnotes.message")));
    }
}

#[test]
fn standard_scopes_can_exceed_the_pilot_card() {
    let target = SpaceTarget { space_type: KIND, authority: OWNER, skey: KEY };
    let neighbor = SpaceTarget { skey: "neighbor", ..target };
    let other_owner = SpaceTarget { authority: AGENT, ..target };
    // These are legal protocol inputs but must be refused before consent by
    // the future client. Do not change the general-purpose scope matcher.
    for broad in [card().replace("skey=fixture", "skey=*"), card().replace("&skey=fixture", "")] {
        assert!(reader(AGENT, &broad).allows_space(&neighbor, SpaceAccess::Read));
    }
    let wildcard = reader(AGENT, &card().replace(OWNER, "*"));
    assert!(wildcard.allows_space(&other_owner, SpaceAccess::Read));
    let implicit = card().replace(OWNER, "self");
    let Some(crate::oauth::scopes::Permission::Space(permission)) =
        crate::oauth::scopes::Permission::parse(implicit.split_whitespace().nth(1).unwrap())
    else {
        panic!("expected a Space permission")
    };
    let resolved = permission.with_resolved_authority(AGENT);
    assert!(resolved.matches(&other_owner, SpaceAccess::Read));
    assert!(!resolved.matches(&target, SpaceAccess::Read));
}

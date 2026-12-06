//! Exact preview setup grants, separate from participant chat grants.
use crate::xrpc::{
    cas::{Cond, Op},
    App, XResult, XrpcError,
};
use bytes::Bytes;
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Evidence {
    pub client_id: String,
    pub grant_id: String,
    pub correlation: String,
}

pub(crate) struct Binding {
    pub key: String,
    pub approved: Bytes,
    revoked: Bytes,
}

pub(crate) fn supported(issuer: &str, resource: &str) -> bool {
    resource.strip_prefix(issuer) == Some("/mcp/v1")
}

impl Evidence {
    pub(crate) fn binding(&self, issuer: &str, resource: &str) -> XResult<Binding> {
        if !supported(issuer, resource)
            || ![&self.client_id, &self.grant_id]
                .into_iter()
                .all(|value| !value.is_empty() && value.len() <= 2048 && !value.chars().any(char::is_control))
            || self.correlation.len() != 36
            || !self.correlation.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                }
            })
        {
            return Err(refused());
        }
        let identity = serde_json::to_vec(&(issuer, resource, &self.grant_id)).map_err(XrpcError::from_err)?;
        let key = format!("group-chat:setup-grant:v1:{}", hex::encode(Sha256::digest(identity)));
        let encode = |revoked| {
            serde_json::to_vec(&(revoked, &self.client_id, &self.correlation))
                .map(Bytes::from)
                .map_err(XrpcError::from_err)
        };
        Ok(Binding { key, approved: encode(false)?, revoked: encode(true)? })
    }
}

pub(crate) fn refused() -> XrpcError {
    XrpcError::auth("Setup grant refused")
}

pub(crate) async fn change(app: &App, owner: &str, binding: Binding, revoke: bool) -> XResult<()> {
    let Binding { key, approved, revoked } = binding;
    let wanted = if revoke { &revoked } else { &approved };
    for _ in 0..8 {
        let prior = app.get_private(owner, &key).await?;
        if prior.as_ref() == Some(wanted) {
            return Ok(());
        }
        if prior.is_some() && !(revoke && prior.as_ref() == Some(&approved)) {
            return Err(refused());
        }
        if app.private_cas(owner, vec![Cond::eq(&key, prior)], vec![Op::put(&key, Some(wanted.clone()))]).await?.applied
        {
            return Ok(());
        }
    }
    Err(refused())
}

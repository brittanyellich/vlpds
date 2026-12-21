import test from 'node:test';
import assert from 'node:assert/strict';
import { vaultEnvironment } from '../src/vault.ts';

test('no per-pair configuration and no implicit fallback between public and vault access', () => {
  const stale = { MCP_VAULT_CARD: 'retired', MCP_VAULT_AUDIT_KEY: 'a'.repeat(64) };
  const pub = { MCP_READ_DID: 'reader' };
  const publicOnly = { VLPDS_MCP_READ_DID: 'reader' };
  assert.deepEqual(vaultEnvironment(stale), {});
  assert.deepEqual(vaultEnvironment({...stale,...pub}), publicOnly);
  for (const MCP_VAULT_FEATURE of ['mcp-vault-list','mcp-vault-page']) {
    assert.throws(() => vaultEnvironment({...stale,...pub,MCP_VAULT_FEATURE}), /Invalid vault configuration/);
    const enabled = { ...stale, MCP_VAULT_FEATURE, MCP_VAULT_AGENTS:"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa" };
    const vault = {VLPDS_MCP_VAULT_AGENTS:enabled.MCP_VAULT_AGENTS,VLPDS_MCP_VAULT_FEATURE: MCP_VAULT_FEATURE, VLPDS_MCP_VAULT_AUDIT_KEY: stale.MCP_VAULT_AUDIT_KEY};
    assert.deepEqual(vaultEnvironment(enabled), vault);
    assert.deepEqual(vaultEnvironment({...enabled,...pub}), {...vault,...publicOnly});
    for (const key of ['', 'unknown', '0'.repeat(64),undefined]) {
      assert.throws(() => vaultEnvironment({...enabled,...pub,MCP_VAULT_AUDIT_KEY:key}), /Invalid vault configuration/);
    }
  }
});

test('invalid rosters stop the selected vault runtime before starting', () => {
  const did = 'did:plc:' + 'a'.repeat(24);
  const base = { MCP_READ_DID: did, MCP_VAULT_FEATURE: 'mcp-vault-page', MCP_VAULT_AUDIT_KEY: 'a'.repeat(64) };
  for (const roster of ['', 'unknown', did + ',', did + ', *', Array(129).fill(did).join(',')]) {
    assert.throws(() => vaultEnvironment({ ...base, MCP_VAULT_AGENTS: roster }), { message: "Invalid vault configuration" });
  }
  const roster = did + ',did:plc:' + 'b'.repeat(24);
  assert.equal(vaultEnvironment({ ...base, MCP_VAULT_AGENTS: roster }).VLPDS_MCP_VAULT_AGENTS, roster);
});

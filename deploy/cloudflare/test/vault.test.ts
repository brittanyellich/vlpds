import test from 'node:test';
import assert from 'node:assert/strict';
import { vaultEnvironment } from '../src/vault.ts';

test('only explicit, complete vault bindings reach the container', () => {
  const secrets = { MCP_VAULT_CARD: 'card', MCP_VAULT_AUDIT_KEY: 'key', MCP_VAULT_ALERT: 'destination' };
  assert.deepEqual(vaultEnvironment(secrets), {});
  assert.deepEqual(vaultEnvironment({...secrets, MCP_READ_DID:'reader'}), {VLPDS_MCP_READ_DID:'reader'});
  for (const MCP_VAULT_FEATURE of ['mcp-vault-list','mcp-vault-page']) {
    const enabled = { ...secrets, MCP_VAULT_FEATURE };
    assert.deepEqual(vaultEnvironment(enabled), Object.fromEntries(Object.entries(enabled).map(([k,v])=>['VLPDS_'+k,v])));
    for (const name of Object.keys(enabled)) assert.deepEqual(vaultEnvironment({...enabled,[name]:''}), {});
    assert.deepEqual(vaultEnvironment({...enabled, MCP_READ_DID:'reader'}), {});
  }
});

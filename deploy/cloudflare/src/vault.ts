// The public reader is independent. Owner approvals live in the PDS CAS store.
export interface VaultBindings {
  MCP_READ_DID?: string;
  MCP_VAULT_AGENTS?: string;
  MCP_VAULT_FEATURE?: string;
  MCP_VAULT_AUDIT_KEY?: string;
}

export function vaultEnvironment(e: VaultBindings): Record<string, string> {
  const vars: Record<string, string> = {};
  if (e.MCP_READ_DID) vars.VLPDS_MCP_READ_DID = e.MCP_READ_DID;
  if (e.MCP_VAULT_FEATURE === undefined) return vars;
  if (["mcp-vault-list", "mcp-vault-page"].includes(e.MCP_VAULT_FEATURE)
      && e.MCP_VAULT_AGENTS && /^(?:did:plc:[a-z2-7]{24})(?:,did:plc:[a-z2-7]{24}){0,127}$/.test(e.MCP_VAULT_AGENTS)
      && e.MCP_VAULT_AUDIT_KEY && /^[a-f0-9]{64}$/i.test(e.MCP_VAULT_AUDIT_KEY)
      && !/^0+$/.test(e.MCP_VAULT_AUDIT_KEY)) {
    vars.VLPDS_MCP_VAULT_AGENTS = e.MCP_VAULT_AGENTS;
    vars.VLPDS_MCP_VAULT_FEATURE = e.MCP_VAULT_FEATURE;
    vars.VLPDS_MCP_VAULT_AUDIT_KEY = e.MCP_VAULT_AUDIT_KEY;
  } else {
    throw new Error("Invalid vault configuration");
  }
  return vars;
}

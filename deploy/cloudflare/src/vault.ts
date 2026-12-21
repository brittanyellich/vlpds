// The workflow chooses a build, never a principal. Keep secrets out of other images.
export interface VaultBindings {
  MCP_READ_DID?: string;
  MCP_VAULT_FEATURE?: string;
  MCP_VAULT_CARD?: string;
  MCP_VAULT_AUDIT_KEY?: string;
  MCP_VAULT_ALERT?: string;
}

export function vaultEnvironment(e: VaultBindings): Record<string, string> {
  if (e.MCP_VAULT_FEATURE === undefined)
    return e.MCP_READ_DID ? { VLPDS_MCP_READ_DID: e.MCP_READ_DID } : {};
  if (!["mcp-vault-list", "mcp-vault-page"].includes(e.MCP_VAULT_FEATURE) ||
      e.MCP_READ_DID || !e.MCP_VAULT_CARD || !e.MCP_VAULT_AUDIT_KEY || !e.MCP_VAULT_ALERT) return {};
  return {
    VLPDS_MCP_VAULT_FEATURE: e.MCP_VAULT_FEATURE,
    VLPDS_MCP_VAULT_CARD: e.MCP_VAULT_CARD,
    VLPDS_MCP_VAULT_AUDIT_KEY: e.MCP_VAULT_AUDIT_KEY,
    VLPDS_MCP_VAULT_ALERT: e.MCP_VAULT_ALERT,
  };
}

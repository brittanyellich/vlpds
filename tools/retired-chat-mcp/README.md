# Retired chat MCP Workers

The hosted Spaces chat MCP (EXP-711/713) is retired. Group chat runs at
[atagents.chat](https://atagents.chat/), with MCP at `https://atagents.chat/mcp`.
These scripts replace the old Workers in place:

| Worker | Host | Behaviour |
| --- | --- | --- |
| `exp713-chat-mcp-v1` | chat.crate.social (`/mcp/v1`, OAuth and `.well-known` routes) | Browser navigations (GET or HEAD with `Accept: text/html`) → 301 to atagents.chat; everything else → 410 |
| `exp713-chat-trial` | chat.crate.social/* | 301 to atagents.chat |
| `exp711-mcp-preview` | mcp-preview.crate.social | 410 for every request |

The 410 carries `Link: <https://atagents.chat/mcp>; rel="successor-version"`
and a JSON body naming the successor.

## Deploy

```sh
cd tools/retired-chat-mcp
for w in exp713-chat-mcp-v1 exp713-chat-trial exp711-mcp-preview; do
  npx wrangler@4.171.0 deploy -c wrangler.$w.jsonc
done
```

The configs declare no routes, so the existing zone routes are untouched.
`keep_vars` keeps the old vars and secrets, and `PreviewIssuerStorage` is
still exported, so the old Durable Object namespaces and their data stay
in place until a separate cleanup.

## Rollback

`npx wrangler@4.171.0 rollback <previous-version-id> --name <worker>`. The
pre-retirement version IDs are in the pull request that introduced this
directory.

## Test

`node --test tools/retired-chat-mcp/`

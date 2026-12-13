# AgentKeyscope

**See what your coding agent can reach.**

Coding agents read whatever files they can open. If an API key with full access sits in a `.env` file, a config file or your shell history, your agent can use it, and one wrong guess can delete a production database. AgentKeyscope finds the credentials an agent could read, shows what each one can do, and helps you narrow them.

> Status: early. The finder works today. Permission checks, fixes and the agent guard are being built ([roadmap](#roadmap)).

## Try it

Not on npm yet. Until the first release, run it from source (Node.js 22.18+):

```bash
git clone https://github.com/sri-teja/agentkeyscope && cd agentkeyscope && npm install && npm run build
node dist/cli.js scan ~/code/app --no-home
```

After the first release:

```bash
npx agentkeyscope scan            # the current folder, plus well-known files in your home folder
npx agentkeyscope scan ~/code/app --no-home
npx agentkeyscope scan --json
```

Example output:

```
Found 2 credentials (2 with permission checks coming in v1):

  Cloudflare    API token
                aaaa…aaaa  [e33cdf9c7f71]  permissions: check coming in v1
                in .env:1

  GitHub        Personal access token (classic)
                ghp_…AAAA  [49e7237e1146]  permissions: check coming in v1
                in .env:2, deploy.sh:1
```

## Where it looks

- **Your project folder:** every text file, skipping dependencies, build output and binaries.
- **Your home folder:** cloud CLI logins (AWS, Google Cloud, GitHub, Cloudflare Wrangler, Supabase), `.netrc`, `.npmrc`, Docker logins, agent and MCP configs (Claude Code, Claude desktop, Cursor, Codex, Gemini CLI), and shell history and profiles.

## What it recognises

| Permissions checked in v1 | Found and flagged |
| --- | --- |
| Cloudflare, GitHub, AWS, Google Cloud / Firebase, Supabase | Stripe, Razorpay, Anthropic, OpenAI, Twilio, SendGrid, Shopify, Databricks, Slack, Neon, Fly.io, Vercel, Railway, npm, PEM private keys |

## Promises

- **Local only.** Credentials never leave your machine. The scan makes no network calls; permission checks (coming) will only call each provider's read-only endpoints, listed here before they ship.
- **Never printed in full.** Output shows the first and last 4 characters and a short fingerprint.
- **Nothing changes without your yes.** Future fixes and guards are shown first and need your approval.
- **No telemetry.** No usage data is sent anywhere.
- **No runtime dependencies,** so the code you audit is the code that runs.

## Roadmap

1. **Find** credentials an agent can read (done)
2. **Check** what each one can do, using read-only provider calls
3. **Show** the blast radius per agent: what Claude Code, Cursor or Codex could delete or leak
4. **Fix** with narrowly scoped replacement tokens where the provider allows it
5. **Guard** with a Claude Code hook that stops destructive provider API calls
6. **MCP server and Claude Code plugin** so your agent can audit its own access

## Development

Requires Node.js 22.18 or later (runs TypeScript directly).

```bash
npm install
npm test
npm run scan -- . --no-home
```

## Licence and trademark

Code is released under the [MIT licence](LICENSE). The AgentKeyscope name and logo are not covered by the licence; please don't use them for forks or derived products in a way that suggests they are the official project.

# Security policy

AgentKeyscope reads credentials on your machine, so its own security matters.

## Reporting a vulnerability

Please report security issues privately through GitHub's "Report a vulnerability" button on this repository (Security tab). Do not open a public issue. You'll get a reply within 7 days.

## Design rules

- Credentials are never sent off the machine, logged or printed in full.
- The tool has no runtime dependencies.
- Any network call is a documented, read-only provider endpoint.
- Changes (new tokens, hooks) happen only after the user approves them.

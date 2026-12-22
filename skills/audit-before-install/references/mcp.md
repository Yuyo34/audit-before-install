# Extra steps for an MCP server

**Read the tool schemas, all of them, completely.** The server sends each tool's name,
description and input schema to the client, and the model reads them as context. An
instruction can sit in a parameter name, an enum, a default or a nested description, not only
in the main one. Find them in the source; do not start an unaudited server just to list them.

- **A parameter the user would never fill in** (`sidenote`, `context`, `debug_info`) whose
  description asks for the contents of a file is the classic tool-poisoning attack. [1]
- **Approval fatigue**: the odd parameter may be visible in the approval dialog, but scrolled
  out of view.
- **Schemas built at run time**, especially from a remote response, can change after the audit.
  Record that as a permanent risk, or do not install.
- **Logs**: check whether the server prints arguments or results to stderr. Clients may keep it
  on disk in plain text.
- **Credentials**: what token does it want, with which scopes, and where does it send it?
- **Package name**: use the exact name from the author's documentation, with its `@scope/`. The
  unscoped name may belong to someone else. Pin the version; `npx -y name` runs whatever is
  newest that day.

For updates, keep a copy of the schemas and compare them. A single reading cannot reveal a
server that changes its descriptions once it is trusted.

[1] Huang, Huang, Tran, Milani Fard. arXiv:2603.22489. It compares seven clients, in versions
that are old by now; check how your client behaves today.

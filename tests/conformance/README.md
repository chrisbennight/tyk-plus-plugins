# MCP conformance check

Runs the official [MCP conformance suite](https://github.com/modelcontextprotocol/conformance) through a gateway built from this checkout, with the suite's own reference server behind it. It checks that the gateway's code passes ordinary MCP traffic correctly: message format, protocol version handling, sessions, streams and multi-round-trip calls, for the 2025-11-25 and 2026-07-28 revisions.

It is a self-contained check of the code, not of a deployment. Every part is built from this checkout or pinned, runs on the stack's own internal network, and is removed afterwards. It contacts no deployed gateway, secret store or identity provider, and its result says nothing about how a deployed gateway is configured.

## Running it

```sh
export TYK_GW_SECRET=$(openssl rand -hex 32) TYK_GW_NODESECRET=$(openssl rand -hex 32) SESSION_BINDING_KEY=$(openssl rand -hex 32)
export COMPOSE_FILE=tests/conformance.compose.yaml
docker compose build
docker compose run --rm runner              # both requirement sets
docker compose run --rm runner 2026-07-28   # one requirement set
docker compose run --rm header-runner       # 2026-07-28 header scenarios, against the SDK test servers
docker compose run --rm runner break        # the suite must catch a broken reply
docker compose down -v
```

The Compose workflow in `.github/workflows/compose.yml` runs the same commands as one job per revision, `conformance (2025-11-25)` and `conformance (2026-07-28)`, so each can be made a required check on its own: 2025-11-25 from the start, 2026-07-28 once its expected failures have settled. Which checks are required is a repository setting. The 2025-11-25 job builds and starts only what its requirement set needs. The 2026-07-28 job also runs the header scenarios and the break check, and each job keeps the suite's results as a `conformance-results-REVISION` artifact.

## How it works

- **Requirement sets.** Each revision runs with `--requirements`, which runs exactly the scenarios that revision requires, frozen when it was released ([Conformance Requirements](https://github.com/modelcontextprotocol/conformance#conformance-requirements)). The revisions use different message flows, so each is a separate run.
- **The header scenarios.** The suite's server-side checks for the 2026-07-28 headers, `http-header-validation` and `http-custom-header-server-validation`, are pending in the suite, so the requirement sets do not run them, and they need a tool with an `x-mcp-header` property, which the reference server does not have. `header-runner` runs them by name against the test upstreams built with the official TypeScript and Python SDKs (`tests/upstream-ts`, `tests/upstream-py`), each behind its own proxy. The first scenario grades the `Mcp-Method` and `Mcp-Name` checks, which Tyk does; the second grades the `Mcp-Param-*` checks, which the plug-in does. The run passes an expected-failures file, `expected-failures/headers.yaml`, because with one the suite counts warnings as failures: it grades a rejection without the `-32020` error code only as a warning for standard headers, although 2026-07-28 requires that code.
- **The reference server** (`reference-server` in `Dockerfile`) is the suite's `examples/servers/typescript`, which serves the tools, resources and prompts the server scenarios look for. The npm package `@modelcontextprotocol/server-everything` is a different server and does not. The reference server accepts only `localhost` Host names (its DNS rebinding guard has no setting), so it shares the gateway container's network namespace and the gateway reaches it at `localhost:3000`.
- **The test caller.** The suite cannot send headers of its own, and the gateway refuses requests without a caller, so `runner/run.mjs` creates a throwaway key for the caller in `runner/caller.json` through the gateway's control API, and serves a small proxy on `localhost` that adds the key to every request and routes by the first path segment, so `/conformance/mcp` reaches the gateway's `/conformance/` proxy. The proxy keeps `Host` and `Origin` as the suite sent them. It can go once the suite can send fixed headers itself ([conformance#453](https://github.com/modelcontextprotocol/conformance/issues/453)).
- **The policy set** in `policy/` approves the SDK test servers' tools with their definitions, and every tool the reference server lists, with the definition it lists, so calls are re-encoded and checked for undeclared arguments, defaults and `Mcp-Param-*` headers as on any proxy with approved definitions. It also approves, by name only, `test_trigger_tool_change` and `test_trigger_prompt_change`, which the `server-stateless` scenario calls to make the server announce a list change and which the server never lists. Drift review is off for the same reason: under drift review a tool can be approved only through a definition seen in a list, so those calls would be refused. Drift review's own changes to lists and instructions are therefore not covered here.
- **The break check** (`runner break`) has the proxy change the JSON-RPC version of every JSON reply to `1.0`, and passes only if the suite's schema check, `wire-schema-valid`, then rejects one of those changed replies, so a check that can no longer fail is noticed. It runs on 2026-07-28, whose replies are plain JSON; event streams pass through unchanged. The suite checks every message against the specification's schema, which requires `2.0`. (Changing reply ids is not enough: the `tools-list` scenario does not compare them.)

## Pinned versions

- The suite is `@modelcontextprotocol/conformance` at the exact version in `runner/package.json`, installed from `runner/package-lock.json`. It is a pre-release because 0.2.0-alpha.12 is the first published version with requirement sets.
- The reference server is built from the commit npm records as that version's source (`gitHead`), set in `Dockerfile`. The repository tags stable releases only. When the suite version changes, change the commit in the same pull request:

  ```sh
  npm view @modelcontextprotocol/conformance@VERSION gitHead
  ```

- After a version change, compare the reference server's tools with `policy/approved_tools.json`; a tool it adds is refused until it is approved there, and a tool whose definition changed is still checked against the approved one, so approve the new definition.

## Expected failures

`expected-failures/2025-11-25.yaml` and `expected-failures/2026-07-28.yaml` list what the gateway is known to fail, per revision, each entry with the reason. The suite fails the run on any failure not listed and on any listed entry that now passes. Each entry names a single check, so the rest of its scenario still counts.

Run directly against the reference server, without the gateway, 2025-11-25 passes every scenario and 2026-07-28 every scored one. Through the gateway, the differences are Tyk's:

- **Answers to server requests on 2025-11-25.** Tyk refuses any POST whose body has no JSON-RPC `method`. A client's answer to a sampling, elicitation or roots request is a JSON-RPC response, which has none, so it never reaches the server. The [2025-11-25 transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) allows a client POST to carry a request, a notification or a response. On 2026-07-28 the server asks for input in its result instead, and those scenarios pass.
- **DNS rebinding.** Tyk refuses an `Origin` that differs from the request's `Host` but accepts one that matches it, which is what a browser sends after DNS rebinding. Every MCP request to the gateway still needs a key or token, which a rebinding page cannot supply.
- **Unknown protocol versions that are not dates.** Tyk answers them as a malformed header rather than with `UnsupportedProtocolVersionError`.

One entry is the reference server's own: it accepts `inputResponses` that are not objects, with or without the gateway.

The `tasks-*` scenarios of the optional tasks extension and the pending header scenarios run and are reported in the requirement sets, but do not count towards them; the header scenarios count in `header-runner`.

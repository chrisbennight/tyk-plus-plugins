# Tyk limitations to plan around

The gateway is Tyk Gateway 5.16.0 (pinned in [`gateway/Dockerfile`](../gateway/Dockerfile)) with this project's plug-in. Tyk reads every MCP request before the plug-in runs, and a few of the things it does change what works through the gateway. Each one below has been reported to Tyk; [#135](https://github.com/chrisbennight/tyk-plus-plugins/issues/135) tracks them and says what to change here when Tyk fixes them. The [MCP conformance check](../tests/conformance/README.md) records the three items of TykTechnologies/tyk#9013 as expected failures, so a Tyk release that fixes one of them makes that check fail until its entry is removed; update this guide at the same time. The conformance check uses a single credential scheme, so it does not cover TykTechnologies/tyk#9011: check that issue by hand on each Tyk upgrade.

| Limitation | Who is affected | What to do |
| --- | --- | --- |
| [Servers that ask the client for input on 2025-11-25](#servers-that-ask-the-client-for-input-on-2025-11-25) | Upstreams that send sampling, elicitation or roots requests during a tool call, on MCP `2025-11-25` | Run those upstreams and their clients on MCP `2026-07-28` |
| [Requests that carry both a key and a token](#requests-that-carry-both-a-key-and-a-token) | Clients that send an API key and a bearer token together | Send exactly one credential; on each proxy, list the `OneCredential` hook and keep `key` before `token` |
| [The `Origin` check and DNS rebinding](#the-origin-check-and-dns-rebinding) | Deployments that browsers can reach | Keep authentication on every MCP proxy; filter `Origin` in front of the gateway if browsers reach it |
| [Unknown protocol versions that are not dates](#unknown-protocol-versions-that-are-not-dates) | Clients that send a protocol version not written as a date | Nothing; clients send dated versions |

## Servers that ask the client for input on 2025-11-25

Reported as item 1 of [TykTechnologies/tyk#9013](https://github.com/TykTechnologies/tyk/issues/9013).

**What happens.** On MCP `2025-11-25`, an upstream can send the client a request in the middle of a tool call: `sampling/createMessage` (text from the client's model), `elicitation/create` (a form or confirmation for the user) or `roots/list` (the client's roots). The client answers by POSTing a JSON-RPC response. Tyk refuses any POST whose body has no JSON-RPC `method`, and a response has none, so the client gets `-32600` "invalid request" and the answer never reaches the upstream. The tool call then waits until the client gives up. Ordinary requests and notifications are not affected.

**Who is affected.** Any upstream that uses sampling, elicitation or roots on `2025-11-25`. That includes a client and upstream that fall back to `2025-11-25` because one of them does not support `2026-07-28` (see [supported MCP versions](../README.md#supported-mcp-versions)).

**What to do.** Run such upstreams, and the clients that use them, on MCP `2026-07-28`. On that version the upstream asks for input in its tool result and the client sends the tool call again with the answers, which works through the gateway; the policy guide's [input an upstream asks for](../gateway/policy/README.md#input-an-upstream-asks-for) explains what rules see on those retries. If an upstream supports only `2025-11-25`, expect its tools that need sampling, elicitation or roots to time out through the gateway, and do not approve them for callers who rely on them.

## Requests that carry both a key and a token

Reported as [TykTechnologies/tyk#9011](https://github.com/TykTechnologies/tyk/issues/9011).

**What happens in Tyk.** A proxy that accepts either an API key or a token tries each in turn. When the first check records a failure and the second accepts the request, Tyk forwards the MCP request without its body, and the client gets HTTP 500. A key check records a failure only for a key that is present but not recognized; a token check records one for any request without a valid token, including one that sends no token at all. So with the token listed first, every key-only request would fail this way.

**What the gateway does.** The plug-in's `OneCredential` hook, which runs before authentication, refuses any request that carries both a key and a token before either is checked, logged with the reason `multiple_credentials`, as the policy guide's [callers](../gateway/policy/README.md#callers) section describes. Such a request has no single caller, so this refusal stays when Tyk is fixed. The hook runs only on proxies that list it. The shipped proxy, [`gateway/apps/governed-mcp.json`](../gateway/apps/governed-mcp.json), lists it under `prePlugins` and lists the `key` scheme before `token`, so key-only and token-only requests are not affected.

**What to do.**

- Have each client send exactly one credential: an `X-API-Key` header or an `Authorization: Bearer` token, not both. When moving a client from a key to a token, remove its key header.
- In every MCP proxy definition you write that accepts both, list the `OneCredential` hook under `prePlugins`, as the shipped proxy does. Without it, a request carrying both credentials fails whenever Tyk checks the one it rejects first.
- Keep `key` listed before `token` in its `security` list. Do not swap the order while TykTechnologies/tyk#9011 is open.

## The `Origin` check and DNS rebinding

Reported as item 2 of [TykTechnologies/tyk#9013](https://github.com/TykTechnologies/tyk/issues/9013).

**What happens.** MCP asks servers to check the `Origin` header so that a web page cannot reach a local server through DNS rebinding. Tyk refuses an `Origin` that differs from the request's `Host`, but accepts one that matches it. After DNS rebinding, a browser sends the attacker's domain in both, so Tyk's check lets the request through.

**Who is affected.** Only gateways that a browser can reach. Every MCP request to the gateway still needs a key or token, and a page served from another origin cannot read them, so this is a gap in one layer of protection rather than an exposure.

**What to do.** Keep authentication on every MCP proxy; do not add one that accepts requests without a credential. If browsers can reach the gateway, put a reverse proxy in front of it that accepts only the `Origin` values you expect, and make that the only way to reach it: do not also publish the gateway's own port where a browser can reach it. The reference [`compose.yaml`](../compose.yaml) publishes it on `127.0.0.1`, which a browser on the same host can still reach.

## Unknown protocol versions that are not dates

Reported as item 3 of [TykTechnologies/tyk#9013](https://github.com/TykTechnologies/tyk/issues/9013).

**What happens.** On MCP `2026-07-28`, Tyk answers an `MCP-Protocol-Version` that is not written as a date, such as `v999.0.0`, with `-32020` "malformed MCP-Protocol-Version header". The specification asks for `400 Bad Request` with an `UnsupportedProtocolVersionError` listing the supported versions, which a client uses to retry with one of them. An unknown version written as a date gets the expected error.

**What to do.** Nothing. MCP clients send versions written as dates.

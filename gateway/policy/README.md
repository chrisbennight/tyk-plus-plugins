# Authorize MCP tool calls

Set `MCP_UPSTREAM_URL` to the Streamable HTTP endpoint reachable from the gateway container. The configured proxy ID is `governed`. Tyk authenticates each caller with either a token or a key, and removes the credential before forwarding requests. Leave `stripAuthorizationData` on: the plug-in refuses to forward any request from a proxy where it is off, unless [token exchange](../token-exchange.md) replaces the credential there, so a caller's own credential never reaches an upstream. Reach the upstream over HTTPS or over a network you control: the gateway does not sign the calls it forwards, so a call changed between the gateway and the upstream would look like one the gateway sent (see [forwarded calls](#forwarded-calls)).

**The gateway ships with no rules, an empty tool inventory, and no activation checks, so it denies every tool call.** Access exists only after you add a tool to the inventory and write a rule that permits calling it. The plug-in has no built-in user types or rules.

## Callers

A caller presents exactly one of two credentials: a token or a key.

| Caller | Credential | Identity Cedar sees |
| --- | --- | --- |
| A person signed in through your identity provider | `Authorization: Bearer <token>` | The token's claims |
| A service account | `X-API-Key: <key>` | Metadata on the Tyk key |

A request that carries both a key and a token is refused before either is checked, whichever of them is valid, with the same refusal as a caller that cannot be identified, and is logged with the reason `multiple_credentials`. Such a request has no single caller. Refusing it also keeps it away from a Tyk defect, [TykTechnologies/tyk#9011](https://github.com/TykTechnologies/tyk/issues/9011): when Tyk rejects one credential and then accepts the other, it forwards an MCP request without its body. When moving a client from a key to a token, remove its key header.

When a token identifies the caller, its claims are the whole identity; key metadata never adds to or replaces them. Tyk removes the credential header before forwarding the request. To send an upstream a token issued for it and naming the user instead, turn on [token exchange](../token-exchange.md) for its proxy.

Cedar decides which tools every caller may use. Do not give Tyk keys or policies per-tool MCP access rights, because tool access is controlled through Cedar alone.

### Sessions

On the MCP protocol versions before 2026-07-28, an upstream may give each client a session ID in the `MCP-Session-Id` header of its `initialize` reply, which the client then sends on every request ([Session Management](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#session-management)). The specification asks servers to bind session IDs to the user, so that a caller who obtains another caller's session ID cannot use that session ([Session Hijacking](https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices#session-hijacking)). An upstream behind the gateway cannot do that unless it learns who the caller is, which without [token exchange](../token-exchange.md) it never does, and Tyk does not do it for proxies. So the gateway does it, on every proxy and whatever the upstream does:

- A session belongs to the caller that opened it, identified as Cedar identifies callers: by the token's `iss` and `sub`, or by the key's `cedar.issuer` and `cedar.subject`. Issuer and subject together are the identifier [OpenID Connect Core 1.0 section 5.7](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability) makes stable and unique. When the token names an OAuth client in the `client_id` claim ([RFC 9068 section 2.2](https://www.rfc-editor.org/rfc/rfc9068#section-2.2)), the session also belongs to that client, so another application acting for the same person cannot use it. Tokens without `client_id`, and keys, are bound by issuer and subject alone. This is not Tyk's own identity for the caller, which Tyk uses for quotas, rate limits and analytics.
- A session also belongs to the proxy it was opened on.
- The gateway gives the client the upstream's session ID followed by `.` and a tag: an HMAC-SHA256 over the caller, client, proxy and upstream session ID, made with `SESSION_BINDING_KEY`. On each request carrying a session ID, including event streams and session teardown, the gateway checks the tag against the caller and proxy presenting it and sends the upstream its own ID. A request whose session ID belongs to anyone or anywhere else, or carries no valid tag, is answered `404 Session not found`, as for an unknown session, and never reaches the upstream. Clients then start a new session, as the specification requires. Sessions opened before the gateway checked them are refused the same way, once.
- Nothing is stored, so every gateway with the same key gives the same answer. A session ID on any reply other than `initialize` is removed. Tagged session IDs are at most 1024 bytes, so an upstream session ID longer than 980 bytes, or one with characters the specification does not allow, cannot be tied and is answered as `Session unavailable` below.
- Each refusal is logged as `Session refused` with the caller, proxy, reason and a short SHA-256 hash of the session ID sent, so refusals for different sessions can be told apart; no log records a session ID or tag.

Set `SESSION_BINDING_KEY` on every gateway to the same random key of at least 32 bytes, written as hex: `openssl rand -hex 32`. Keep it in your secret store. Without a usable key the gateway logs the problem at startup, refuses every request carrying a session ID, and replaces any `initialize` reply that opens a session with the error `Session unavailable`, so it never hands out a session it would not check. Upstreams that keep no sessions, and every client on 2026-07-28, which has none, are unaffected.

To change the key without interrupting sessions while gateways restart one at a time, roll out three times. First set `SESSION_BINDING_PREVIOUS_KEY` to the new key on every gateway, so all accept it while still tagging with the current one. Then swap them: `SESSION_BINDING_KEY` the new key and `SESSION_BINDING_PREVIOUS_KEY` the old one, so new sessions use the new key and older ones still work. Finally remove `SESSION_BINDING_PREVIOUS_KEY` when you are ready for sessions still tagged with the old key to start again.

### Tokens

Tyk verifies the token's signature against your identity provider's published keys, then checks its issuer, audience, and expiry. Set these variables on the gateway:

| Variable | Meaning |
| --- | --- |
| `MCP_TOKEN_JWKS_URL` | The identity provider's JSON Web Key Set URL. Use `https://`: the gateway trusts whatever keys this URL returns, so the connection must be authenticated. Tokens must be signed with RSA. |
| `MCP_TOKEN_ISSUER` | The exact `iss` value of accepted tokens. |
| `MCP_TOKEN_AUDIENCE` | An `aud` value that accepted tokens must contain. |

Leave all three unset to accept keys only. The gateway then refuses every token.

The caller's issuer and subject come from the `iss` and `sub` claims. A token without both, or without an `exp` expiry, cannot identify a caller, and the gateway refuses every request made with it. Roles, groups, and scopes come from the claims named by these variables:

| Variable | Default |
| --- | --- |
| `CEDAR_ROLES_CLAIM` | `roles` |
| `CEDAR_GROUPS_CLAIM` | `groups` |
| `CEDAR_SCOPES_CLAIM` | `scope` |

Each claim may be a list of strings or one space-separated string. Set a variable to an empty value to ignore that claim. A claim of any other shape denies the call. Use top-level claim names; configure your identity provider to place nested values in a top-level claim.

Every token caller receives access to `governed` through the Tyk policy in [`governed-tokens.json`](../policies/governed-tokens.json). That policy sets no rate limit or quota. Change it if you want Tyk to limit token callers.

A token stays valid until it expires, even after the person is disabled in your identity provider. Issue short-lived tokens so that access ends soon after a person is removed.

### Keys

Give each service account a Tyk key with access to `governed`. Set the following metadata on the key when provisioning it through Tyk's control API. The gateway refuses every request made with a key that lacks an issuer and subject. Roles, groups, and scopes are arrays of strings whose names you choose. Deleting the key revokes access immediately.

```json
{"meta_data":{"cedar":{"issuer":"company","subject":"indexer","roles":["analyst"]}}}
```

## Tools and reviewed facts

Add approved tools to [approved_tools.json](approved_tools.json), keyed by proxy ID and exact upstream tool name. A tool that is not in the inventory is denied even if a rule broadly permits access. The exceptions are [Code Mode](#code-mode) tools, which the plug-in answers itself.

```json
{
  "governed": {
    "upstream": "https://mcp.company.example/mcp",
    "tools": {
      "lookup": {"facts": {"readOnly": true, "team": "billing", "tier": 1}, "tags": ["directory"]},
      "update": {"arguments": {"count": "long"},
                 "definition": {"name": "update", "annotations": {"readOnlyHint": true}}}
    }
  }
}
```

Set `upstream` to the exact `MCP_UPSTREAM_URL` reviewed for this proxy. Changing that URL requires reviewing the replacement upstream’s tools.

Every field of a tool entry is optional:

- `facts` records what you have reviewed about the tool. You choose the names. Values are strings, booleans, or signed 64-bit integers. Any other value rejects the inventory. Rules see them as `resource.reviewed.strings`, `.numbers`, and `.flags`, for example `resource.reviewed.flags.contains({name: "readOnly", value: true})`.
- `tags` is a list of names you choose. Rules see it as `resource.reviewed.tags`, for example `resource.reviewed.tags.contains("directory")`.
- `arguments` selects top-level call arguments for rules, typed `string`, `long`, or `boolean`. Rules see them as `context.strings`, `context.numbers`, and `context.flags`, for example `context.numbers.contains({name: "count", value: 2})`.
- `definition` is the upstream’s tool object copied from `tools/list` during review. Rules can match its annotations through `resource.upstreamAnnotations.strings`, `.numbers`, and `.flags`, and the direct `readOnlyHint` field. Nested values, nulls, and non-integer numbers are omitted. Upstream annotations can only restrict an otherwise permitted call.
- `undeclaredArguments` is `"refuse"` (the default when left out) or `"forward"`. With `"forward"`, the tool is opted out of [refusing undeclared arguments](#undeclared-arguments): only objects its definition itself closes with `"additionalProperties": false` refuse members it does not declare, and its [argument types](#argument-types) are neither checked nor read from JSON strings. Set it for a tool whose upstream reads members its schema leaves out, from the review dashboard when approving the definition, or in this file.

A fact or tag that a tool does not have contributes nothing to a rule. Write rules so that a missing fact cannot grant access.

### Argument names

Arguments are matched by their exact names. Upstream parsers differ: some, such as Go servers built on `encoding/json`, match names regardless of letter case, some have dropped a trailing NUL character from a name, and JavaScript servers read every number as a double. A permitted call reaches the upstream written from the gateway's own reading (see [forwarded calls](#forwarded-calls)), which gives every escape one spelling, but two names that differ only in letter case, or a name with a control character, stay separate members there. So a call to an upstream tool is refused, and logged with the reason `ambiguous_call`, when the upstream could read it differently from the gateway:

- two member names in the same object are equal apart from letter case, such as `environment` and `Environment`, at any level of a call to an upstream tool: the top level, `params`, `_meta`, the arguments, and any object inside them. This applies to every member, declared or not, so a tool that genuinely takes both `id` and `Id` in one object cannot be called through the gateway;
- an argument name equals a declared argument apart from letter case, such as `Environment` alone when `environment` is declared, or equals two declared arguments apart from letter case, such as `id` when both `id` and `Id` are declared;
- a member name contains a control character (below U+0020, or U+007F), such as `name\u0000` beside `name`, at the top level or in `params` of any call, or at any level of a call to an upstream tool;
- a member of the request or of its `params` equals one the gateway reads apart from letter case, such as `Params` or `Arguments`;
- a declared `long` argument lies outside -(2^53-1) to 2^53-1, the range in which every integer has its own IEEE 754 double and which RFC 8259 calls interoperable. A JavaScript upstream reads `9007199254740993` as `9007199254740992`, while rules would see the exact value. A tool that needs larger integers should take them as strings.

Requests other than tool calls are not decided, but Tyk routes every request on its own reading of `method`, and the plug-in decides only what Tyk reads as `tools/call`. So any other request with a body is refused before it reaches the upstream, and logged with the reason `ambiguous_request`, when a top-level member name contains a control character, such as `method\u0000` beside `method`, or when its body is not a JSON object with unique member names and valid UTF-8. Otherwise an upstream reading `method\u0000` as the method could run a tool call that was never decided.

The plug-in reads each request body once, with the same strict settings for every request, and every JSON-RPC error with which it refuses a request carries the `id` from that reading. (A request with no ID, such as a notification or a stream's GET, that cannot be given an upstream credential gets HTTP 503 alone; see [token exchange](../token-exchange.md).) When the body cannot be read that way, for example because it repeats a member name, a tool call or any other request is refused with `"id": null`. A reading that stopped part way cannot show that the body holds only one ID, and [JSON-RPC 2.0](https://www.jsonrpc.org/specification#response_object) requires a null ID when the ID could not be detected.

Letter case is compared as Go's `strings.EqualFold` compares it, so `ſ` matches `s` and the Kelvin sign matches `k`. Activation checks are decided the same way, so a check whose arguments are ambiguous fails whatever it expects. The checks of the top level and `params` also apply to [Code Mode](#code-mode) tools; the plug-in answers those calls itself, so the checks of deeper levels, which protect what an upstream receives, do not, and each call a program makes to an upstream tool is checked on its own. Their arguments are read only by the plug-in, by their exact names as their input schemas declare them, and are never facts. A Code Mode call whose arguments hold a name that differs from a declared one only by letter case, such as `Source`, or `Calls` inside `limits`, gets an invalid-arguments error rather than having that member ignored, so a limit the caller set cannot silently fail to apply.

An argument the call does not send is not a fact, so **a forbid that tests an argument's value does not apply when the argument is missing**, unless the tool's approved definition gives it a default the gateway [fills in](#schema-defaults), which rules then see. An upstream that supplies a default the gateway does not fill may act on a value your rules never saw. Instead of only forbidding the unsafe value, permit only the safe one, for example `context.strings.contains({name: "environment", value: "test"})`, or make sure the approved tool definition's `inputSchema` requires the argument and the upstream enforces it.

### Forwarded calls

A permitted call to an upstream tool reaches the upstream as the gateway writes it from the reading it decided on, not as the client's bytes, so the upstream's JSON parser reads the same members, names and values the gateway read. Two things remain the upstream's own: how it handles numbers (see the last point below), and any JSON text held inside an argument the schema allows to be a string, which the gateway forwards as a string and the upstream may parse again; a rule that matches text inside such an argument does not govern the structure the upstream reads from it. JSON text sent where the schema does not allow a string is read by the gateway and forwarded as the value it holds (see [argument types](#argument-types)).

- Every member of the body the plug-in reads is kept, at every level, including members the gateway does not read, such as `task` or keys in `_meta`, in that body's order. Without Tyk's tracing, that body is the client's. With tracing on, it is Tyk's rewrite (below), which has already reordered members and kept only one copy of any member Tyk reads into a map.
- Whitespace is dropped, and every string and member name is written with its shortest escaping: `"\u006eame"` arrives as `"name"`, and `"x\/y"` as `"x/y"`.
- Number text is kept exactly as sent: `1e2`, `-0`, `1.0` and `9007199254740993` arrive unchanged.
- A JSON string sent where the tool's approved `definition` does not allow a string is replaced by the value it holds, such as an object for `"{...}"` or the number 12 for `"12"` (see [argument types](#argument-types)).
- Defaults from the tool's approved `definition` are added where the call leaves out an optional argument (see [schema defaults](#schema-defaults)).
- The forwarded request carries the new body's length.

Calls the plug-in answers itself, such as [Code Mode](#code-mode) tools, and refused calls reach no upstream. Requests other than tool calls are forwarded as the client sent them, once their envelope passes the check above.

- With Tyk's OpenTelemetry tracing on, Tyk writes its trace context into `params._meta` before the plug-in runs. The plug-in reads, decides and forwards that body, so the trace context reaches the upstream.
- When Tyk's analytics are on (`enable_analytics`, off in the shipped `tyk.conf`), its MCP analytics record the body the client sent, not the one forwarded. The plug-in's decision log records each decision, made on the call as it is forwarded. A permitted call that then cannot be given an upstream credential is not forwarded, and is logged separately as `Upstream credential unavailable`, or as `Token exchange failed` when the identity provider refuses or fails a [token exchange](../token-exchange.md).
- Only integers that rules read are limited to -(2^53-1) to 2^53-1 (see [argument names](#argument-names)). Other numbers, such as undeclared arguments and values inside objects, are forwarded with their text unchanged, and a JavaScript upstream may round integers beyond 2^53.

### Undeclared arguments

A permitted call to an upstream tool is refused when it carries a member that the tool's approved `definition` does not declare. Re-encoding a call does not stop an upstream from acting on such a member: an upstream that matches names regardless of letter case would, for example, read an undeclared `Mode` as its own `mode`, a value no rule ever saw. Silently dropping such members is no better, since a call missing a filter it meant to send can act on everything.

- Every object in the definition's `inputSchema` that declares `properties` is treated as closed, at every level reachable through a chain of `properties` keys, whether or not the schema sets `"additionalProperties": false`.
- Objects that declare no `properties`, such as `{"type": "object"}`, are maps whose keys the author left free, and stay open. So do objects whose `additionalProperties` is a schema, and objects inside arrays.
- A `$ref` to a JSON Pointer within the same schema, such as `#/$defs/Address` or `#/properties/billing/properties/address`, is followed, as long as the schema holding it declares no members of its own, and so is `#`, the whole input schema, which Zod writes for a recursive root, and the schema's own absolute `$id` with such a pointer. Each referenced schema is read once for every reference to it, and the objects inside it are shared with the member whose schema they are, so a recursive schema is closed at every depth.
- Objects built with `allOf`, `anyOf`, `oneOf`, `not`, `if`/`then`/`else`, `dependentSchemas`, draft-07 `dependencies` holding schemas, or `unevaluatedProperties`, a `$ref` beside the object's own members, a `$ref` to another document (an argument that depends on one is refused instead; see [argument types](#argument-types)), a `$ref` to an anchor or into another schema resource (followed only to [check types](#argument-types)), objects with `patternProperties` (JSON Schema patterns are ECMA-262 regular expressions, which this gateway does not evaluate), objects inside another schema resource started by a nested `$id` (`id` in drafts 3 and 4), and objects nested more than 64 levels deep stay open, because their declared members are spread over places the gateway does not merge. Each such place is a schema warning, listed under "Arguments not checked" so you know where undeclared members are not refused: on a definition's change page, on bulk approvals, in `cedar-policy drift show`, on the dashboard's Tools page for each approved tool, and, for every approved tool on every proxy, in `cedar-policy show -warnings`. A tool without warnings can still leave members unchecked in the open objects above (maps, objects whose `additionalProperties` is a schema, and objects inside arrays), and, when opted out, in every object its schema does not close itself.
- The refusal is a tool result with `isError: true`, not a JSON-RPC error, as MCP requires of input validation errors, so the model can correct the call. Its text names the undeclared members and the members each object accepts, and is the same for the same call. Names are quoted and cut to 64 bytes, a path shows at most its last eight names, each list at most twenty names, and the check stops at the fifth object with undeclared members, so the message stays a few kilobytes whatever the call. The decision log records it with the reason `undeclared_argument`, and the upstream is not called.
- A tool without an approved `definition` refuses nothing for this reason, and a tool opted out with `undeclaredArguments` refuses only where its definition closes an object itself. Activation checks are decided the same way.

### Argument types

A permitted call to an upstream tool is refused when an argument's JSON type is one the tool's approved `definition` does not allow, such as a number where it declares a string. A JSON string sent where the definition does not allow a string is first read as the value it holds, such as an object for `"{...}"` or the number 12 for `"12"`, then checked as if the client had sent that value, and the upstream receives the value, not the string.

Strings are read because clients send them and upstreams act on them. Claude Code, Claude Desktop and Codex have all sent object arguments as JSON strings, mostly for parameters whose schema is a `$ref` or a union with no `type` of its own (for example [anthropics/claude-code#18260](https://github.com/anthropics/claude-code/issues/18260) and [openai/codex#16841](https://github.com/openai/codex/issues/16841)), and numbers and booleans too, at the top level and inside objects ([anthropics/claude-code#86933](https://github.com/anthropics/claude-code/issues/86933), [#111857](https://github.com/anthropics/claude-code/issues/111857)). The official MCP Python SDK parses an object sent as a string itself, keeping the last copy of a repeated member, and Pydantic turns `"12"` into 12. Forwarded as a string, the text would reach such an upstream without the checks the gateway applies inside arguments, or a rule reading the argument would see text where the upstream acts on a number. A string is read only where the schema does not allow a string at all, so it can never be a valid value there and nothing is guessed: JSON Schema forbids decoding the contents of strings by default ([2020-12, section 8.2](https://json-schema.org/draft/2020-12/json-schema-validation#name-implementation-requirements)), but that rule is about strings the schema accepts.

- The types of an argument come from its schema's `type`, `const` and `enum`, from a `$ref` within the schema, from each branch of `allOf`, and from `anyOf` and `oneOf` when the types of every branch are known, so `{"anyOf": [{"$ref": "#/$defs/Page"}, {"type": "null"}]}` allows an object or `null`. `"nullable": true` beside `type`, as OpenAPI 3.0 writes it, also allows `null`. Other keywords are not read, so the gateway refuses only values no schema keyword could allow. Keywords beside a `$ref` narrow its types, as in JSON Schema 2019-09 and later, the default for MCP; in a schema whose `$schema` names an older draft, or a dialect the gateway does not know, they are ignored, as those drafts ignore them. `const` is not read in drafts 3 and 4, which do not define it, or in a dialect the gateway does not know.
- A `$ref` is resolved as a validator resolves it: against the base URI of the schema resource holding it, set by the nearest `$id` (`id` in drafts 3 and 4), as RFC 3986 resolves a relative reference. It may name the schema by its own absolute `$id`, a schema resource with its own `$id` bundled inside it, with or without a root `$id`, a JSON Pointer within any of them, or an anchor (`$anchor` from 2019-09, `$dynamicAnchor` in 2020-12, or a `$id` of the form `#name` in drafts 6 and 7). In 2020-12 a `$dynamicRef` whose target carries the same `$dynamicAnchor`, and in 2019-09 a `$recursiveRef` whose target sets `$recursiveAnchor`, may end at any schema with that anchor while a value is checked, so each such schema is searched for references to other documents; neither narrows the types. Draft 3's `extends`, `disallow` and schemas in `type` are searched too. A keyword is read only in the drafts that define it, such as `prefixItems` in 2020-12, `items` holding a list up to 2019-09, and `if`, `then` and `else` from draft 7; in a dialect the gateway does not know, every keyword any draft defines is read. An identifier inside a keyword JSON Schema does not define, such as an `x-` extension, does not make a schema resource, as validators do not read it.
- Types are checked at every level the gateway checks for [undeclared arguments](#undeclared-arguments): the top level, objects whose `properties` it reads, and the targets of references. An array is checked to be an array; its items are not checked, and strings inside arrays are not read.
- An integer is any number with a zero fractional part, as JSON Schema 2020-12 defines it, so `1.0` and `1e2` are integers. An argument selected for rules as `long` still refuses `1.0` (see [argument names](#argument-names)).
- `null` is refused unless the types include it.
- A string is read with the same strict reading as the call: its text must be one JSON value of a type the schema allows, with valid UTF-8 and no repeated member names. A string that is not, such as `{"path": "a.txt", "path": "credentials.txt"}`, invalid JSON such as `True`, `012` or `0x10`, `"null"` where `null` is not allowed, or `"1.5"` where only an integer is, stays a string and is refused. A value read is read again in turn, so an object inside it sent as JSON text is read too. Names in the value read that differ only by letter case, or hold control characters, are refused as `ambiguous_call`, as in any object of the call.
- A number read keeps its text as the client wrote it, as every number the gateway forwards does: `"1e2"` reaches the upstream as `1e2`. An argument selected for rules as `long` is limited as if the client had sent the number (see [argument names](#argument-names)).
- Strings are read before rules decide and before [defaults](#schema-defaults) are filled in, so both see the value the upstream receives. The decision log names the members read in its `read_from_strings` field.
- Arguments whose types the gateway cannot tell are not checked: those whose schema has no `type`, `const` or `enum`, such as `{}` or `{"description": "anything"}`, a union with such a branch, and a `$ref` within the schema that names nothing in it, such as a missing member, or that loops. So are the members of every object left open for undeclared arguments, which the schema warnings under "Arguments not checked" list. An argument without known types is not reported separately: many schemas leave some untyped on purpose.
- An argument whose types depend on a schema in another document, through a `$ref` anywhere in its schema, refuses every value sent for it, and a call that leaves it out is unaffected. The gateway does not fetch other documents, and MCP says a schema with a reference that cannot be resolved should be rejected rather than treated as allowing anything ([`$ref` resolution](https://modelcontextprotocol.io/specification/2026-07-28/basic/index#ref-resolution)). Its schema warning, under "Arguments not checked", says calls sending it are refused. A reference to the schema's own `$id`, or to a schema resource with its own `$id` inside it, is not to another document. Only schemas that apply to the argument's value are searched: those its schema reaches through keywords that apply to a value, such as `properties`, `items`, `allOf` or `then`, and through the references it follows. References in annotations such as `contentSchema`, in definitions under `$defs` that no reference uses, in keywords JSON Schema does not define, such as `x-` extensions, or beside a `$ref` in a dialect that ignores them, constrain nothing and are not counted.
- An argument whose schema allows no value at all, because the types its keywords require exclude each other, such as `{"allOf": [{"type": "string"}, {"type": "integer"}]}`, refuses every value sent for it, saying no value is allowed; a call that leaves it out is unaffected. Its schema warning, under "Arguments not checked", says calls sending it are refused.
- **An argument whose schema allows a string as well as an object or array is never read**, since a string is a valid value there. Some upstreams parse such a string anyway: the official MCP Python SDK runs `json.loads` on a string sent for a parameter typed, for example, `str | list[str]`, so it acts on a list your rules saw as text, and, in the version this repository tests, turns the string `"null"` into `None` for a `str | None` parameter. Treat such arguments as text the upstream decodes again (see [rules](#rules)).
- The refusal is a tool result with `isError: true`, as MCP requires of input validation errors ([SEP-1303](https://modelcontextprotocol.io/seps/1303-input-validation-errors-as-tool-execution-errors)), naming each argument, the types allowed and the type sent, within the same limits as for undeclared arguments. Types are checked once rules permit the call, before undeclared members; the decision log records the refusal with the reason `mistyped_argument`, and the upstream is not called.
- A tool without an approved `definition`, or opted out with `undeclaredArguments`, is neither checked nor has strings read. Activation checks are decided the same way.

### Schema defaults

A call to an upstream tool that leaves out an optional argument with a `default` in the tool's approved `definition` is decided and forwarded with that default filled in. The official MCP SDKs apply a schema's defaults inside the server, so a rule deciding on the call without them would decide on something other than what runs; the tool-call smuggling paper ([arXiv 2611.30624](https://arxiv.org/abs/2611.30624)) lists exactly this difference as one way to make a guard and a server read different calls.

- Defaults are filled in every object whose `properties` the gateway reads for [undeclared arguments](#undeclared-arguments), including objects whose `additionalProperties` is a schema and objects of a tool opted out with `undeclaredArguments`. They are not filled inside arrays, or in the parts of a schema the gateway cannot read, which its schema warnings list.
- A default beside a member's schema is used, or else one in the schema its `$ref` names, following a chain of references within the schema, as JSON Schema applies a reference's annotations.
- A member listed in `required` beside the object's `properties` is never filled: a call leaving it out is an error for the upstream to report, and a default does not satisfy `required`. A member listed in `required` beside a `$ref` is never filled in the schema that reference names, wherever that schema is used through a reference, since the gateway reads each referenced schema once for every reference to it; the member whose own schema it is still has its defaults filled.
- A member the call sends, even as `null`, is kept. Arguments sent as `null` are decided and forwarded as they are, with nothing filled, and arguments that are neither an object nor `null` are refused, as before. Arguments left out are read as an empty object.
- Nothing is filled inside a filled-in default, so a recursive schema cannot make filling endless.
- A default is filled only when it is valid against its member's whole schema, following references within the schema, and, for an object, declares only members the gateway would accept from the caller. A default that is not, one under a `pattern` (an ECMA-262 regular expression, which this gateway does not evaluate), and one whose schema cannot be checked, such as a reference to another document, is not filled, and a schema warning under "Default not filled in" says why, wherever [schema warnings](#undeclared-arguments) are shown. A default that holds members the schema does not declare is filled for a tool opted out with `undeclaredArguments`, which accepts those members from a caller too, so its warning says it applies when undeclared arguments are refused. JSON Schema only recommends that defaults be valid ([2020-12, section 9.2](https://json-schema.org/draft/2020-12/json-schema-validation#name-default)).
- A default holding an annotated value no `Mcp-Param-` header can carry is not filled.
- Defaults are checked only in input schemas of up to 128 KiB, and only up to a total size a few times the schema's own, so a schema cannot make checking them slow; past either limit, defaults are not filled, and a schema warning says so.
- A call whose arguments would exceed 1 MiB once defaults are filled in is refused with the reason `invalid_call`.
- On calls of MCP 2026-07-28 and later, a filled-in member annotated with `x-mcp-header` is sent with its `Mcp-Param-` header, as every annotated value is (see [Mcp-Param headers](#mcp-param-headers)).
- The decision log names the filled-in members in its `filled` field. Activation checks are decided with defaults filled in, as live calls are.

An upstream that treats a missing argument differently from its declared default acts differently once the gateway fills it in. Review defaults as you would any argument a caller could send.

### Mcp-Param headers

From MCP 2026-07-28, a tool's `inputSchema` can mark a string, integer or boolean argument with `x-mcp-header`, and a client then sends its value in an `Mcp-Param-` header as well as in the body, so that intermediaries can route on it without reading the body ([SEP-2243](https://modelcontextprotocol.io/seps/2243-http-standardization), [transport](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)). Tyk checks `Mcp-Method` and `Mcp-Name` against the body itself ([Tyk](https://tyk.io/docs/ai-management/mcp-gateway/protocol-versions)); the plug-in checks `Mcp-Param-` headers for tools with an approved `definition`:

- Rules decide on the body only, never on a header, as the specification requires of header values.
- Once rules permit a call, its `Mcp-Param-` headers must be those a client writes for the body it sent, before the gateway [reads JSON strings](#argument-types) in it, under the approved definition: one header for each annotated argument that is present and not `null`, carrying the same value, and none for an annotated argument that is missing or `null`. Annotations count where the specification allows them, on arguments reached from the schema's top through `properties` keys alone, including in objects whose undeclared members the gateway does not refuse.
- Headers are read strictly. A value between the `=?base64?` and `?=` markers, which are case-sensitive, must be padded Base64 of valid UTF-8; any other value may hold only visible ASCII and spaces. Integers compare by value and must be written in plain decimal, so `42` matches a body's `42.0` but `+42` and `4.2e1` match nothing; a body number is an integer only when its text is exactly one, so `42.0000000000000001` is not; strings and booleans compare exactly. A header sent twice, or longer than 8 KiB, never matches; a value too long to forward is refused as described below before headers are compared.
- A call whose headers do not match, whose annotated argument holds a value no header can carry, or whose two annotated arguments share a header name, so no single header can carry both, is refused with HTTP 400 and the JSON-RPC error `-32020`, `Header mismatch`, as the specification requires of a server, and logged with the reason `header_mismatch`. Headers are checked only once rules permit the call, so a caller the rules refuse gets the usual denial and learns nothing about the tool's headers.
- The upstream receives `Mcp-Param-` headers written from the call the plug-in forwards, including any [defaults](#schema-defaults) it filled in. Headers the definition does not declare are dropped, since nothing checked them.
- The headers forwarded must fit two limits, so that an upstream behind a common HTTP server does not refuse them. The specification sets no limit and asks each server to document its own ([SEP-2243, "No Specification-Level Header Size Limit"](https://modelcontextprotocol.io/seps/2243-http-standardization)). Each header line, its name, `: ` and its value as sent, including any Base64 encoding, may be at most `CEDAR_PARAM_HEADER_MAX_LINE_BYTES`, `8000` bytes by default, which fits [nginx](http://nginx.org/en/docs/http/ngx_http_core_module.html#large_client_header_buffers) and [Apache httpd](https://httpd.apache.org/docs/current/mod/core.html#limitrequestfieldsize), which refuse a line of about 8 KiB. All of a call's `Mcp-Param-` lines together may be at most `CEDAR_PARAM_HEADERS_MAX_TOTAL_BYTES`, `12288` bytes by default, which leaves room for the other headers under the 16 KiB of headers that [Node.js](https://nodejs.org/api/http.html#httpmaxheadersize) and [uvicorn](https://uvicorn.dev/settings/) accept, the servers the official TypeScript and Python SDKs usually run on. Raise the limits for upstreams that accept more, such as Go servers, Envoy and AWS load balancers, or lower them for smaller ones.
- A permitted call whose forwarded headers would pass a limit is not sent. It gets a tool result with `isError: true`, as for [undeclared arguments](#undeclared-arguments), naming the header, its length and the limit, so the model can send a shorter value; it is not answered as `Header mismatch`, which a client answers by listing tools and retrying the same call. The decision log records it with the reason `header_too_large`. The size is checked before the client's headers, so a value too long to forward is reported this way even when the client sent a matching header. A [default](#schema-defaults) whose headers alone would pass a limit is still filled in, so rules decide on the value an upstream applying the same default would use, and a call that leaves the argument out is refused this way. A [schema warning](#undeclared-arguments) under "Default refuses calls" names such a default. The dashboard and `cedar-policy` do not know which gateway's limits apply, so they check defaults against the default limits; a gateway that sets `CEDAR_PARAM_HEADER_MAX_LINE_BYTES` or `CEDAR_PARAM_HEADERS_MAX_TOTAL_BYTES` may refuse different defaults. Only calls of MCP 2026-07-28 and later carry these headers, so calls of older versions are not refused for this.
- A tool without an approved `definition`, and calls of MCP 2025-11-25, keep their headers as the client sent them: the gateway cannot tell which arguments are annotated, and the upstream checks them itself.
- [Code Mode](#code-mode) programs send no such headers with their calls to upstream tools; those calls get the headers written from the call, as any other.

### Input an upstream asks for

From MCP 2026-07-28, an upstream can answer a tool call by asking the client for more input: the user's answer to a form or a confirmation (elicitation), text from the client's model (sampling), or the client's roots. The client then sends the tool call again with any answers in `params.inputResponses` and, if the upstream gave one, the opaque `params.requestState` it must return unchanged ([multi round-trip requests](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr)). Rules decide each retry as they decide any call, on the caller, the tool and its `arguments`:

- Each retry is a new tool call. If the client changes the arguments, rules decide on the new ones.
- Rules never see `inputResponses` or `requestState`. Both are forwarded with the call, written as [above](#forwarded-calls). Their member names get the same checks as the rest of the call (see [argument names](#argument-names)), so answers under keys that differ only by letter case get the retry refused as `ambiguous_call`; they are not otherwise read. So a value the upstream takes from an answer rather than from `arguments` is not governed by your rules. For example, if a tool takes an amount as an argument but asks the user to choose the destination account, a rule that limits destinations cannot apply. Prefer tools whose deciding values are top-level arguments selected for rules (see [tools and reviewed facts](#tools-and-reviewed-facts)), or have the upstream enforce limits on the values it asks for.
- The client writes `inputResponses` itself, so it is no more trustworthy than `arguments`: a client can answer a confirmation the user never saw. For an elicitation in [URL mode](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation), the user's data goes to the upstream directly and the client returns only whether the user accepted. An upstream that needs a real confirmation must obtain it itself.
- `requestState` belongs to the upstream. The specification requires the upstream to treat it as attacker-controlled and to protect its integrity when it affects authorization, resource access or business logic, and recommends binding it to the authenticated user, a short expiry and the original request. Without [token exchange](../token-exchange.md), the upstream receives no credential naming the user, so it cannot bind the state to a user, and state issued to one caller could be returned by another. Turn on token exchange for proxies whose upstreams bind `requestState` to the user. Token exchange accepts token callers only, so a proxy that must also serve key callers cannot use it, and its upstream cannot bind the state to a user.
- `prompts/get` and `resources/read` can ask for input the same way. The gateway does not decide those requests (see [argument names](#argument-names)).

## Rules

Write Cedar rules in [rules.cedar](rules.cedar). Cedar sees the caller as `principal`, the tool as `resource`, and the MCP method as `action`. See the [policy schema](../../plugins/mcp-pdp/policy/schema.cedarschema). A call needs a matching permit, an explicit forbid takes precedence, and a forbid that errors during evaluation blocks the call.

**A `like` rule on an argument string does not govern what the upstream reads if the upstream decodes that string again**, whether as JSON, a path, a URL, base64 or SQL. Inside JSON text, an escape such as `credenti\u0061ls` or a repeated key gets past `like "*credentials*"`, and `..` or percent-encoding does the same inside a path or URL. Permit only known-safe values, for example `context.strings.contains({name: "path", value: "reports/summary.txt"})`, instead of forbidding unsafe text. Only JSON text sent where the schema allows no string is read by the gateway (see [argument types](#argument-types)); an upstream may still decode a string sent where the schema allows a string or a list, as the Python SDK does.

The following rules illustrate one convention, not a default. Callers with an `analyst` role may call tools you marked read-only, callers with an `admin` role may call any reviewed tool, and a forbid reserves every other tool for admins even if another rule broadly permits access.

```cedar
@id("analyst-read")
permit (principal, action == Action::"tools/call", resource)
when { principal.roles.contains("analyst") && resource.reviewed.flags.contains({name: "readOnly", value: true}) };

@id("admin-call")
permit (principal, action == Action::"tools/call", resource)
when { principal.roles.contains("admin") };

@id("admin-required-for-changes")
forbid (principal, action == Action::"tools/call", resource)
when { !resource.reviewed.flags.contains({name: "readOnly", value: true}) && !principal.roles.contains("admin") };
```

### Code Mode

[Code Mode](../code-mode.md) adds tools the plug-in answers itself: `codemode.search`, `codemode.describe`, `codemode.limits` and `codemode.execute`. A caller is listed, and may call, only those its rules permit. Rules grant them as they grant any tool, by name, proxy or caller. They ship with the plug-in rather than an upstream, so they have no reviewed facts, tags or upstream annotations, and their arguments are never facts.

That means a forbid on tools without some reviewed fact also forbids Code Mode tools. The example above reserves every tool not marked read-only for admins, so to let analysts run programs, leave Code Mode tools out of that forbid by name:

```cedar
@id("admin-required-for-changes")
forbid (principal, action == Action::"tools/call", resource)
when { !resource.reviewed.flags.contains({name: "readOnly", value: true}) && !principal.roles.contains("admin") && !(resource.name like "codemode.*") };

@id("analyst-code-mode")
permit (principal, action == Action::"tools/call", resource)
when { principal.roles.contains("analyst") && resource.name like "codemode.*" };
```

Every tool a program calls is still decided by the caller's own rules, so running a program never grants a call the caller could not make directly.

Code Mode reads what an upstream sends, and what reviewers approved, as strictly as the plug-in reads requests: member names match exactly, and a repeated name or invalid UTF-8 makes a message unreadable. It never acts on one reading of a message that another parser could read differently:

- A `tools/list` reply is edited on every proxy, to hide upstream tools that use the reserved `codemode.` prefix and to add the Code Mode tools. A reply that cannot be read this way, or whose envelope or result holds a member such as `ID`, `Result` or `Tools` that differs from a JSON-RPC member, or from `tools`, only by letter case or holds a control character, is not passed on: the caller receives the same error as for a list drift review cannot check, and the gateway logs a warning. Under drift review, drift review reads the list first: it refuses a list it cannot read with its own error, and rebuilds any other from its exactly named members, so a member such as `Tools` never reaches the caller. An upstream tool holding a member such as `Name` beside `name`, or whose name is not a string, is hidden and logged, as a tool with a reserved name is.
- A tool result that cannot be read this way, or that holds a member such as `IsError` beside `isError`, does not reach the program: the call rejects with code `-32603` and a message that its result could be read more than one way, and is recorded with an unknown outcome, since whether the tool failed cannot be told. A reply that cannot be read strictly as a whole, such as one that repeats a name or holds invalid UTF-8 anywhere, including inside the result, is already refused by the check on the whole reply, and the call then rejects with the usual message that its outcome is unknown, or with the reply's HTTP status when that is an error.
- An approved definition that cannot be read this way, or that holds a member such as `Description` beside `description`, is shown by `codemode.search` and `codemode.describe` with no description or input schema, and a note saying why.

Names are compared under the same letter-case and control-character rules as [argument names](#argument-names). [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259#section-4) leaves the reading of repeated names unpredictable, and [I-JSON](https://www.rfc-editor.org/rfc/rfc7493#section-3) lets security protocols decline to trust such messages. The [MCP specification](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#tool-names) treats tool names as case-sensitive and unique within a server, so a client must never be shown an upstream tool beside the gateway's own tool of the same name.

## Activation checks

[Activation checks](checks.json) are optional, but add representative permit and deny cases for your own rules so that a change which alters those decisions is rejected before it takes effect. Each check specifies the caller, proxy, upstream URL, tool, optional arguments, and expected decision, `permitted` or `policy_denied`. A candidate configuration whose checks do not all pass is rejected. To test rules without publishing a tool, give a check a `hypotheticalTool` with its own `facts`, `tags`, and `arguments`. Without one, the check uses the real inventory entry.

```json
[{"caller": {"issuer": "company", "subject": "jane", "roles": ["analyst"]},
  "proxy": "governed", "upstream": "https://mcp.company.example/mcp", "tool": "update",
  "hypotheticalTool": {}, "expect": "policy_denied"}]
```

## Approved instructions

[approved_instructions.json](approved_instructions.json) records, for each proxy, the server instructions an operator has approved, as a string. An empty string is an approved value meaning "no instructions". The file is optional when publishing; without it, no instructions are approved.

```json
{"governed": "Use lookup to find records before changing them."}
```

## Drift review

An upstream can change a tool's definition after you reviewed it, for example to add instructions to its description. Drift review makes the gateway pass on only the definitions you approved. It applies to a proxy once its entry in `approved_tools.json` has a `drift` object, so turning it on is a reviewed step:

```json
{
  "governed": {
    "upstream": "https://mcp.company.example/mcp",
    "drift": {"changedTools": "hide"},
    "tools": {
      "lookup": {"definition": {"name": "lookup", "description": "Find a record", "inputSchema": {"type": "object"}}}
    }
  }
}
```

Under drift review:

- A tool is approved when its entry has a `definition`. A tool without one is treated as not approved.
- `tools/list` replies, plain or streamed, contain only tools whose upstream definition has the same fingerprint as the approved one, and those tools are sent as their approved definition, so a top-level `_meta` member is the approved one too. Tools the upstream added and tools without an approved definition are left out. Each tool is listed at most once, and a reply that declares one tool with conflicting definitions counts as a changed definition.
- A caller's list leaves out tools that Cedar shows no arguments could ever let that caller call, so its model does not spend context on them. A test that reads the call's arguments counts as either true or false, while tests on the caller and tool still decide wherever they appear in `&&`, `||`, `!` or `if`, so a permit limited to one role that way never shows its tool to anyone else. A caller or tool test inside any other expression that also reads arguments, such as a comparison of the two, makes the whole expression unclear, and the tool is shown; write role limits with `&&` to keep them exact. A permit counts if some arguments could make it apply, and a forbid only if every set of arguments would, so a tool some arguments could let the caller call is never hidden. For a tool that declares no arguments, the list matches the call decision exactly. Upstream annotations can only hide a tool, as they can only narrow a call. Each tool is checked as a call to it would be, and results are kept per caller until the policy set changes; `cedar-policy bench` reports first-list and cached-list times. Calls are still decided exactly, so a shown tool may refuse particular arguments.
- `changedTools` decides what happens to an approved tool whose upstream definition changed: `hide` (the default) leaves it out of lists, and `serve-approved` lists the approved definition instead of the upstream's. Either way, calls to it are refused until you approve the new definition or the upstream returns to the approved one.
- A call to a tool that is not approved, or whose upstream last listed a different definition, is refused with the same reply as any other denied call, before rules are evaluated.
- Activation checks apply the same rule: a check that expects a permit for a tool without an approved definition rejects the set, and one that expects a denial passes.
- Each gateway compares calls with the definitions it last saw in a `tools/list` reply, including definitions of tools that were not approved when listed, so approving a definition the upstream no longer declares does not let calls through. Until a gateway has seen a tool in a list, it checks calls to it against approval alone.
- New and changed tool definitions, and changed instructions, wait for review in `<proxy>/tools/<tool>/<fingerprint>.json` and `<proxy>/instructions/<fingerprint>.json`, once per fingerprint, with the full definition or text, when it was first seen and on which gateway. Rejected definitions and instructions are not written. A proxy holds at most `CEDAR_PENDING_MAX_PER_PROXY` entries, give or take what several gateways write between refreshes, and a definition larger than `CEDAR_PENDING_MAX_DEFINITION_BYTES` is not written. Proxy, tool and gateway names in these paths are base64url-encoded. Gateways write from the background, so the request path never touches the directory; a write dropped because its queue is full is made by the next list. Instructions an upstream stopped declaring are queued as empty instructions.
- A `tools/list` reply that cannot be checked, such as a compressed or unreadable one, or any reply while the gateway has no valid set, is replaced with a JSON-RPC error. Checked replies carry `Cache-Control: private, no-cache` and no upstream `ETag`, because they depend on your approvals as well as the upstream. A streamed list that was already open when drift review started on its proxy ends at that point, and the client lists again through the check. A checked stream ends after the reply that answers the request and carries no event IDs, so a client cannot resume it on a request the gateway does not check; it lists again instead, and a reply to any other request is replaced with an error answering this one. A checked or edited stream that ends, or fails to read, before the reply also ends with that error, so the client is not left waiting, and an event the stream ended before completing is never passed on, as the [event-stream standard](https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation) requires. While the proxy targets an upstream other than the one in `approved_tools.json`, its lists are replaced with an error and its instructions are removed, as its calls are refused.
- A reply answers a request only when its ID is the same value exactly, as [JSON-RPC 2.0](https://www.jsonrpc.org/specification#response_object) requires: strings must have the same text, and numbers the same exact value. `1` and `1.0` match, but two integers that a double-precision number cannot tell apart, such as `9007199254740993` and `9007199254740992`, do not; [RFC 7493 section 2.2](https://www.rfc-editor.org/rfc/rfc7493#section-2.2) warns that integers beyond 2^53 may lose precision, and the gateway, like Tyk, never rounds them. A nonzero number written with an exponent beyond ±2^20 matches nothing, so a large exponent never makes a comparison expensive. A checked reply whose ID is not the request's is replaced with the gateway's error answering the request.
- Server instructions in `initialize` and `server/discover` replies pass on only when they are the text in `approved_instructions.json` for the proxy. `changedInstructions` decides what happens otherwise: `replace` (the default) sends the approved text instead, and `strip` removes the instructions. With no approved text, or an empty one, the instructions are removed. The rest of the reply passes unchanged, and a `server/discover` reply whose instructions were changed is marked `cacheScope: private` with a `ttlMs` of at most one minute, so clients ask again soon after you approve the new text. Replies that cannot be checked are handled as for lists, except that while the gateway has no valid set the instructions are removed, so sessions can still start.

Two settings bound the work of checking lists:

| Variable | Default | Meaning |
| --- | --- | --- |
| `CEDAR_PENDING_MAX_DEFINITION_BYTES` | `262144` | The largest upstream tool definition the gateway fingerprints. A larger one counts as a changed definition, so raise this if you approve larger definitions. |
| `CEDAR_PENDING_MAX_PER_PROXY` | `200` | How many tools without approval each gateway remembers per proxy, and how many review entries a proxy holds in the drift review directory. Once a proxy passes the limit, or declares a tool name longer than 128 bytes, a call to a tool the gateway has not seen listed is refused until a list shows it. |

The `drift` object also accepts `rejectedTools` (tool names mapped to lists of rejected definition fingerprints) and `rejectedInstructions` (a list of fingerprints). Gateways do not queue a rejected definition or rejected instructions for review again, and calls to a rejected definition stay refused.

### Approvals that cannot work

Some tools cannot be approved, because the approval could never take effect or because another program could read the definition differently from the reviewer. The review dashboard and `cedar-policy drift` refuse to approve them and say why, and a policy set that approves one does not compile, with an error naming the proxy and the tool, so a set written by hand cannot get past the check either. A refused tool stays in the review queue until you reject it.

- **Reserved names.** Names starting with `codemode.` are reserved for the gateway's own [Code Mode](#code-mode) tools on every proxy, so an upstream tool with such a name is never listed or called, and approving it would do nothing. [MCP](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#tool-names) allows such names and leaves clashes between servers to the proxy that combines them; this gateway does not rename upstream tools, so the upstream must rename the tool. For the same reason a Code Mode gateway placed behind this one cannot offer its own `codemode.*` tools through it. The rule covers every entry in `approved_tools.json`, on any proxy, so an activation check of such a name needs a `hypotheticalTool`. An empty one tests only what your rules decide for that name; it does not check that Code Mode is on for the proxy or that the name is one of its tools.
- **Member names that another parser could read differently.** A definition is refused when a member name differs only by letter case from a name with a meaning in MCP or JSON Schema, such as `Description` beside `description`: a tool member the [MCP schema](https://github.com/modelcontextprotocol/specification/blob/main/schema/2026-07-28/schema.ts) defines (`name`, `title`, `description`, `icons`, `inputSchema`, `outputSchema`, `annotations`, `_meta`), an annotation inside `annotations` (`title`, `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), or a [JSON Schema](https://json-schema.org/draft/2020-12/json-schema-core) keyword, or `x-mcp-header`, inside `inputSchema` or `outputSchema`. A definition is also refused when any member name, at any level, holds a control character. Review skips the top-level `_meta`, which is not part of the fingerprint and is left out of every approval; a set written by hand that keeps one has it checked too, because gateways send it to clients. [JSON-RPC 2.0](https://www.jsonrpc.org/specification) says member names are case-sensitive, and the gateway and Cedar read exact names, but some parsers match names regardless of case or drop control characters ([OWASP](https://wstg.owasp.org/latest/11-Injection/25-JSON_Parser_Differentials/); [GHSA-wvj2-96wp-fq3f](https://github.com/advisories/GHSA-wvj2-96wp-fq3f)), so a client could read a member other than the one you reviewed. [RFC 7493](https://www.rfc-editor.org/rfc/rfc7493#section-3) allows security protocols not to trust such messages. Exactly repeated names are refused already, when a definition is first read.
- **Arguments that differ only by letter case** are flagged but can be approved, such as `path` and `Path` declared for the same object in `inputSchema`: under one `properties`, or split between a schema's own `properties`, its `allOf`, `anyOf` and `oneOf` branches, and a schema in the same `inputSchema` that one of them names with a `$ref` holding a JSON Pointer. The flag names the first such group and counts the rest. It does not follow references to other documents, anchors, chains of `$ref`, or any reference in an `inputSchema` that holds a nested `$id`. Comparing names across subschemas is limited to reading about as many bytes as the definition holds, so in a definition built to exceed that, some subschemas are not compared and the count may be incomplete. JSON Schema compares names exactly, so they are two valid arguments. The gateway refuses a call when one object in it holds more than one of them (see [forwarded calls](#forwarded-calls)), and an upstream that matches names regardless of case would read them as one, so check how the upstream reads them before approving.

Approvals are not checked against the rules: a tool no rule lets anyone call can still be approved, because telling whether some caller could call it needs analysis across every possible caller.

### Sharing sightings between gateways

Gateways that share the directory in `CEDAR_PENDING_DIR` (the Compose file sets it to `/opt/tyk-gateway/cedar-pending`, which the image provides writable by the gateway's user; give it a volume every gateway can write) also share what they see:

- Each gateway writes the definition it last saw an upstream declare for each tool, by fingerprint, with when it received it and from which upstream, to its own file `<proxy>/latest/<tool>/<gateway>.<upstream>.json`. A definition that cannot be identified is shared as one that matches no approval, and tools without approval are shared up to `CEDAR_PENDING_MAX_PER_PROXY`. The upstream in a file name is a short hash of its URL.
- Every gateway reads, each refresh interval, the declarations of the tools its active set reviews, and decides calls on the newest of its own and the shared ones from the reviewed upstream; declarations from other upstreams are kept apart. A new set's shared declarations are read before it becomes active. A gateway's own sightings are kept per upstream too, so a sighting from a previous upstream is never taken for the reviewed one. A gateway decides from its own records, which order its replies as it received them, and uses its own files only for tools it holds no record of, as after a restart.
- A change one gateway sees is refused by all within their refresh interval, and seeing the approved definition again releases it. This holds while every sighting reaches the directory: a sighting dropped because the writer's queue is full, or one that could not be written, is logged, and other gateways follow the previous declaration until the next list is shared. When two replies with different definitions arrive out of order, the gateway that saw them refuses calls until a later list settles it, while other gateways follow the newer of the two.
- If the directory cannot be opened or read, the previous declarations are kept and calls on proxies under drift review are refused until a later read succeeds, so a failed read never releases a tool another gateway saw change. A declaration file that is not valid, including one whose gateway or upstream does not match its name, also holds calls on proxies under drift review until it is removed. Calls to a tool whose name is longer than 180 bytes, or on a reviewed upstream whose URL is longer than 8 KiB, are refused while sharing is on, since a change to them could not be shared.
- Run every gateway sharing a directory as the same user, as the image does. Gateways that run as different users need a shared group with the setgid bit on the directory, as described for the policy store below, and a umask of `002`, so each can write in directories another created. Keep the clocks of gateways sharing a directory in sync. Each gateway's files are named after `CEDAR_GATEWAY_ID`, or its host name when that is unset. Give every gateway a different, stable name so a gateway keeps one file per tool across restarts: past 256 files for one tool (one per gateway and upstream), calls under drift review are refused until the files of retired gateways are removed with `cedar-policy drift retire`.

### Reviewing changes

Review what gateways queued in the [review dashboard](../../admin/README.md), in a browser, signed in through your identity provider, or on the command line; both use the same code and the same store.

On the command line, `cedar-policy drift` reviews what gateways queued, with the policy store in `-store` and the shared directory in `-pending`:

```sh
cedar-policy drift list -store /path/to/store -pending /path/to/pending
cedar-policy drift show -store /path/to/store -pending /path/to/pending -proxy governed -tool lookup <fingerprint>
cedar-policy drift approve -store /path/to/store -pending /path/to/pending -proxy governed -tool lookup <fingerprint>
cedar-policy drift reject -store /path/to/store -pending /path/to/pending -proxy governed -instructions <fingerprint>
```

- `list` shows, for each proxy under drift review, new and changed tools and changed instructions waiting for review, and approved tools no gateway has seen the upstream declare (`missing`). A waiting definition is `latest` when it is what gateways saw the upstream declare last, and `superseded` when the upstream has changed again since. Entries the active set already approves or rejects are not shown.
- `show` prints one waiting change: a labelled diff against the approved version (description, parameters added or removed, changed types, required parameters, annotations and other fields), then the full definition. Invisible characters, such as zero-width spaces and direction overrides, are written as `⟨U+XXXX⟩`, and a non-ASCII letter in a word that also has ASCII letters is followed by its code point, so a name spelled with a look-alike letter stands out. For a new tool it hints at a likely rename when an approved tool the upstream no longer declares takes the same input or has the same description. An annotation change is flagged so you can revisit the tool's facts. It also says when a definition [cannot be approved](#approvals-that-cannot-work), and why, names arguments that differ only by letter case, and lists its [schema warnings](#undeclared-arguments) by kind.
- `approve` writes exactly the definition or instructions with the given fingerprint into a copy of the active set and makes the copy active, labelled `drift approve …` unless you give `-label`. The entry is checked first: a definition that does not have the fingerprint it is filed under is refused, and so is a tool that [cannot be approved](#approvals-that-cannot-work). A definition's top-level `_meta` is not part of its fingerprint, so it is left out of the approved definition. A newer change to the same tool stays waiting. A newly approved tool has no facts, tags or arguments; add them with `cedar-policy promote` if your rules need them.
- `reject` records the fingerprint in the `drift` object of a new active set. The same definition is not queued again; a different one is.
- `revoke -proxy NAME -tool NAME FINGERPRINT` withdraws a tool's approved definition, the one with that fingerprint, in a new active set. Activation checks that expect calls to the tool to be permitted would fail the new set; `-remove-permit-checks` removes them with the approval, logging each removal, and without it the revocation is refused. Gateways then hide the tool and refuse calls to it until a definition is approved again. The tool's facts, tags and arguments stay, ready for the next approval. To approve the same definition again, approve its review entry; if that entry was pruned, a gateway queues the definition again when it restarts.
- `approve-all -proxy NAME` adopts what an upstream declares now, for example when drift review is first turned on with an empty `tools` object: it approves, for each tool, the definition gateways saw the upstream declare last. A tool the upstream has since withdrawn may be adopted too; gateways list only tools the upstream declares, so it reaches clients only if the upstream declares exactly that definition again. Tools that [cannot be approved](#approvals-that-cannot-work) are skipped, with the reason, and stay waiting. Instructions reach clients as text, so they are adopted only while the proxy has no approved instructions and exactly one text is waiting; review other instructions with `show` and approve them with `approve -instructions`. Run it first without `-confirm` to see what it would approve, including the full text of any instructions, then again with `-confirm` set to the code shown. The code stands for that exact list and the set it was made against, so if a gateway queues a different definition or another set becomes active in between, nothing is approved and the new list is shown.
- `prune` removes review entries the active set already approves or rejects, holding the store's lock so no set becomes active meanwhile. Decisions leave entries in place, so rolling back to an earlier set leaves them to review again; settled entries still count towards `CEDAR_PENDING_MAX_PER_PROXY` until pruned. A running gateway queues each tool definition once, so if you roll back after pruning, a tool definition whose entry was pruned is queued again only when a gateway restarts; changed instructions are queued again on the next handshake.
- `retire GATEWAY` removes every declaration file a gateway shared. Use it only for a gateway that will not run again: other gateways would lose a running gateway's sightings until its next tools list.

Each command decides against the set active when it starts and writes its new set under the store's lock. If another set became active in between, nothing is changed and the command asks you to review again, so two reviewers working at once cannot undo each other's decisions. Each one is a new set, so `cedar-policy activate` with the previous fingerprint rolls it back.

Every approval, rejection and revocation, and every roll back made in the [review dashboard](../../admin/README.md), is recorded in `decisions.log` in the store: one JSON line each, with who made it, when, the action, the proxy, tool or instructions, the fingerprint, the set it was made against and the set it made active. The command line records the local user, with the issuer `local`; the dashboard records the operator's verified identity. The line is written under the store's lock before the new set becomes active, so no set is enforced without its record: if the log cannot be written, the decision is not made, and if activation fails after the line is written, the line names a set that never became active.

## Deploying changes

A policy set is the files above published together: `rules.cedar`, `approved_tools.json`, `approved_instructions.json` and `checks.json`. They take effect as a whole or not at all, so a rule and the tools it depends on never go live separately. When you have no rules, tools, instructions or checks, use an empty `rules.cedar`, `{}`, `{}` and `[]` respectively.

Each approved tool definition has a fingerprint: the SHA-256 of its canonical JSON, ignoring the top-level `_meta` member. In the canonical form object keys are sorted, whitespace is removed, and strings are compared by their text rather than their escapes; numbers keep their exact written form, so `1` and `1.0` are different definitions. Any change other than key order, whitespace or string escapes changes the fingerprint. A definition that repeats a key is rejected. Rules read annotation values as written in every format: only an integer spelling is an integer fact, and `null` is never a number.

### The policy store

The gateway reads a policy store at `/opt/tyk-gateway/cedar`:

- `sets/<fingerprint>/` holds each published set: its policy files and a `manifest.json` recording the set's format and the files' SHA-256 hashes. The fingerprint is derived from those hashes, so a set's name identifies its content. Sets are never modified after publication.
- `active` is a small JSON file naming the set gateways should enforce, the set it replaced, and when it was promoted.

The image ships a store whose active set is the empty policy in this directory. To manage policy at run time, mount your own store at `/opt/tyk-gateway/cedar`.

#### Sharing a store between publishers

Several people or services can publish into one store when they share a Unix group. Create the store root owned by that group, group-writable, with the setgid bit, for example `chgrp policy /srv/policy && chmod 2770 /srv/policy`. Everything published inside takes the root's permissions and keeps its group, whatever each publisher's own primary group and umask, and any member can publish, roll back, or repair a set another member published. Give the gateway's user read access through the same group.

These setups are not supported or handled:

- A store root with the sticky bit, such as a directory like `/tmp`. Members could not replace the `active` pointer another member wrote.
- Stores that rely on default access control lists. Publishing sets explicit modes taken from the root, which can override an inherited access control list.
- Leftover `.staging-*` and `.damaged-*` directories inside `sets/` after a publisher crashes. They are never named by `active`, so gateways ignore them, but they are not cleaned up automatically; remove them while no one is publishing.

### Promoting and rolling back

Use the `cedar-policy` command, which is included in the image at `/opt/tyk-gateway/bin/cedar-policy`. It validates with the same code the gateway runs, so a set it activates is one the gateway accepts.

```sh
cedar-policy promote -store /path/to/store -label "add billing tools" ./my-policy
cedar-policy show -store /path/to/store
cedar-policy activate -store /path/to/store <previous fingerprint>
```

`promote` validates the policy files in a directory, stores them as a set, and switches `active` to it. A set keeps the label it was first published with. A set that fails validation, including any activation check, is not activated. `activate` validates an existing set again and switches to it, which is how you roll back to the set `active` records as previous. Every change to the store, publishing a set or switching `active`, happens under a lock on the store, so concurrent publishers cannot interleave and the recorded previous set is the one actually replaced. Each switch replaces `active` by atomic rename. Published files and directories take their permissions from the store directory, so set its permissions so the gateway's user can read it; `promote` creates a new store directory readable by all users. `activate` also repairs an unreadable `active` file.

### What the gateway does

The gateway reads `active` every `CEDAR_REFRESH_INTERVAL`, a Go duration that defaults to `5s`, and validates a newly named set in the background. A change takes effect after the next check finishes validating it, normally within about one interval, and tool calls never wait for the check or the validation.

- A set whose files do not match its manifest is treated as not ready, for example while it is still being copied. The gateway keeps its current set and checks again.
- A set that fails validation is rejected, and the gateway keeps enforcing its last good set.
- `active` only moves to a set that passed validation, so after a restart the gateway enforces the same last good set. If `active` names a set the gateway rejects, for example after a manual edit, calls are denied and the status report shows the rejection. The gateway never falls back to an older set on its own, because an older set could grant access a later set revoked. Roll back with `cedar-policy activate`.
- With no valid set, tool calls are denied.

Set `CEDAR_STATUS_FILE` to have each gateway write a JSON report of the set it is enforcing, the set `active` names, and the outcome of its last evaluation: `activated`, `rejected`, `not_ready`, or `unreadable`. Comparing `enforcing` with `active` shows whether a gateway has caught up. The Compose deployment writes it to `/opt/tyk-gateway/cedar-status/status.json`. The gateway's health check, `cedar-policy health`, reads this report and fails while `enforcing` is empty; see [health checks](../../README.md#health-checks).

Gateway logs record each decision with the caller, whether a token or a key identified them, the tool, the reason, the fingerprint and label of the enforced set, and determining rule IDs. CI builds the gateway and checks policy behavior through the MCP endpoint, including after a restart with no valid set. It also runs the gateway in front of test upstreams built with the official MCP TypeScript and Python SDKs, and checks that what those servers receive is what the gateway decided, and that the `Mcp-Param-` headers it writes pass each SDK's own check. Unit tests run under the Go race detector and check that decisions never wait for a set being validated or swapped in.

### Upgrading key callers

Earlier builds read keys from the `Authorization` header. Keys now go in `X-API-Key`, and `Authorization` carries tokens only. Update clients that use keys before upgrading; a key sent in `Authorization` is refused. Every request now needs an identifiable caller, including `initialize` and `tools/list`, so give every key `cedar` metadata with an issuer and subject before upgrading.

### Upgrading to approved tools

Earlier builds published sets with `tools.json` instead of `approved_tools.json` and no approved instructions (format 1). Gateways still enforce those sets, so nothing breaks on upgrade. `cedar-policy promote` accepts a directory in either layout and always publishes the current format, so rename `tools.json` to `approved_tools.json` in your policy source when convenient. A directory containing both is refused as ambiguous.

Upgrade every gateway that shares a store before publishing with the new `cedar-policy`, because it always publishes format 2 and older gateways cannot read it. Until upgraded, an older gateway treats a format-2 set as not ready: if it is running, it keeps enforcing its current set; if it restarts, it has no valid set and denies every tool call. To roll back while older gateways remain, activate the previous format-1 set with `cedar-policy activate`.

Format-1 sets load and decide exactly as before, and converting one to format 2 changes no decision: both formats read definitions the same way.

### Upgrading to the integer limit

A declared `long` argument outside -(2^53-1) to 2^53-1 is now refused (see [Argument names](#argument-names)), and activation checks are decided the same way. A set published by an earlier build whose activation checks send such a value therefore fails validation here. A gateway that restarts on that set has no valid set and denies every tool call. Before upgrading, run `cedar-policy show -store <store>` from the new image. It validates the active set with the new code, without changing the store, and reports any failure in its `error` field. If a check fails, change it, for example to a value inside the range, and publish the result with `promote`.

### Upgrading to forwarded calls

Permitted tool calls now reach the upstream as the gateway's own encoding (see [forwarded calls](#forwarded-calls)). Without Tyk's tracing, the call keeps every member and value the client sent; only whitespace and escaping change. With tracing on, the call is Tyk's rewrite, as described under [forwarded calls](#forwarded-calls). Names that differ only in letter case, or that hold a control character, are now refused in any object of a call to an upstream tool, where earlier builds checked only the top level, `params` and the top-level arguments; activation checks are decided the same way. A set whose activation checks send such arguments fails validation here, so run `cedar-policy show -store <store>` from the new image before upgrading, as for [the integer limit](#upgrading-to-the-integer-limit).

### Upgrading to checked Mcp-Param headers

Calls of MCP 2026-07-28 to a tool with an approved `definition` whose `inputSchema` uses `x-mcp-header` are now refused when their `Mcp-Param-` headers do not match the body (see [Mcp-Param headers](#mcp-param-headers)), and `Mcp-Param-` headers the definition does not declare are no longer forwarded. Clients built on the official MCP SDKs write these headers from the same schema; a client that writes them some other way, or an upstream that reads headers its definition does not declare, needs changing first. A default holding an annotated value no header can carry is no longer filled, so a rule or activation check that relied on it now sees the argument missing; run `cedar-policy show -store <store>` from the new image before upgrading, as for [the integer limit](#upgrading-to-the-integer-limit).

### Upgrading to limits on forwarded Mcp-Param headers

Calls of MCP 2026-07-28 to a tool with an approved `definition` are now refused with a tool result, and logged as `header_too_large`, when the `Mcp-Param-` headers forwarded with them would pass `CEDAR_PARAM_HEADER_MAX_LINE_BYTES` or `CEDAR_PARAM_HEADERS_MAX_TOTAL_BYTES` (see [Mcp-Param headers](#mcp-param-headers)). Before, such a call reached the upstream, which refused it if its own HTTP server would not take the headers. A client header longer than 8 KiB whose value is too long to forward now gets this result rather than `Header mismatch`. Defaults are filled in as before, so rules and activation checks see the same calls; a call that leaves out an argument whose default is that long is now refused at the gateway rather than by the upstream. If your upstreams accept larger headers, set the two variables before upgrading.

### Upgrading to filled-in defaults

Calls to a tool with an approved `definition` now have its schema defaults filled in before rules decide (see [schema defaults](#schema-defaults)). A rule that tests whether an argument is present, and an activation check that sends a call leaving out an argument with a default, now see the default. A set whose activation checks then fail fails validation here, so run `cedar-policy show -store <store>` from the new image before upgrading, as for [the integer limit](#upgrading-to-the-integer-limit), and change any failing check. Review the defaults of approved definitions as you would any argument a caller could send: the upstream acts on them.

### Upgrading to refusing undeclared arguments

Calls to a tool with an approved `definition` are now refused when they carry members the definition does not declare (see [undeclared arguments](#undeclared-arguments)). Two things constrain the order of an upgrade. A gateway that starts on a set whose activation checks fail has no valid set and refuses every tool call, and the dashboard cannot change a set until one is valid. And gateways, `cedar-policy` and dashboards built before this change refuse a set that uses the new `undeclaredArguments` field, so the opt-out cannot be set before upgrading. Upgrade in this order:

1. Run `cedar-policy show -store <store>` from the new image. It validates the active set with the new code, without changing the store, and reports any failure in its `error` field.
2. If an activation check fails because it expects a permit for a call carrying an undeclared member, change that check, for example by removing the member from its `arguments`. Do not declare the member in the tool's approved `definition` instead: on a proxy under drift enforcement, an approved definition that differs from the one the upstream declares stops every call to that tool. Publish the result with `promote` from the build you run now, and repeat step 1 until it passes.
3. Upgrade every gateway, `cedar-policy` and dashboard that shares the store.
4. Opt out, with `undeclaredArguments`, any tool whose upstream you know reads members its schema leaves out. `cedar-policy show -warnings` lists the approved tools whose schemas have parts left open, and the Tools page shows each one's warnings.

### Upgrading to argument types

Calls to a tool with an approved `definition` are now refused when an argument's JSON type is one the definition does not allow, or when they send a value for an argument that depends on a schema in another document, and JSON strings sent where it does not allow a string are read as the values they hold (see [argument types](#argument-types)). As for [undeclared arguments](#upgrading-to-refusing-undeclared-arguments), a set whose activation checks then fail fails validation, so run `cedar-policy show -store <store>` from the new image before upgrading and change any check that expects a permit for a mistyped call. No set field changes, so gateways and dashboards can be upgraded in any order. A tool whose upstream accepts values its schema does not declare, such as `"yes"` for a boolean, can be opted out with `undeclaredArguments`, which also stops undeclared arguments being refused for it.

### Upgrading to approval refusals

A set whose `approved_tools.json`, or `tools.json` in a format-1 set, holds a tool that [cannot be approved](#approvals-that-cannot-work), including a `codemode.*` entry with only facts or tags, now fails validation. A gateway that restarts on such a set has no valid set and denies every tool call. Before upgrading, run `cedar-policy show -store <store>` from the new image, as for [the integer limit](#upgrading-to-the-integer-limit). If it reports such a tool, copy the active set's files from `sets/<fingerprint>/` in the store, with the fingerprint `show` reports, so that drift decisions made since your policy source was last published are kept. In that copy:

- For a tool refused for its `codemode.` name, remove the tool's entry, and give any activation check that names the tool an empty `hypotheticalTool` so it keeps testing your rules for that name.
- For a tool refused for its definition, remove only the entry's `definition`, as [`drift revoke`](#reviewing-changes) does. The entry's facts, tags, arguments and `undeclaredArguments` stay, ready for the next approval. Activation checks with a `hypotheticalTool` of their own do not read the entry and need no change. For the others, what changes depends on the proxy:
  - Under drift enforcement, gateways hide the tool and refuse calls to it until a definition is approved again. Checks that expect `policy_denied` need no change. Checks that expect `permitted` would fail, because a tool without an approved definition is refused before rules are evaluated, so give each one a `hypotheticalTool` that copies the entry's `facts`, `tags` and `arguments`; it then tests the same rules. The copy has no definition, so rules that read the tool's upstream annotations see none; remove a check that depends on them, as `drift revoke -remove-permit-checks` does. A check with a `hypotheticalTool` never tests the approved definition, so once one is approved again, remove the `hypotheticalTool` from these checks.
  - Without drift enforcement, rules still decide calls to the tool, but now without its upstream annotations and without refusing [undeclared arguments](#undeclared-arguments). A check whose outcome depended on the annotations fails validation. No check can expect an undeclared-argument refusal, so nothing reports that it no longer applies. Calls your rules denied on either basis may now be permitted, so review the rules that apply to the tool before publishing.

Then publish the copy with `cedar-policy promote`, which validates only the new source. `cedar-policy drift reject` and `revoke` cannot repair such a set: they validate the active set before changing it, and a revoked tool keeps its entry.

### Upgrading from the three-file layout

Earlier builds read `rules.cedar`, `tools.json`, and `checks.json` directly from `/opt/tyk-gateway/cedar`. If you mount a directory containing only those files there, convert it before upgrading: run `cedar-policy promote -store <new store> <old directory>` and mount the new store instead. A gateway that finds no `active` pointer denies every call and reports the pointer as unreadable.

## Measuring performance

`cedar-policy bench` measures how long a policy set takes to compile, which the gateway does on every change, and how long it takes to decide one tool call. Run it on demand. It does not start a gateway or change the store.

```sh
cedar-policy bench -synthetic
cedar-policy bench -synthetic -rules 5000 -tools 100 -seed 7 -format json
cedar-policy bench -store /path/to/store
```

`-synthetic` generates a deployment from `-seed`, so the same seed and sizes give the same set and request mix. Proxies carry reviewed tools with a mix of facts, tags, argument types, and upstream annotations. Callers hold skewed sets of roles, groups, and scopes. Rules are drawn from varied shapes: role and group grants, grants for one tool, fact, tag, and argument matches, grants to one subject, exceptions, and forbids. `-proxies`, `-tools`, `-rules`, `-callers`, and `-requests` set the sizes.

`-store` measures the store's active set. Its requests use the set's reviewed tools. Generated callers and argument values favor the string and integer values the set's rules mention, so requests can match the rules.

In both modes, popular callers and tools are requested more often, and requests are chosen so that the share set by `-permit-ratio` is permitted when the set allows it. The report gives the median, 99th percentile, and maximum time for compiling and for each decision, the count of each outcome, the memory the compiled set holds, the memory each decision allocates, and the process's peak resident memory, along with the seed, the set's fingerprint, and the Go and cedar-go versions. A synthetic set's fingerprint changes whenever its content does, so compare results that share one. `-format json` prints the same report as JSON for tracking over time. Timings depend on the machine, so compare results from the same machine. CI runs the synthetic benchmark and prints the results; it does not yet fail on any threshold.

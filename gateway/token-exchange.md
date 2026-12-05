# Token exchange

By default the gateway forwards a permitted request to its upstream, the MCP server behind the proxy, without the caller's credential: Tyk removes it after authentication. With token exchange on for a proxy, the gateway instead sends the upstream a token issued for that upstream alone and naming the same user. It obtains the token from your identity provider with OAuth 2.0 Token Exchange ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)), exchanging the caller's own token, and forwards it as `Authorization: Bearer <token>`.

The upstream can then check who the user is and that the token was meant for it, without ever seeing the token the caller presented to the gateway. This is impersonation: the issued token names the user as its subject. Whether it also identifies the gateway depends on the identity provider; see [Naming the gateway in the issued token](#naming-the-gateway-in-the-issued-token-optional).

## How a request is handled

1. Tyk authenticates the caller's token, and the plug-in keeps it for the request. It is never logged.
2. The plug-in decides the request as usual. A request it refuses never reaches the identity provider.
3. For a request it forwards, the plug-in exchanges the caller's token at the token endpoint, sending:
   - `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`;
   - the caller's token as `subject_token`, with `subject_token_type=urn:ietf:params:oauth:token-type:access_token`;
   - exactly one parameter naming the proxy's upstream, as `EXCHANGE_TARGET_PARAMETER` chooses (see [Naming the upstream](#naming-the-upstream)): `resource`, the canonical URI of the upstream MCP server (its address in the standard form the MCP specification defines), or `audience`, the identity provider's name for the upstream. The two are never sent together;
   - `scope`, when one is configured for the proxy.

   The gateway authenticates with its own client ID and secret, sent with HTTP Basic authentication.
4. When the proxy has a scope configured, the gateway checks that the scope the reply reports is no wider than the scope it requested (see [Checking the issued scope](#checking-the-issued-scope)).
5. The issued token replaces the request's `Authorization` header and the request is forwarded.

Every forwarded request is covered, in both supported protocol versions: tool calls the rules permit, the handshakes, `tools/list` and every other method, notifications, and the event stream and session teardown of protocol `2025-11-25`. Code Mode tools are answered by the plug-in itself and never reach an upstream, so they need no exchange. A program's tool calls come back through the gateway as the caller and are exchanged like direct calls.

Issued tokens are cached in the gateway's memory only, never in Redis or on disk. An entry is keyed by a hash of the caller's token, the target parameter, the resource, the audience and the scope. It expires before either token's lifetime ends, using the issued token's `expires_in` counted from when the request was sent, the caller's own token expiry, and the configured expiry margin. The gateway reuses a cached token without asking the identity provider again, so a revoked session or a policy change at the provider can prevent a fresh exchange while the gateway can still reuse the cached token. A reply without `expires_in` is used for its request and not cached. Concurrent requests that need the same exchange share one request to the identity provider. The gateway passes the issued token on unchanged.

The provider can issue a token that outlives the caller's token. The gateway stops using it when the caller's token expires, but an upstream that checks the issued token locally can still accept it until its own expiry. Keep the issued token's lifetime short at the provider if the upstream needs to limit that window. [RFC 8693 section 2.1](https://www.rfc-editor.org/rfc/rfc8693#section-2.1) leaves revocation propagation to each deployment.

## Turning it on for a proxy

1. List the proxy in `EXCHANGE_PROXIES`, with its upstream's canonical URI, choose how the upstream is named with `EXCHANGE_TARGET_PARAMETER`, list the proxy's audience in `EXCHANGE_AUDIENCES` if that is `audience`, and set the other settings (see [Settings](#settings)). The repository's `compose.yaml` passes each setting through from the environment `docker compose` runs in; mount any file a setting names into the gateway container. When you point the proxy at another upstream, change its resource with it, and in `audience` mode its audience too, since that is what the request names: the gateway cannot compare the two, since it often reaches an upstream at an internal address that differs from the upstream's canonical URI. Once the proxy has approved tools, it refuses to send an exchanged token to an upstream other than the one they were reviewed for, with the reason `unreviewed_upstream`, as it refuses tool calls there.
2. Keep the proxy's token scheme reading the token from the `Authorization` header only: the default header, with no query parameter or cookie. No other credential, a key included, may be read from a query parameter or a cookie either, since the plug-in replaces only `Authorization` and Tyk no longer strips the rest. The plug-in exchanges and replaces the token in that header, so a proxy whose token Tyk reads from anywhere else refuses every request it would forward, with the reason `token_not_in_authorization_header` in the log.
3. In the proxy's definition, set `stripAuthorizationData` to `false` (`strip_auth_data` in the classic definition). On an MCP proxy, Tyk passes each request through its middleware more than once before forwarding it, and strips credentials again on the later passes, where the plug-in's hooks do not run. It would therefore also remove the exchanged token. With stripping off, the plug-in takes over: on a proxy with exchange on it replaces the caller's token with the issued one, or refuses the request, so the caller's own credential is still never forwarded. A proxy with exchange on that still has stripping on refuses every request it would forward, with the reason `strip_authorization_data_on` in the log. The reverse is refused too: a proxy with stripping off that exchange is not on for, for example through a typing error in its `EXCHANGE_PROXIES` ID or on a gateway without the exchange settings, refuses every request it would forward, with the reason `exchange_off_and_stripping_off`, rather than forwarding the caller's own credential, which the [MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#token-passthrough) forbids.
4. Point the proxy at its upstream over `https`. Anyone who holds the issued token can use it on the user's behalf, so a proxy with exchange on whose upstream URL uses plain `http` refuses every request it would forward, with the reason `upstream_not_https`, unless `EXCHANGE_ALLOW_INSECURE_HTTP=true`.

## Who can use it

Only callers identified by a token. A caller identified by a Tyk key has no token to exchange, so on a proxy with exchange on every request from such a caller is refused with HTTP 403 and the JSON-RPC error `This proxy accepts token callers only`, including calls to Code Mode's own tools when Code Mode is on there too. Through Code Mode on another proxy, a caller identified by a Tyk key does not find such a proxy's tools.

## When the exchange fails

The gateway never forwards a request it has no exchanged token for, and never falls back to the caller's token, another configured credential or no credential. The exchange fails on:

- a network error or timeout;
- any reply with an HTTP status outside 200–299, whatever its `error` code;
- a reply with a status in 200–299 that is not a JSON object, or lacks `access_token`, `issued_token_type` or `token_type`;
- a `token_type` other than `Bearer`, including `N_A`;
- an `expires_in` of zero or less;
- a token identical to the caller's own, as a faulty provider or adapter might return;
- an `issued_token_type` other than an access token or a JWT;
- on a proxy with a scope configured, a `scope` that is not a JSON string (see [Checking the issued scope](#checking-the-issued-scope));
- a token that cannot be sent in an `Authorization: Bearer` header;
- the caller's own token, or the issued token's own lifetime, running out while the exchange is under way.

The reply's members are matched by their exact names.

The request is then answered according to what happened, so a caller can tell a refusal from an outage and an operator does not chase one that is not there. Rows are checked in order, and the first that matches decides:

| What happened | Logged kind | HTTP status | JSON-RPC error |
|---|---|---|---|
| The caller's own token expired before the issued token could be used, whatever else went wrong | `caller_expired` | 401, with `WWW-Authenticate: Bearer error="invalid_token"` | `-32003 The caller's token expired` |
| No answer: a network error, `EXCHANGE_TIMEOUT` exceeded, or a reply cut off while it was read | `unavailable` | 503 | `-32603 Upstream credentials unavailable` |
| HTTP 5xx, 429 or 408, or an `error` of `temporarily_unavailable` or `server_error` at any status outside 200–299 | `unavailable` | 503 | as above |
| A reply that is otherwise usable, but whose issued token's own lifetime ran out before it could be used, because the reply was slow | `unavailable` | 503 | as above |
| A redirect or other status from 300 to 399, HTTP 401, or an `error` of `invalid_client`, `unauthorized_client` or `unsupported_grant_type`: the provider rejects the gateway's own client, not the caller | `misconfigured` | 503 | as above |
| Any other status from 400 to 499, whatever its `error` code, an unknown code, or none | `refused` | 403 | `-32002 The identity provider refused credentials for this caller` |
| A reply with a status in 200–299 that cannot be used, as listed above | `invalid_reply` | 502 | `-32603 Upstream credentials unavailable` |
| On a proxy with a scope configured, a reply with a status in 200–299 whose `scope` holds a value the gateway did not request (see [Checking the issued scope](#checking-the-issued-scope)) | `scope_wider` | 502 | as above |

Notifications, and the event stream and session teardown requests of protocol `2025-11-25`, carry no ID and get the status alone. A Code Mode program's call that fails this way sees the same JSON-RPC error.

Messages state what happened and never suggest a next step. When a denial hints at another route, agents often follow it to finish the denied action some other way ([From Denial to Detour, arXiv 2611.37500](https://arxiv.org/abs/2611.37500)).

**Why 401 for an expired caller token.** MCP requires that "invalid or expired tokens MUST receive an HTTP 401 response" ([MCP 2026-07-28, Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)), and signing in again fixes it. Every 401 carries a challenge ([RFC 9110 section 15.5.2](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2)), and `invalid_token` is the one for an expired token ([RFC 6750 section 3.1](https://www.rfc-editor.org/rfc/rfc6750#section-3.1)).

**Why 403, not 401, for a refusal.** The caller's token was valid at the gateway, and signing in again does not change the identity provider's policy, so a 401, which tells an MCP client to sign in again, could loop. A 403 means the request was understood and refused ([RFC 9110 section 15.5.4](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.4)), and clients do not retry it. It carries no `WWW-Authenticate: Bearer error="insufficient_scope"`, which would send MCP clients to ask for more scopes, and its code is the one the gateway uses for its other refusals.

Whether the request is refused never depends on the provider's `error` code: every row refuses it. The code only decides what the caller is told, because codes differ between providers. Only codes that always concern the gateway's own client count as `misconfigured`. Codes that providers also use for a decision about one caller count as `refused`, so that clients stop retrying: Keycloak answers `invalid_scope` both for a scope the gateway's client may not request and for a user who has not given consent, and `access_denied` when the gateway's client is missing from the subject token's audience, while [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693#section-2.2.2) uses `invalid_target` when the server is "unwilling or unable" to issue a token for the target.

**Known limit.** Some set-up problems therefore reach callers as `refused` (403): Keycloak's `invalid_request` when standard token exchange is not enabled for the gateway's client, its `access_denied` for a missing audience, an `invalid_scope` for a scope the client may not request, and authentik's `invalid_target` for a `resource` parameter. The log records the provider's code, so the cause is still visible. Likewise Keycloak answers `invalid_request` when the user's session has ended at the provider, which reaches the caller as 403 although signing in again would help; the code alone cannot tell this case apart.

Each failure is logged with the proxy, its kind, the HTTP status and the identity provider's `error` code when it is one of the registered OAuth codes, such as `invalid_request` or `invalid_target`; any other value is logged as `other`. Tokens, the client secret and the provider's `error_description` are never logged, because providers may echo request details back in them. When a reply has no `error` code, as an empty `502` from an intermediary does, the status alone identifies the failure. A request whose own caller gives up while it waits is not forwarded, and giving up is not logged as a failure. The exchange itself goes on for any other request waiting for it, and is logged if the identity provider then fails. A failed exchange is logged once with the provider's answer, however many requests waited for it; a request that then finds its caller's token expired, or the issued token's lifetime used up, logs `caller_expired` or `unavailable` as well, with no HTTP status, as its own outcome. A `scope_wider` failure also logs `unrequested_scope_values`, the number of scope values the gateway did not request. The values themselves are never logged, because a faulty provider could echo a credential into the scope. To find which scope caused it, compare the proxy's configured scope with the scopes your identity provider grants to the gateway's client, such as Keycloak's default client scopes. The logged kinds were `configuration`, `unreachable`, `rejected`, `malformed` and `expired` before this release; alerts on those names need updating.

A proxy with exchange on refuses its requests with HTTP 503 and `-32603 Upstream credentials unavailable`, and the reason in the log, when the exchange settings are invalid, when Tyk still strips credentials on it, reads the caller's token from somewhere other than the `Authorization` header, or reaches the upstream over plain `http` (see [Turning it on for a proxy](#turning-it-on-for-a-proxy)), or when Tyk itself is configured to set the upstream's credential: Tyk upstream authentication, or an `Authorization` header added to or removed from every request through `transformRequestHeaders`. Each could replace, contradict or drop the exchanged token. Requests on proxies without exchange are unaffected, as long as Tyk strips credentials there, as it does by default.

## Checking the issued scope

Token exchange does not by itself narrow anything: the identity provider decides what to issue, and `scope` values mean whatever the provider and upstream make them mean ([RFC 8693 section 2.1](https://www.rfc-editor.org/rfc/rfc8693#section-2.1)). Some providers can issue scopes the request did not ask for. The gateway does not read the issued token, but the reply must report the granted scope whenever it differs from the requested one ([RFC 8693 section 2.2.1](https://www.rfc-editor.org/rfc/rfc8693#section-2.2.1)), so on a proxy with a scope configured the gateway compares the two:

| Reply's `scope` | Result |
| --- | --- |
| absent | used: the granted scope is the requested one |
| the requested values or fewer, in any order, including `""` (nothing granted) | used |
| any value the gateway did not request | refused, with the kind `scope_wider` and HTTP 502 |
| not a JSON string, such as `null` or an array | refused, with the kind `invalid_reply` and HTTP 502 |

Scope values are compared exactly and are case-sensitive. Only spaces separate them, so a value joined to another by a tab or other whitespace matches nothing requested, and the reply is refused. A refused reply fails the exchange like any other failure: the request is not forwarded, and nothing is cached. It counts as an unusable reply from the identity provider, so the caller gets the same answer as an `invalid_reply`, HTTP 502, as listed in [When the exchange fails](#when-the-exchange-fails), and the log keeps the kind `scope_wider` to show the cause.

The check has limits:

- **Only on proxies with a scope configured.** Without one there is nothing to compare with, and the issued token carries whatever scope the provider chose. The gateway logs a warning at startup for each exchange proxy without a scope. To limit what the upstream receives, configure a scope, and also turn on whatever narrowing your provider offers.
- **It trusts the reply.** A provider or adapter that issues a wider scope and leaves `scope` out of its reply is not caught, because an absent `scope` means the request was granted as sent.
- **An empty grant is narrower only if the upstream agrees.** The gateway accepts `""` as narrower than the request; the upstream must refuse a token without the scope a call needs.

Providers differ:

- **Keycloak** adds the requesting client's default client scopes to every exchange, whether requested or not, and reports them in `scope`: a request for `optional-scope2` can be answered with `default-scope1 optional-scope2` ([Keycloak: scopes and audiences](https://www.keycloak.org/securing-apps/token-exchange)). With Keycloak's default `profile` and `email` scopes, a proxy with a scope configured refuses every exchange until you add them to that scope, for example `governed=https://mcp.example.com/mcp profile email tools:read`. Requesting a default scope changes nothing at Keycloak, since it is granted anyway. Default scopes whose **Include in token scope** switch is off, such as `basic`, `acr`, `roles` and `web-origins`, are not reported ([Keycloak: client scopes](https://github.com/keycloak/keycloak/blob/main/docs/documentation/server_admin/topics/clients/con-client-scopes.adoc)). Keycloak's `downscope-assertion-grant-enforcer` client policy is a different check, which limits the issued scopes to those of the caller's token ([Keycloak: downscoping](https://github.com/keycloak/keycloak/blob/main/docs/documentation/server_admin/topics/clients/con-client-scopes.adoc#downscoping)); it complements this one.
- **authentik** grants only requested scopes that the issuing provider has scope mappings for, grants none when `scope` is omitted, and always reports `scope` ([authentik: token exchange, scopes](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/token_exchange/#scopes)), so the check does not refuse its replies.

## Settings

Set these on the gateway. Exchange is off unless `EXCHANGE_PROXIES`, `EXCHANGE_TOKEN_URL` or `EXCHANGE_CLIENT_ID` is set. When it is configured but a setting is missing or invalid, the gateway logs every problem at startup and every proxy with exchange on refuses the requests it would forward.

| Setting | Meaning |
| --- | --- |
| `EXCHANGE_PROXIES` | Each proxy with exchange on, with its upstream's canonical URI and an optional scope: `governed=https://mcp.example.com/mcp`, or `governed=https://mcp.example.com/mcp tools:read tools:write`. Entries are separated by commas, and proxies are named as in `CODEMODE_PROXIES`. The URI must be absolute, with a host and no fragment ([RFC 8707 section 2](https://www.rfc-editor.org/rfc/rfc8707#section-2)). Each scope value may use only the characters [RFC 6749 section 3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3) allows, and must include any scope your identity provider adds on its own and reports in `scope` (see [Checking the issued scope](#checking-the-issued-scope)). An invalid scope value or URI makes the exchange settings invalid, so every proxy with exchange on refuses the requests it would forward until it is fixed, rather than forwarding them without exchange. An entry whose proxy cannot be read makes every proxy refuse its requests. |
| `EXCHANGE_TARGET_PARAMETER` | Required, with no default: how the request names the upstream, `audience` or `resource`. Which one works depends on your identity provider; see [Naming the upstream](#naming-the-upstream). The gateway logs the choice at startup. |
| `EXCHANGE_AUDIENCES` | In `audience` mode, each proxy's audience: the value your identity provider defines for that upstream, such as a client ID: `governed=governed-api`. Entries are separated by commas, and proxies are named as in `EXCHANGE_PROXIES`. Every proxy in `EXCHANGE_PROXIES` needs exactly one non-empty audience, and every entry must name a proxy listed there. An audience may not contain control characters such as tabs or line breaks. In `resource` mode it must be unset or empty. |
| `EXCHANGE_TOKEN_URL` | The identity provider's token endpoint. It must use `https`; set `EXCHANGE_ALLOW_INSECURE_HTTP=true` to allow `http`, for the token endpoint and for the upstreams of proxies with exchange on, on a local or test network only. A plain-HTTP token endpoint is reached directly, never through a proxy set in the environment. |
| `EXCHANGE_TLS_CA` | Optional. A file of certificate authorities. When set, only these are trusted for the token endpoint's certificate, for deployments whose token endpoint uses a private certificate authority, as `CODEMODE_TLS_CA` does for Code Mode. When unset, the system's trusted certificate authorities are used. |
| `EXCHANGE_CLIENT_ID` | The gateway's client ID at the identity provider. |
| `EXCHANGE_CLIENT_SECRET_FILE` | A file holding the gateway's client secret. `EXCHANGE_CLIENT_SECRET` is read when no file is set; a file keeps the secret out of the process environment. |
| `EXCHANGE_TIMEOUT` | How long one exchange may take, as a duration such as `15s`. Default `15s`. If an intermediary such as an adapter sits in front of the identity provider, make this longer than the intermediary's own timeout, so the intermediary answers first. |
| `EXCHANGE_EXPIRY_MARGIN` | How long before an issued or caller token expires its cache entry ends. Default `30s`. |
| `EXCHANGE_CACHE_MAX_ENTRIES` | The most issued tokens kept at once; when full, the one unused for longest is removed. Default `10000`. |

## Identity provider set-up

The identity provider must support the token-exchange grant for the gateway's client, accept the caller's token, which it issued for the gateway's audience (`MCP_TOKEN_AUDIENCE`), as the subject token, and issue a token for each upstream, named as [Naming the upstream](#naming-the-upstream) describes. Each upstream is an MCP server and must validate every token as the [MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#token-handling) requires, including that the token was issued for it as the audience. For providers that issue RFC 9068 JWT access tokens, [RFC 9068 section 4](https://www.rfc-editor.org/rfc/rfc9068#section-4) lists the checks; the MCP project's [common mistakes](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/authorization) adds practical advice, such as using a well-tested library rather than writing your own validation. The claim checks below are only meaningful on a token that passed this validation.

If your identity provider departs from these standards, see [Identity providers that differ from the standards](#identity-providers-that-differ-from-the-standards).

## Naming the upstream

`EXCHANGE_TARGET_PARAMETER` chooses how the request names the upstream. It has no default: on a gateway with exchange configured and no valid choice, every proxy with exchange on refuses its requests and the startup log says why. A gateway that sent `resource` before this setting existed must set `EXCHANGE_TARGET_PARAMETER=resource` to keep that behaviour.

- **`resource`** sends the upstream's canonical URI as `resource` ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)), as the [MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#resource-parameter-implementation) asks of every client.
- **`audience`** sends the proxy's value from `EXCHANGE_AUDIENCES` as `audience` ([RFC 8693 section 2.1](https://www.rfc-editor.org/rfc/rfc8693#section-2.1)), and no `resource`. This departs from the MCP specification, which asks clients to send `resource` even to providers that do not support it; the startup log says so. What `audience` means is up to each provider: RFC 8693 asks only that it be "something that both the client and the authorization server understand". Many providers expect a client or API identifier rather than a URI. The issued token's `aud` may then be that identifier, so each upstream checks for whatever its provider puts there, which must belong to that upstream alone. Where the provider lets the identifier be a URI, use the upstream's canonical URI, so `aud` is that URI.

The gateway never sends both: [RFC 8693 section 2.1.1](https://www.rfc-editor.org/rfc/rfc8693#section-2.1.1) reads them together as two targets, and some providers refuse the combination. It does not retry with the other parameter when the provider answers `invalid_target`, since that code can also mean the provider refused this exchange, and a retry could turn that refusal into a different grant. A provider that ignores the parameter sent issues a token whose `aud` is not the upstream; the upstream's own `aud` check then refuses it.

How providers documented token exchange when this guide was written. Check your provider's current documentation, and the set-up it needs, such as enabling the grant for the gateway's client:

| Provider | Mode | Audience value |
| --- | --- | --- |
| [authentik](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/token_exchange/) | `audience`; refuses `resource` with `invalid_target` | the target provider's client ID, which can be a URI; one value only. See the [example below](#example-with-authentik). |
| [Keycloak](https://www.keycloak.org/securing-apps/token-exchange) | `audience`; no `resource` support | a client ID, which must already be among the audiences the client's scopes grant; the gateway must be in the caller token's `aud` |
| [ZITADEL](https://zitadel.com/docs/guides/integrate/token-exchange) | `audience`; refuses `resource` with `invalid_target` | an audience already present in the caller's token |
| [Okta](https://developer.okta.com/docs/guides/set-up-token-exchange/main/) | `audience` | the authorization server's audience |
| [Auth0](https://auth0.com/docs/secure/call-apis-on-users-behalf/on-behalf-of-token-exchange) | `audience`; [Custom Token Exchange](https://auth0.com/ai/docs/mcp/guides/resource-param-compatibility-profile) also accepts `resource` with the tenant's resource parameter compatibility profile on | the API identifier |
| [WSO2 Identity Server](https://wso2.com/identity-platform/docs/guides/authentication/configure-token-exchange/) | `audience` | one registered audience |
| [Amazon Cognito](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-token-exchange.html) | either | a registered resource server; one value only |
| [PingFederate](https://docs.pingidentity.com/pingfederate/13.1/introduction_to_pingfederate/pf_token_exchange_grant.html) | either | a client or service provider connection entity ID |
| [Logto](https://docs.logto.io/developers/service-to-service-delegation) | `resource` | |
| [FusionAuth](https://fusionauth.io/docs/authorization/token-exchange) | `audience` with the Entity engine, which refuses `resource`; either with the Lambda engine | an Entity client ID |

Some providers fit neither mode: Dex ignores both parameters and needs its own `connector_id`; Spring Authorization Server's default token exchange reads neither; Curity does whatever its token procedure is written to do; and Microsoft Entra ID's on-behalf-of flow and Google Cloud's Security Token Service name the target with `scope`.

## Naming the gateway in the issued token (optional)

The issued token names the user (`sub`) and the upstream (`aud`), but it may not show that the gateway obtained it. If an upstream should accept only tokens obtained by the gateway after its policy checks, the token must also name the gateway.

RFC 8693 defines the `act` (actor) claim for this, where `sub` names the party acting for the user ([RFC 8693 section 4.1](https://www.rfc-editor.org/rfc/rfc8693#section-4.1)). The gateway does not add, read, or check `act`, and it runs the same exchange either way. Because the gateway is the OAuth client in the exchange, it must not inspect an access token's contents ([RFC 9068 section 6](https://www.rfc-editor.org/rfc/rfc9068#section-6)); some providers issue tokens it could not read at all. Instead, your identity provider adds `act` to the tokens it issues to the gateway, and each upstream that requires it checks it.

The identity provider should add `act` only when the user's token authorizes the gateway to act for them. The provider adds that `may_act` authorization to the token by its own policy or after asking the user, so `act` shows what the provider authorized, not necessarily what the user agreed to. Adding `act` to every token the gateway's client gets is not enough. RFC 8693's impersonation example states that delegation is impossible with only a subject token and no actor token ([RFC 8693 appendix A.1.1](https://www.rfc-editor.org/rfc/rfc8693#appendix-A.1.1)). Similarly, the current actor proposal, [draft-mcguinness-oauth-actor-profile](https://datatracker.ietf.org/doc/html/draft-mcguinness-oauth-actor-profile-01) (an Internet-Draft, not yet a standard), states that a provider must not add `act` just because the token's subject and client differ. Without an actor token, the draft allows a new actor only when the user's token has a `may_act` claim ([RFC 8693 section 4.4](https://www.rfc-editor.org/rfc/rfc8693#section-4.4)) naming the confidential client that authenticated the exchange. The draft's other option—an actor token naming the gateway—is unavailable because the gateway does not send one.

To require `act`:

1. Use the gateway's client ID at the identity provider (`EXCHANGE_CLIENT_ID`) as the value of `may_act.sub` and `act.sub`. This ID is unique at that provider and does not change.
2. Configure the identity provider to put `{"may_act": {"sub": "<gateway client ID>"}}` in tokens issued to users allowed to use the gateway's exchange proxies.
3. Configure the identity provider to add `{"act": {"iss": "<its issuer>", "sub": "<gateway client ID>"}}` to an exchanged token only when the subject token's `may_act` names the client the provider authenticated, and to no other tokens. The value must come from the provider's own client authentication, not from a client ID in the request.
4. On each upstream, after validating the token as described in [Identity provider set-up](#identity-provider-set-up), reject it if its outermost `act` does not name the gateway's client ID at that issuer.

The [examples](../examples/README.md#token-exchange) show this end to end with the example issuer.

`act` shows who obtained the token, not the route a request took. Anyone holding the token can still send it directly to the upstream until it expires. If an upstream must accept requests only through the gateway, it should also reject connections from anywhere else—for example, with a firewall rule or by requiring the gateway's TLS client certificate.

If your identity provider issues [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) JWT access tokens, each token already has a `client_id` claim naming the requesting client—the gateway during an exchange ([RFC 9068 section 2.2](https://www.rfc-editor.org/rfc/rfc9068#section-2.2); [RFC 8693 section 4.3](https://www.rfc-editor.org/rfc/rfc8693#section-4.3)). An upstream can check `client_id` instead without extra identity provider setup, as long as the gateway's client has no other way to get tokens for that upstream. This check is weaker than `act` because `client_id` only names the requesting client. It does not show that the user's token authorizes the gateway to act for them, because a provider sets `client_id` whether or not the user's token has `may_act`. It also does not show how the token was obtained, so a token the gateway's client got another way—such as through an OAuth client credentials request—would pass.

## Identity providers that differ from the standards

These are known differences in how providers handle token exchange, with workarounds and an example.

### The provider rejects the `resource` parameter

Set `EXCHANGE_TARGET_PARAMETER=audience` and give each proxy the provider's identifier for its upstream in `EXCHANGE_AUDIENCES`; see [Naming the upstream](#naming-the-upstream). Where the provider lets you choose that identifier, use the upstream's canonical URI, so the issued token's `aud` is that URI. Where it does not, each upstream compares `aud` with the audience the provider puts in the tokens it issues for that upstream, which must belong to that upstream alone ([MCP authorization guide](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/authorization)).

#### Example with authentik

The following setup was confirmed on 2026.8.7 with a person's access token obtained through the authorization-code flow, through an adapter in front of authentik's token endpoint that renamed `resource` to `audience`, which made the same request `audience` mode now sends. See [authentik token exchange](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/token_exchange/).

1. Use the MCP clients' sign-in provider to issue the caller's token. Set `MCP_TOKEN_AUDIENCE` to that provider's client ID. For the shipped proxy, select an RSA signing key and use the sign-in provider's issuer and HTTPS URL for its public verification keys in the [gateway token settings](policy/README.md#tokens).
2. Create a separate confidential OAuth2 provider for the exchange and bind it to an application. Enable only the **Token exchange** grant and list the sign-in provider under **Federated OAuth2/OpenID Providers**. Set `EXCHANGE_CLIENT_ID` to the exchanger's client ID and point `EXCHANGE_CLIENT_SECRET_FILE` at the file holding its secret. If the sign-in provider also handles exchange, anyone who holds the sign-in client's secret can exchange eligible user tokens they hold. A separate provider gives the gateway a dedicated exchange credential.
3. Create a provider bound to an application for each upstream. Use the upstream's canonical URI as the provider's client ID and list the exchanger under **Federated OAuth2/OpenID Providers**. Choose a stable subject mode, such as the user's UUID, since the target provider controls `sub`. Configure the upstream to verify the issued token against the target provider's issuer, public signing keys, and client ID as its audience. See [how authentik selects the issuer and signing key](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/token_exchange/#audience).
4. Bind access policies to the exchanger and target applications as needed. The user must pass both sets of policies on a fresh exchange. See the [2026.8.7 exchange implementation](https://github.com/goauthentik/authentik/blob/37f6d5ecba4c29ad63bb60b1f0fe742560dcb050/authentik/providers/oauth2/token/token_exchange.py#L79-L104).
5. Point `EXCHANGE_TOKEN_URL` directly at authentik's token endpoint, set `EXCHANGE_TARGET_PARAMETER=audience`, and give each proxy its target provider's client ID in `EXCHANGE_AUDIENCES`, for example `governed=https://mcp.example.com/mcp`. On 2026.8.7, authentik rejects `resource` with `invalid_target` and uses the target provider's client ID as the issued token's `aud`. See [authentik's audience and unsupported parameters](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/token_exchange/#audience).

On authentik 2026.8.7, ending the person's session, including by signing out, made fresh exchanges fail with `invalid_grant`. See the [access token's session link](https://github.com/goauthentik/authentik/blob/37f6d5ecba4c29ad63bb60b1f0fe742560dcb050/authentik/providers/oauth2/models.py#L564-L566) and [token endpoint error handling](https://github.com/goauthentik/authentik/blob/37f6d5ecba4c29ad63bb60b1f0fe742560dcb050/authentik/providers/oauth2/views/token.py#L121-L129). The gateway's cache can still supply a token issued before sign-out. The issued token gets the target provider's configured lifetime, which can extend past the caller's token expiry. See the [token expiry calculation](https://github.com/goauthentik/authentik/blob/37f6d5ecba4c29ad63bb60b1f0fe742560dcb050/authentik/providers/oauth2/id_token.py#L167-L175).

### Issued tokens are not RFC 9068 access tokens

[RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) access tokens have the header `typ: at+jwt` and a `client_id` claim. Some providers issue JWT access tokens with `typ: JWT` and no `client_id`. Upstreams behind such a provider must not require either, and cannot use `client_id` to tell which client obtained a token. Without `at+jwt`, an upstream also loses the standard way to refuse OpenID Connect ID tokens presented as access tokens ([RFC 9068 section 5](https://www.rfc-editor.org/rfc/rfc9068#section-5)); use whatever way the provider documents to tell the two apart.

Example: In the authentik 2026.8.7 test above, the exchanged access token used `typ: JWT` and had no `client_id` claim. See the [authentik token claims implementation](https://github.com/goauthentik/authentik/blob/37f6d5ecba4c29ad63bb60b1f0fe742560dcb050/authentik/providers/oauth2/id_token.py#L83-L96) and [goauthentik/authentik#22070](https://github.com/goauthentik/authentik/issues/22070).

### The provider does not add `act`

Few providers add `act` to exchanged tokens on their own. If yours has a documented, supported way to add `act` when the gateway's client requests an exchange and the user's token carries a matching `may_act`, use it. Avoid a rule that adds `act` to every token the gateway's client obtains, for the reasons in [Naming the gateway in the issued token](#naming-the-gateway-in-the-issued-token-optional). Otherwise, use the RFC 9068 `client_id` check described there if the provider issues that claim. If it issues neither, an upstream cannot tell from the token that the gateway obtained it, so restricting connections to the gateway is the only check.

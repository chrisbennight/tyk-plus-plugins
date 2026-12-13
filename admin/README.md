# Drift review dashboard

A web interface for changing policy and reviewing upstream drift: rules, activation checks, proxies and tool facts; what gateways queued for review; why each tool is allowed or refused; and decisions to approve or reject a change. It is the normal way to change policy. The `cedar-policy` command line is for emergencies only (see [break-glass](../gateway/policy/README.md#break-glass-the-command-line)). It uses the same review code as `cedar-policy drift`, writes the same policy store, and records every decision in the store's decision log with the operator's verified identity.

Operators reach it through the gateway at `/extensions/admin/`.

## Pages

- **Overview** ([light](../docs/screenshots/overview-light.png) · [dark](../docs/screenshots/overview-dark.png)). For each proxy under drift review: changes waiting, tools refused, the active policy set, and each gateway sharing declarations with when it was last heard from.
- **Review queue** ([light](../docs/screenshots/queue-light.png) · [dark](../docs/screenshots/queue-dark.png)). Every waiting change, whether it is what the upstream declares now or has been superseded, its flags, and when and where it was first seen.
- **Change** ([light](../docs/screenshots/change-light.png) · [dark](../docs/screenshots/change-dark.png); look-alike character inspection: [light](../docs/screenshots/change-lookalike-light.png) · [dark](../docs/screenshots/change-lookalike-dark.png)). The change's flags, a labelled diff against the approved version with changed words marked. Invisible and look-alike characters are written out by code point, and a rename hint appears where one applies. The full definition can be read. A definition longer than 2,000 characters must be opened in full before it can be approved. A tool that [cannot be approved](../gateway/policy/README.md#approvals-that-cannot-work), such as one with a reserved `codemode_` name, is marked in the queue and on its page with the reason, and only Reject is offered. Text larger than 1 MiB, well above the gateway's default limit, is not formatted here: review it with `cedar-policy drift show`, and approve it there. It can still be rejected here.
- **Tools** ([light](../docs/screenshots/tools-light.png) · [dark](../docs/screenshots/tools-dark.png)). Every tool the set reviews, and every new one waiting, with whether drift review lets calls through and why, linking to the change that resolves it. Reviewers can revoke an approval here.
- **History** ([light](../docs/screenshots/history-light.png) · [dark](../docs/screenshots/history-dark.png)). Every decision in the store's decision log, newest first: when, who, what, and the set it made active. Reviewers can roll back here.
- **Maintenance.** Remove review entries the active set already settles, and retire gateways that will not run again.
- **Policy.** The rules (`rules.cedar`), the activation checks (`checks.json`), and each proxy: its upstream, whether it is under drift review and how drift review handles changes, and the facts, tags and arguments of its tools. Reviewers add and remove proxies, and add and remove tools on proxies without drift review; under drift review, a tool is added by approving its definition, and its entry can be removed once its approved definition is withdrawn. Approved tool definitions, approved instructions and rejections change only through drift review. The editors change the active set's files without compiling it first, so when the active set no longer compiles, for example after an upgrade that refuses a setting it holds, this page says why and the editors fix it: saving a tool drops settings this build no longer accepts, and, under drift review, can withdraw the tool's approved definition. When the set is refused in more than one place, **Fix** edits the rules, checks and `approved_tools.json` together. It shows each approved definition as a placeholder, which can be kept or, under drift review, deleted; it cannot change proxies, upstreams, drift settings or approved instructions, or add or change an approved definition. Changing a proxy's upstream removes its tools and approved instructions, so the new upstream's tools are reviewed afresh.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../docs/screenshots/queue-dark.png">
  <img src="../docs/screenshots/queue-light.png" width="760" alt="Drift review queue listing waiting tool and instruction changes with advisory flags and bulk decision actions.">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../docs/screenshots/change-lookalike-dark.png">
  <img src="../docs/screenshots/change-lookalike-light.png" width="760" alt="Drift review change view showing a look-alike character highlighted with its Unicode code point in the diff and full tool definition.">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../docs/screenshots/tools-dark.png">
  <img src="../docs/screenshots/tools-light.png" width="760" alt="Tools page showing which tools on a proxy are allowed or refused by drift review, why, and revocation controls.">
</picture>

## Flags

Flags point a reviewer at text worth a closer look: instruction-like phrases, invisible or look-alike characters, references to files, web addresses or the proxy's other tools, very long text, and arguments whose names differ only by letter case. They are hints only. They never approve or reject anything, and text without flags can still be harmful.

## Decisions

Pages read the active policy set on every request. The dashboard keeps the last two sets it compiled, so a page compiles a set again only when the active set has changed.

Every decision applies to exactly what the page showed, against the policy set active when the page loaded. If the set has moved on, nothing changes and the page says so. Each decision makes a new set active and is recorded in the decision log with the reviewer's verified identity.

- **Approve and Reject** decide one change, by fingerprint. A tool definition can be approved only when it is what gateways last saw the upstream declare: approving one the upstream has replaced could only refuse calls, and one no gateway has seen it declare may have been queued before the upstream changed. Either can still be rejected. Any waiting instructions text can be approved: when the upstream sends something other than the approved text, gateways send the approved text instead (or no instructions, with `changedInstructions` set to `strip`), so clients see only reviewed text, and the upstream's text is queued for review in turn.
- **Bulk review.** Select changes in the queue, then choose Approve or Reject. Nothing is selected for you. A confirmation page lists exactly the selected changes with their flags. Flagged changes are included only if you also tick that you have read each one; otherwise they stay waiting. Selected changes that are no longer waiting, and approvals the rules above refuse, are skipped, and the result says how many.
- **Revoke** withdraws a tool's approved definition. Gateways then refuse the tool's calls until a definition is approved again. Its entry in the set stays, so the tool remains under review. Activation checks that expect calls to the tool to be permitted would fail the new set, so the Tools page counts them and offers to remove them with the approval; each removal is logged. Without that choice the revocation is refused and the checks stay.
- **Policy edits** are previewed first: the preview shows what changes, proxy by proxy and tool by tool, and whether the new set compiles and passes every activation check. A set that would be refused cannot be published. Publishing needs a reason, which is recorded with the change in the decision log and shown on the History page. It also becomes the set's label when the set is new; a change that recreates an earlier set keeps that set's first label.
- **Roll back** makes the set the active one replaced active again. It undoes the last change to the store, whoever made it, and applies only if the set the page showed is still active.
- **Remove settled entries** deletes review entries the active set already approves or rejects. It changes no decision.
- **Retire a gateway** deletes the declarations it shared, so they stop counting as what the upstream declares. Only retire a gateway that will not run again: a running gateway's declarations would be lost until it next lists tools.

## Sign-in and roles

The dashboard signs operators in itself with OpenID Connect: the authorization code flow with PKCE and a nonce, and an ID token verified against the identity provider's published keys. It does not trust identity headers, so it is safe even if reached other than through the gateway. Register it with your identity provider as a confidential client whose redirect URI is `<ADMIN_PUBLIC_URL>/callback`.

The groups claim of the ID token grants one of two roles:

- **reviewer**, for members of `ADMIN_REVIEWER_GROUP`: everything, including decisions;
- **viewer**, for members of `ADMIN_VIEWER_GROUP`: every page, but no decisions or maintenance.

An account in neither group is refused. A sign-in in progress is kept only in the browser's short-lived login cookie, so unfinished sign-ins use no memory in the dashboard. Sessions are held in memory for at most eight hours, or until the ID token expires if sooner; restarting the dashboard signs everyone out. Decisions are form posts checked against the session's CSRF token and the browser's origin.

## Settings

| Variable | Meaning |
| --- | --- |
| `ADMIN_PUBLIC_URL` | The dashboard's address as browsers reach it, for example `https://gateway.example.com/extensions/admin`. Required. Use `https` outside a local or test network, so session cookies are only sent securely. |
| `ADMIN_OIDC_ISSUER` | The identity provider's issuer, as its tokens name it. Required. |
| `ADMIN_OIDC_DISCOVERY_URL` | Where to fetch the provider's configuration when it is reached at another address than its issuer, as on a private network. Optional. The configuration names the keys that verify ID tokens and where the client secret is sent, so it must be `https` unless `ADMIN_OIDC_ALLOW_INSECURE_HTTP` allows otherwise. |
| `ADMIN_OIDC_ALLOW_INSECURE_HTTP` | Set to `true` to allow reaching the identity provider without `https`, on a local or test network only. Otherwise the dashboard refuses to start when the issuer or discovery URL is not `https`, and refuses sign-in when the provider's token endpoint is not. |
| `ADMIN_OIDC_CLIENT_ID` | The dashboard's client ID at the provider. Required. |
| `ADMIN_OIDC_CLIENT_SECRET_FILE` | A file holding the client secret. `ADMIN_OIDC_CLIENT_SECRET` is read when no file is set. One is required. |
| `ADMIN_GROUPS_CLAIM` | The ID token claim listing the operator's groups. Defaults to `groups`. |
| `ADMIN_REVIEWER_GROUP` | The group whose members are reviewers. Required. |
| `ADMIN_VIEWER_GROUP` | The group whose members are viewers. Optional. |
| `ADMIN_STORE` | The policy store. Defaults to `/opt/tyk-gateway/cedar`, as in the gateway. |
| `ADMIN_PENDING_DIR` | The shared drift directory. Defaults to `/opt/tyk-gateway/cedar-pending`, as in the gateway. |
| `ADMIN_LISTEN` | The listening address. Defaults to `:8000`. |

## Running it

The repository's [`compose.yaml`](../compose.yaml) runs it with the `admin` profile, sharing the gateway's store and drift directory volumes. On first start, the `policy-init` service gives the empty store its starting set, from `POLICY_SEED_DIR` or the built-in policy, which grants nothing; after that, change policy here:

```sh
export ADMIN_PUBLIC_URL=https://gateway.example.com/extensions/admin
export ADMIN_OIDC_ISSUER=https://id.example.com/application/o/drift-review/
export ADMIN_OIDC_CLIENT_ID=drift-review
export ADMIN_REVIEWER_GROUP=drift-reviewers ADMIN_VIEWER_GROUP=drift-viewers
# The client secret, kept out of the environment:
export ADMIN_OIDC_CLIENT_SECRET_PATH=./admin-oidc-client-secret
docker compose --profile admin up -d
```

The gateway routes `/extensions/admin/` to `ADMIN_UPSTREAM_URL`, which defaults to the `admin` service.

Its container health check, `/cedar-admin -healthcheck`, asks the dashboard for `/healthz` on `ADMIN_LISTEN` and needs none of the identity provider settings, so a provider outage does not mark the dashboard unhealthy; see [health checks](../README.md#health-checks).

The dashboard runs as the gateway's user, which owns the store and the drift directory in the gateway image so the dashboard can write them. Gateways only read the store, so mount it read-only in every gateway, as `compose.yaml` does; then only reviewers, through the dashboard or `cedar-policy`, change it. A store shared with other publishers follows the store's group rules in [`gateway/policy/README.md`](../gateway/policy/README.md#sharing-a-store-between-publishers).

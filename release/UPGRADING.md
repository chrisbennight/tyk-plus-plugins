## Upgrading to v0.3.0

Read this before upgrading from v0.2.0. The Code Mode tools are renamed so that their names hold no dots, which some MCP clients, such as Google Antigravity, refuse:

| Before | Now |
|---|---|
| `codemode.search` | `codemode_search` |
| `codemode.describe` | `codemode_describe` |
| `codemode.limits` | `codemode_limits` |
| `codemode.execute` | `codemode_execute` |

The reserved prefix moves with them, from `codemode.` to `codemode_`. The old names are not accepted. Upgrade the gateways, the review dashboard (`admin`) and the `cedar-policy` command together: an older dashboard or command can approve an upstream tool named `codemode_*` that the new gateway refuses.

### Before you upgrade

1. **Check your active policy set with the new code.** Run the new image's `cedar-policy` command against your policy store, for example `docker run --rm --entrypoint /opt/tyk-gateway/bin/cedar-policy -v <store>:/store <new gateway image> show -store /store`. It does not change the store. If it reports an `error`, a gateway that restarts on that set enforces no set and denies every tool call. A set that approves an upstream tool named `codemode_*` now fails validation: remove the tool's entry and every activation check that names it, and remove or rewrite any rule that names such a tool, because on v0.3.0 the same name means a Code Mode tool. Do this before step 2, and until every gateway runs v0.3.0 and the old names are gone from your rules, approve no upstream tool named `codemode_*` or `codemode.*`: on v0.2.0 the rules from step 2 would match the first, and a v0.2.0 gateway refuses a set holding the second.
2. **Make your rules accept both names.** Read every rule and find each one whose name test can match a new name, including wildcards that do not mention Code Mode, such as `*` or `*_execute`. On v0.3.0 such a rule decides the Code Mode tools, which need no approval, so it may grant or refuse them where it did not before; narrow it if that is not what you want. Rules match tools by name, so a rule such as `resource.name like "codemode.*"` or `resource.name == "codemode.execute"` stops matching the renamed tools, and callers lose Code Mode. A forbid rule that exempts Code Mode tools, such as `!(resource.name like "codemode.*")`, stops exempting them, so it can start refusing callers it used to let through. Before upgrading, rewrite each such rule to match the old and the new form of the same names, and no others: `resource.name like "codemode.*"` becomes `(resource.name like "codemode.*" || resource.name like "codemode_*")`, and `resource.name == "codemode.search"` becomes `(resource.name == "codemode.search" || resource.name == "codemode_search")`. Do not turn a rule naming one tool into a wildcard, which would also grant `codemode_execute`. Make these edits in a copy of the active set's files, from `sets/<fingerprint>/` in the store with the fingerprint `show` reports, so drift decisions made since your policy source was last published are kept, and publish it with `promote`. Such rules work on v0.2.0 and on v0.3.0, so the upgrade can then happen at any time. Upgrade every gateway behind the same address together: each version accepts only its own names, so a client could list a name on one gateway that another refuses. Remove the old names once every gateway runs v0.3.0. In Cedar's `like`, only `*` is a wildcard, so `_` matches only itself.
3. **Rename the tools in your activation checks.** A check that names `codemode.execute`, or another old name, with an empty `hypotheticalTool` keeps passing, but it tests what your rules decide for a name nothing uses. Change it to the new name, so it tests what your rules decide for the name clients now call. Such a check still does not show that Code Mode is on for the proxy.

### What clients and upstreams may notice

- Clients see the new tool names in `tools/list` and must call them by the new names.
- The set of reserved names changes. Upstream tools named `codemode_*` are now hidden from tool lists, refused when called, and cannot be approved. Upstream tools named `codemode.*` are no longer reserved: they are listed like any other upstream tool (at once on a proxy without drift review, once approved under it) and, once approved, can be called, including from Code Mode programs. A rule still written as `resource.name like "codemode.*"` would grant such a tool to every caller the rule names, so remove the `codemode.*` half of your rules after the upgrade, as step 2 says.

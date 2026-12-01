# Schema cost evaluation

A one-off measurement of what reading tool input schemas costs the gateway.
It answers three questions:

1. Is the cost added to each call small enough to need no further work?
2. Does the gateway need a size limit on input schemas or defaults?
3. Is loading a large policy set fast enough?

This is an evaluation, not a test. The gateway's image build does not run
it, and nothing fails on its numbers. Rerun it when a decision needs fresh
numbers.

## How to run it

From `plugins/mcp-pdp`:

```sh
go test ./eval/schemacost/                         # checks each shape is read as intended
go test -run '^$' -bench 'Compile|Fill|Undeclared|Mistyped|ReadStrings|Fingerprint|Review|Decide' \
  -benchtime=300ms -count=6 ./eval/schemacost/
go test -run '^$' -bench Load -benchtime=3x -count=3 ./eval/schemacost/
```

Raw results are in `results/`. Never run the benchmarks with `-race`: the
race detector slows code by 2 to 20 times, so the numbers would be
meaningless.

## What was measured

Measured on 29 November 2026, at commit `2bd99a8`, on an Apple M6 laptop
(12 cores) with Go 1.27.4. The gateway is built with Go 1.26 and usually runs
on Linux x86-64, so expect absolute times there to differ, possibly by up to
two times. The conclusions rest on ratios and orders of magnitude, not exact
times. The laptop was not otherwise idle, so some small timings vary by tens
of percent between runs. The load times vary by a few percent.

**Schema shapes.** The realistic shapes are based on published measurements
of real MCP servers. Most tools are a few hundred bytes to a few kilobytes.
The largest are about 6 KB, nested 10 levels deep with `oneOf` and `anyOf`
branches, or share the same `$defs` across every tool. A few carry one
description of about 10 KB.

| Shape | Schema size | What it models |
|---|---|---|
| `small` | 144 B | one string argument, no defaults |
| `typical` | 1.3 KB | eleven members, seven defaults, an enum, a nested options object |
| `nested` | 3.8 KB | ten levels deep, `oneOf`/`anyOf` branches (the gateway leaves those objects open) |
| `shared-defs` | 3.0 KB | nine members referring to nine shared `$defs`, eighteen defaults |
| `long-description` | 11.5 KB | `typical` plus one 10 KB description |
| `wide-N` | 4 KiB to 1 MiB | many members, each with a small object default |
| `deep-N` | 10 to 1,000 levels | nested objects with one default at the bottom |
| `shared-default` | 122 KB | 2,000 references to one 60 KB default, the attack the cost tests guard |

**Functions.**
- `argschema.Compile`: reads one input schema, including checking its
  defaults with the JSON Schema library.
- `Shape.Fill` and `Shape.Undeclared`: run on every permitted call.
- `policy.DefinitionFingerprint`: run for every tool in every upstream
  `tools/list` reply.
- `policy.ReviewDefinition` and `driftreview.ReviewDefinition`: what a
  reviewer waits for. The second also compiles the schema for its warnings.
- `policy.Snapshot.Decide`: a whole decision, on a synthetic deployment
  from `bench.Synthetic` (5 proxies, 200 tools, 500 rules) whose tools get
  no schema, the typical schema or the nested schema.
- `policy.Compile`: a whole policy set (10 proxies, 1,000 rules) with 100,
  1,000 or 5,000 tools.

## 1. The cost added to each call

| Shape | `Fill` | `Undeclared` | Together | Allocated |
|---|---|---|---|---|
| `small` | 0 µs | 0.15 µs | 0.15 µs | 0.6 KB |
| `typical` | 1.3 µs | 0.8 µs | 2.1 µs | 4.2 KB |
| `nested` | 2.8 µs | 1.6 µs | 4.3 µs | 12 KB |
| `shared-defs` | 4.1 µs | 2.0 µs | 6.2 µs | 10 KB |
| `long-description` | 1.3 µs | 0.9 µs | 2.2 µs | 4.2 KB |

A whole decision on the synthetic deployment. Each row decides the same
calls against the same set, with and without the tools' schemas. The calls
carry the shape's members, so defaults are filled and members checked; every
permitted call has defaults filled, and the outcomes match
(`TestDecideMeasuresSchemaWork`).

| Shape | Without schemas | With schemas | Added |
|---|---|---|---|
| `typical` | 50 µs | 55 µs | 5 µs (10%) |
| `nested` | 54 µs | 57 µs | 3 µs (6%) |

When defaults are filled, the gateway also writes the filled arguments
into the request body before encoding it for the upstream
(`toolcall.WithArguments`). Encoding runs for every permitted call with or
without a schema, so only this rebuild is added:

| Shape | Rebuilding the body | Allocated |
|---|---|---|
| `typical` | 2.0 µs | 4.4 KB |
| `nested` | 3.8 µs | 8.9 KB |
| `shared-defs` | 3.0 µs | 6.3 KB |

**Verdict: no further work needed.** A realistic schema adds about 4 to
10 µs to a call: 2 to 6 µs in the decision and 2 to 4 µs rebuilding the
body. That is about 10 to 20% of the Cedar decision, which takes about
50 µs with 500 rules. The time a call spends goes mostly into Cedar's
rules, which `cedar-policy bench` already measures. Not measured: building
and checking `Mcp-Param-*` headers, which applies only to MCP 2026-07-28
calls to tools whose schemas annotate arguments as headers; none of the
shapes here do.

The cost grows only through a large schema a reviewer has approved:
- A call that leaves out the members of a `wide` schema just under 128 KiB
  costs about 0.4 ms (170 µs filling, then 240 µs checking the members
  filled in). Above 128 KiB defaults are not filled, so a call that leaves
  them out stays cheap.
- Members a caller supplies are checked at any schema size, at about
  5 µs per kilobyte of arguments (190 MB/s): about 175 µs for a call that
  supplies every member of a `wide` schema just under or just over 128 KiB
  (33 KB of arguments), and 350 µs at 256 KiB. A client controls this cost
  only through members the approved schema declares, and only up to the
  size of a call Tyk accepts.

## 2. Whether a size limit is needed

Compiling one schema, by size:

| Shape | Size | `Compile` | Allocated | Defaults checked |
|---|---|---|---|---|
| `small` | 144 B | 1.3 µs | 1.9 KB | (none) |
| `typical` | 1.3 KB | 139 µs | 208 KB | yes |
| `nested` | 3.8 KB | 0.62 ms | 1.0 MB | yes |
| `wide-4KiB` | 4 KiB | 0.80 ms | 1.1 MB | yes |
| `wide-16KiB` | 16 KiB | 3.1 ms | 4.6 MB | yes |
| `wide-64KiB` | 64 KiB | 16 ms | 19 MB | yes |
| `wide-127KiB` | 127 KiB | 35 ms | 37 MB | yes |
| `wide-129KiB` | 129 KiB | 1.8 ms | 3.3 MB | no, warned |
| `wide-1024KiB` | 1 MiB | 15 ms | 28 MB | no, warned |
| `deep-1000` | 66 KB | 0.43 ms | 1.3 MB | no, left open below depth 64 |
| `shared-default` | 122 KB | 15 ms | 25 MB | up to the byte budget, warned |

Reviewing and fingerprinting one definition:

| Shape | Fingerprint | `policy.ReviewDefinition` | `driftreview.ReviewDefinition` |
|---|---|---|---|
| `typical` | 10 µs | 24 µs | 0.19 ms |
| `nested` | 30 µs | 94 µs | 0.93 ms |
| `wide-127KiB` | 1.4 ms | 3.8 ms | 50 ms |
| `wide-250KiB` | 2.7 ms | 8.3 ms | 15 ms |

**Verdict: no new limit is needed for the schemas measured here.** Every
measured cost grows with the size of the definition, and the most expensive
step is bounded by size:
- Defaults are checked only in schemas up to 128 KiB (`maxCheckedSchemaBytes`).
  For these shapes checking costs about 270 ns per byte, the highest rate of
  any step, so the `wide` schema just under that size costs about 35 ms to
  compile and 50 ms to review. Each default is checked against its member's
  schema, and every member here has a small schema. A schema built so that
  each small default is checked against a large or slow member schema could
  cost more per byte; that case was not measured, so these times are not a
  proven bound for every schema of that size.
- Above 128 KiB, compiling costs about 15 ms per MiB and reviewing about
  60 ms per MiB.
- Shared defaults are checked only up to a byte budget (`checkBudget`).
- Objects deeper than 64 levels are left open (`maxDepth`).
- Definitions from upstreams are fingerprinted and queued for review only up
  to 256 KiB (`CEDAR_PENDING_MAX_DEFINITION_BYTES`), and each proxy queues
  at most 200.

These bounds cover what upstreams send. A definition an operator writes into
the policy set's files by hand has no size limit, so its cost grows with
its size at the rates above: a 1 MiB schema compiles in about 15 ms and
fingerprints in about 11 ms.

What the numbers show:
- **Checking defaults is almost all of `Compile`'s cost.** About 80% of the
  time goes to the JSON Schema library checking each default, at roughly
  5 to 10 MB/s. Without defaults, compiling runs at about 70 MB/s. The same
  schema costs 35 ms just under 128 KiB and 1.8 ms just over it.
- **The 128 KiB threshold is far above real schemas.** The largest real tool
  schemas are about 6 KB, and the largest whole tool definitions about 20 KB.
  Lowering the threshold to 32 KiB would cut the worst case about four times
  without affecting any real tool found. This is optional, not needed.
- **Fingerprinting is linear and cheap** (about 95 MB/s). A `tools/list`
  reply of 40 typical tools costs about 0.4 ms. An upstream can raise that
  only by sending large definitions, bounded per definition by the 256 KiB
  limit; nothing here limits how many tools one reply lists.

## 3. Loading a large policy set

`policy.Compile` on a whole set, as each gateway does when the active set
changes and at startup:

| Tools | Schemas | Load time | Peak heap | Kept after load | Allocated in total |
|---|---|---|---|---|---|
| 100 | none | 6 ms | 6 MiB | 2.6 MiB | 19 MB |
| 100 | `typical` | 25 ms | 7 MiB | 3.0 MiB | 48 MB |
| 100 | `nested` | 79 ms | 9 MiB | 3.5 MiB | 147 MB |
| 1,000 | none | 10 ms | 11 MiB | 6.7 MiB | 29 MB |
| 1,000 | `typical` | 178 ms | 24 MiB | 11 MiB | 318 MB |
| 1,000 | `nested` | 647 ms | 39 MiB | 16 MiB | 1.3 GB |
| 5,000 | none | 29 ms | 33 MiB | 25 MiB | 72 MB |
| 5,000 | `typical` | 0.86 s | 103 MiB | 48 MiB | 1.5 GB |
| 5,000 | `nested` | 3.2 s | 175 MiB | 71 MiB | 6.4 GB |

**Verdict: fast enough for gateways.**
- Schemas make up about 95% of the load time, and checking defaults most of
  that, but 1,000 typical tools still load in under 0.2 s.
- A gateway loads a set only when the active set changes. It loads in the
  background and keeps serving with the old set until the new one is ready
  (`policy/reload.go`).
- Only startup waits for a load.
- Memory is modest. Most of what a load allocates is freed as it goes: 5,000
  nested tools peak at 175 MiB of heap and keep 71 MiB. A gateway keeps
  serving with its previous set while the next one compiles, so a reload
  needs room for both: about 250 MiB when one 5,000-tool nested set
  replaces another.

**The dashboard was where load time mattered, and now keeps compiled sets.**
- Before this evaluation, `admin` compiled the whole active set on every
  overview and proxy page view. With 1,000 typical tools, each page view cost
  about 0.2 s of CPU and 320 MB of allocation; with 5,000 nested tools, about
  3 s.
- The dashboard never uses the rules or compiled schemas for decisions, and
  a set's files are stored under the name of their content, so a set name
  always loads the same set. The dashboard now keeps the last two sets it
  compiled, by name (`admin/sets.go`), and compiles again only when the
  active set changes. A set that fails to load, or is not complete yet, is
  read again by the next request.
- Bulk review still runs `driftreview.ReviewDefinition` for each selected
  definition. At the worst size that is about 50 ms each, so 10 s for 200;
  the realistic shapes take under 1 ms each. Caching each schema's
  compilation by its bytes would help wherever tools share a schema; it is
  not needed at the sizes measured here.

## Limits of this evaluation

- One machine and one session (six runs of each small benchmark, three of each load), not the gateway's Linux image.
- Memory during a reload is the sum of the measured peak and the previous
  set's retained heap, not measured directly.
- The shapes are modelled on published measurements, not captured from
  servers in use.
- The synthetic deployment's Cedar rules set the 50 µs decision time. Real
  rule sets may be faster or slower, which changes how large the schema share
  of a call looks, not the schema cost itself.
- The dashboard's page times before the change are estimated from load
  times, not measured through `admin`.

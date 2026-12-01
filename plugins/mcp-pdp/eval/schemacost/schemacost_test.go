// Package schemacost measures, once, what reading tool input schemas costs
// the gateway: per call (filling defaults and refusing undeclared
// arguments), per approval (reviewing and fingerprinting a definition) and
// per policy load (compiling every approved tool's schema). It is an
// evaluation, not a test the gateway's build runs; README.md holds the
// results and what they imply.
package schemacost

import (
	"encoding/json"
	"fmt"
	"runtime"
	"runtime/metrics"
	"slices"
	"testing"
	"time"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/argschema"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/bench"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/driftreview"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/toolcall"
)

// TestShapesMeasureTheIntendedPath checks that each realistic shape is read
// the way the evaluation assumes: closed, with defaults filled into the
// call, and with nothing undeclared once filled. Otherwise a benchmark could
// measure an early exit.
func TestShapesMeasureTheIntendedPath(t *testing.T) {
	for _, s := range realistic() {
		shape, warnings := argschema.Compile(s.schema, false)
		// The gateway leaves objects with oneOf or anyOf branches open, as
		// it does for real schemas of this shape; every other shape is
		// closed throughout.
		if c := argschema.Count(warnings); (c.Open > 0 && s.name != "nested") || c.Unfilled > 0 || c.Refusing > 0 {
			t.Errorf("%s: warnings %v", s.name, warnings)
		}
		filled, added, err := shape.Fill(s.call)
		if err != nil {
			t.Fatalf("%s: fill: %v", s.name, err)
		}
		if s.name != "small" && len(added) == 0 {
			t.Errorf("%s: no defaults filled", s.name)
		}
		if msg := shape.Undeclared(filled); msg != "" {
			t.Errorf("%s: undeclared: %s", s.name, msg)
		}
		if msg := shape.Mistyped(filled); msg != "" {
			t.Errorf("%s: mistyped: %s", s.name, msg)
		}
		t.Logf("%-17s schema %6d B, call %4d B, filled call %5d B, %2d defaults filled", s.name, len(s.schema), len(s.call), len(filled), len(added))
	}
	for _, s := range sweep() {
		_, warnings := argschema.Compile(s.schema, false)
		c := argschema.Count(warnings)
		t.Logf("%-26s schema %8d B, warnings open=%d unfilled=%d refusing=%d", s.name, len(s.schema), c.Open, c.Unfilled, c.Refusing)
	}
}

// sweep returns the shapes that show how cost grows with size and depth.
func sweep() []shape {
	var out []shape
	for _, kib := range []int{4, 16, 64, 127, 129, 256, 1024} {
		out = append(out, wide(kib<<10))
	}
	for _, d := range []int{10, 100, 1000} {
		out = append(out, deep(d))
	}
	return append(out, sharedDefault(2000, 60<<10))
}

func BenchmarkCompile(b *testing.B) {
	for _, s := range append(realistic(), sweep()...) {
		b.Run(s.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(s.schema)))
			for b.Loop() {
				argschema.Compile(s.schema, false)
			}
		})
	}
}

func BenchmarkFill(b *testing.B) {
	for _, s := range append(realistic(), sweep()...) {
		shape, _ := argschema.Compile(s.schema, false)
		b.Run(s.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				shape.Fill(s.call)
			}
		})
	}
}

func BenchmarkUndeclared(b *testing.B) {
	for _, s := range append(realistic(), sweep()...) {
		shape, _ := argschema.Compile(s.schema, false)
		filled, _, err := shape.Fill(s.call)
		if err != nil {
			filled = s.call
		}
		b.Run(s.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				shape.Undeclared(filled)
			}
		})
	}
}

// BenchmarkMistyped measures checking a filled call's argument types, which
// every permitted call to a tool with an approved definition pays.
func BenchmarkMistyped(b *testing.B) {
	for _, s := range append(realistic(), sweep()...) {
		shape, _ := argschema.Compile(s.schema, false)
		filled, _, err := shape.Fill(s.call)
		if err != nil {
			filled = s.call
		}
		b.Run(s.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				shape.Mistyped(filled)
			}
		})
	}
}

// BenchmarkReadStrings measures looking for JSON strings to read in a call
// that sends none, as well-behaved clients do, which every permitted call to
// a tool with a member that reads strings pays.
func BenchmarkReadStrings(b *testing.B) {
	for _, s := range append(realistic(), sweep()...) {
		shape, _ := argschema.Compile(s.schema, false)
		b.Run(s.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				shape.ReadStrings(s.call)
			}
		})
	}
}

// BenchmarkRebuildBody measures the rest of what filling defaults costs a
// call: when defaults are filled, the gateway writes the filled arguments
// into the request body before encoding it for the upstream. Encoding runs
// for every permitted call, with or without a schema, so only the rebuild is
// added by schemas.
func BenchmarkRebuildBody(b *testing.B) {
	for _, s := range realistic() {
		shape, _ := argschema.Compile(s.schema, false)
		filled, added, err := shape.Fill(s.call)
		if err != nil || len(added) == 0 {
			continue
		}
		body := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"` + s.name + `","arguments":` + string(s.call) + `}}`)
		if _, err := toolcall.WithArguments(body, filled); err != nil {
			b.Fatalf("%s: %v", s.name, err)
		}
		b.Run(s.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				toolcall.WithArguments(body, filled)
			}
		})
	}
}

// fullCall returns a call that supplies every top-level member of a schema
// with the value of its default, as a caller that leaves nothing to fill.
func fullCall(s shape) []byte {
	var schema struct {
		Properties map[string]struct {
			Default any `json:"default"`
		} `json:"properties"`
	}
	json.Unmarshal(s.schema, &schema)
	call := map[string]any{}
	for name, p := range schema.Properties {
		call[name] = p.Default
	}
	return mustJSON(call)
}

// BenchmarkUndeclaredFullCall checks calls that supply every member of a
// wide schema. Above 128 KiB defaults are not filled, but members a caller
// supplies are still checked.
func BenchmarkUndeclaredFullCall(b *testing.B) {
	for _, kib := range []int{4, 127, 129, 256} {
		s := wide(kib << 10)
		shape, _ := argschema.Compile(s.schema, false)
		call := fullCall(s)
		if msg := shape.Undeclared(call); msg != "" {
			b.Fatalf("%s: %s", s.name, msg)
		}
		b.Run(s.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(call)))
			for b.Loop() {
				shape.Undeclared(call)
			}
		})
	}
}

// largest are the largest shapes an upstream can have a gateway read: just
// under the size above which defaults are no longer checked, and just under
// the largest definition a gateway fingerprints by default
// (CEDAR_PENDING_MAX_DEFINITION_BYTES, 256 KiB).
func largest() []shape { return []shape{wide(127 << 10), wide(250 << 10)} }

// BenchmarkFingerprint measures fingerprinting one definition, which a
// gateway does for every tool in every upstream tools/list reply.
func BenchmarkFingerprint(b *testing.B) {
	for _, s := range append(realistic(), largest()...) {
		def := s.definition()
		b.Run(s.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				policy.DefinitionFingerprint(def)
			}
		})
	}
}

// BenchmarkReview measures what a reviewer waits for: the refusal and
// case checks (policy.ReviewDefinition) and the schema warnings, which
// compile the schema again.
func BenchmarkReview(b *testing.B) {
	for _, s := range append(realistic(), largest()...) {
		def := s.definition()
		b.Run(s.name+"/policy", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				policy.ReviewDefinition(s.name, def)
			}
		})
		b.Run(s.name+"/driftreview", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				driftreview.ReviewDefinition(s.name, def)
			}
		})
	}
}

// schemaKinds are the input schemas a synthetic deployment's tools are
// given: none (as cedar-policy bench measures today), the typical shape,
// and the nested shape, each with the tool's own Cedar arguments declared.
var schemaKinds = []string{"none", "typical", "nested"}

// shapeOf returns the realistic shape a schema kind uses.
func shapeOf(kind string) shape {
	if kind == "nested" {
		return nested()
	}
	return typical()
}

// deployment returns a synthetic policy set whose tools carry the given
// kind of input schema, and its vocabulary. The schema is added to each
// tool's definition, keeping the annotations the generator gave it, so the
// rules decide the same way with or without schemas.
func deployment(sizes bench.Sizes, kind string) (policy.Inputs, bench.Vocabulary) {
	rules, tools, vocab := bench.Synthetic(1, sizes)
	if kind != "none" {
		var inventory map[string]struct {
			Upstream string                    `json:"upstream"`
			Tools    map[string]map[string]any `json:"tools"`
		}
		if err := json.Unmarshal(tools, &inventory); err != nil {
			panic(err)
		}
		for _, inv := range inventory {
			for name, spec := range inv.Tools {
				definition, _ := spec["definition"].(map[string]any)
				if definition == nil {
					definition = map[string]any{"name": name}
				}
				definition["inputSchema"] = inputSchema(kind, spec["arguments"])
				spec["definition"] = definition
			}
		}
		tools = mustJSON(inventory)
	}
	return policy.Inputs{Rules: rules, Tools: tools, Instructions: []byte("{}\n"), Checks: []byte("[]")}, vocab
}

// inputSchema returns the chosen shape's schema with a synthetic tool's
// Cedar arguments declared alongside its members, so calls the generator
// draws are not refused as undeclared.
func inputSchema(kind string, arguments any) map[string]any {
	var schema map[string]any
	json.Unmarshal(shapeOf(kind).schema, &schema)
	delete(schema, "required")
	props := schema["properties"].(map[string]any)
	if args, ok := arguments.(map[string]any); ok {
		for arg, k := range args {
			props[arg] = map[string]any{"type": map[string]string{"string": "string", "long": "integer", "boolean": "boolean"}[k.(string)]}
		}
	}
	return schema
}

// withShapeCall adds the members of a shape's call to a generated call's
// arguments, so the call reaches the schema's members and their defaults.
func withShapeCall(args json.RawMessage, s shape) json.RawMessage {
	merged := map[string]any{}
	json.Unmarshal(s.call, &merged)
	var own map[string]any
	json.Unmarshal(args, &own)
	for k, v := range own {
		merged[k] = v
	}
	return mustJSON(merged)
}

// BenchmarkDecide measures a whole decision, as the gateway makes one per
// tool call: filling defaults, Cedar, and refusing undeclared arguments. For
// each shape it decides the same calls against the same set with and
// without the tools' schemas, so the difference is what schemas add.
func BenchmarkDecide(b *testing.B) {
	sizes := bench.DefaultSizes
	sizes.Requests = 4000
	plain, vocab := deployment(sizes, "none")
	without, err := policy.Compile(plain, "eval")
	if err != nil {
		b.Fatal(err)
	}
	drawn := bench.Requests(1, without, vocab, sizes)
	for _, kind := range schemaKinds[1:] {
		in, _ := deployment(sizes, kind)
		with, err := policy.Compile(in, "eval")
		if err != nil {
			b.Fatal(err)
		}
		requests := slices.Clone(drawn)
		for i := range requests {
			requests[i].Arguments = withShapeCall(requests[i].Arguments, shapeOf(kind))
		}
		for _, variant := range []struct {
			name     string
			snapshot *policy.Snapshot
		}{{"without-schema", without}, {"with-schema", with}} {
			b.Run(kind+"/"+variant.name, func(b *testing.B) {
				b.ReportAllocs()
				outcomes := map[string]int{}
				i := 0
				for b.Loop() {
					r := requests[i%len(requests)]
					outcome, _ := variant.snapshot.Decide(r.Caller, r.Tool.Proxy, r.Tool.Upstream, r.Tool.Name, r.Arguments)
					outcomes[outcome]++
					i++
				}
				b.ReportMetric(float64(outcomes["permitted"])/float64(i), "permitted/op")
			})
		}
	}
}

// TestDecideMeasuresSchemaWork checks that the decision benchmark's calls
// reach the schemas: with schemas, permitted calls have defaults filled in
// and none is refused as undeclared, and the rules decide them as they do
// without schemas.
func TestDecideMeasuresSchemaWork(t *testing.T) {
	sizes := bench.DefaultSizes
	sizes.Requests = 500
	plain, vocab := deployment(sizes, "none")
	without, err := policy.Compile(plain, "eval")
	if err != nil {
		t.Fatal(err)
	}
	drawn := bench.Requests(1, without, vocab, sizes)
	for _, kind := range schemaKinds[1:] {
		in, _ := deployment(sizes, kind)
		with, err := policy.Compile(in, "eval")
		if err != nil {
			t.Fatal(err)
		}
		filled, permitted := 0, 0
		for _, r := range drawn {
			args := withShapeCall(r.Arguments, shapeOf(kind))
			a, _ := without.Decide(r.Caller, r.Tool.Proxy, r.Tool.Upstream, r.Tool.Name, args)
			b, _ := with.Decide(r.Caller, r.Tool.Proxy, r.Tool.Upstream, r.Tool.Name, args)
			if a != b {
				t.Fatalf("%s: outcome %s without schemas, %s with", kind, a, b)
			}
			if b == "permitted" {
				permitted++
				if _, added, _ := with.FillDefaults(r.Tool.Proxy, r.Tool.Name, args); len(added) > 0 {
					filled++
				}
			}
		}
		if permitted == 0 || filled != permitted {
			t.Errorf("%s: %d of %d permitted calls had defaults filled", kind, filled, permitted)
		}
	}
}

// BenchmarkLoad measures compiling a whole policy set, as a gateway does on
// every reload, for growing numbers of tools, and reports the memory the
// compiled set keeps.
func BenchmarkLoad(b *testing.B) {
	for _, tools := range []int{100, 1000, 5000} {
		for _, kind := range schemaKinds {
			sizes := bench.Sizes{Proxies: 10, ToolsPerProxy: tools / 10, Callers: 1000, Rules: 1000}
			in, _ := deployment(sizes, kind)
			b.Run(fmt.Sprintf("tools=%d/%s", tools, kind), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if _, err := policy.Compile(in, "eval"); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(len(in.Tools))/(1<<20), "set-MiB")
				b.ReportMetric(retained(func() any { s, _ := policy.Compile(in, "eval"); return s })/(1<<20), "retained-MiB")
				b.ReportMetric(peakHeap(func() { policy.Compile(in, "eval") })/(1<<20), "peak-heap-MiB")
			})
		}
	}
}

// retained returns the heap bytes the value build returns keeps alive.
func retained(build func() any) float64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	v := build()
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(v)
	return float64(after.HeapAlloc) - float64(before.HeapAlloc)
}

// peakHeap returns the largest heap, in bytes, seen while work runs,
// sampled every millisecond. The collector frees most of what a load
// allocates as it goes, so this, not the bytes allocated, is what a
// gateway's memory limit must allow for.
func peakHeap(work func()) float64 {
	runtime.GC()
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	done := make(chan struct{})
	result := make(chan uint64)
	go func() {
		var peak uint64
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			metrics.Read(sample)
			peak = max(peak, sample[0].Value.Uint64())
			select {
			case <-done:
				result <- peak
				return
			case <-tick.C:
			}
		}
	}()
	work()
	close(done)
	return float64(<-result)
}

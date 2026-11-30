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
	"testing"
	"time"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/argschema"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/bench"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/driftreview"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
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

// deployment returns a synthetic policy set whose tools carry the given
// kind of input schema, and its vocabulary.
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
				spec["definition"] = toolDefinition(name, kind, spec["arguments"])
			}
		}
		tools = mustJSON(inventory)
	}
	return policy.Inputs{Rules: rules, Tools: tools, Instructions: []byte("{}\n"), Checks: []byte("[]")}, vocab
}

// toolDefinition gives a synthetic tool a definition whose schema declares
// its Cedar arguments alongside the members of the chosen shape, so calls
// the generator draws are neither refused as undeclared nor left unfilled.
func toolDefinition(name, kind string, arguments any) map[string]any {
	var schema map[string]any
	switch kind {
	case "typical":
		json.Unmarshal(typical().schema, &schema)
		delete(schema, "required")
	case "nested":
		json.Unmarshal(nested().schema, &schema)
		delete(schema, "required")
	}
	props := schema["properties"].(map[string]any)
	if args, ok := arguments.(map[string]any); ok {
		for arg, k := range args {
			props[arg] = map[string]any{"type": map[string]string{"string": "string", "long": "integer", "boolean": "boolean"}[k.(string)]}
		}
	}
	return map[string]any{"name": name, "inputSchema": schema}
}

// BenchmarkDecide measures a whole decision, as the gateway makes one per
// tool call: filling defaults, Cedar, and refusing undeclared arguments.
// Comparing the kinds shows what schemas add to a call.
func BenchmarkDecide(b *testing.B) {
	sizes := bench.DefaultSizes
	sizes.Requests = 4000
	for _, kind := range schemaKinds {
		in, vocab := deployment(sizes, kind)
		snapshot, err := policy.Compile(in, "eval")
		if err != nil {
			b.Fatal(err)
		}
		requests := bench.Requests(1, snapshot, vocab, sizes)
		b.Run(kind, func(b *testing.B) {
			b.ReportAllocs()
			outcomes := map[string]int{}
			i := 0
			for b.Loop() {
				r := requests[i%len(requests)]
				outcome, _ := snapshot.Decide(r.Caller, r.Tool.Proxy, r.Tool.Upstream, r.Tool.Name, r.Arguments)
				outcomes[outcome]++
				i++
			}
			b.ReportMetric(float64(outcomes["permitted"])/float64(i), "permitted/op")
		})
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

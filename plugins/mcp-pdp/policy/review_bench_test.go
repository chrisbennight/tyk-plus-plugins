package policy

import (
	"strconv"
	"strings"
	"testing"
)

// benchDefinitions are tool definitions of the sizes a gateway reads: a
// typical one, and one just under the largest definition a gateway
// fingerprints by default (CEDAR_PENDING_MAX_DEFINITION_BYTES, 256 KiB).
func benchDefinitions() map[string][]byte {
	typical := `{"name": "search", "description": "Search issues", "inputSchema": {"type": "object", "properties": {
	  "query": {"type": "string"}, "limit": {"type": "integer", "default": 20}, "state": {"enum": ["open", "closed"]},
	  "options": {"type": "object", "properties": {"sort": {"type": "string"}, "order": {"type": "string"}}}}, "required": ["query"]}}`
	var members []string
	for i := 0; len(strings.Join(members, ",")) < 250<<10; i++ {
		members = append(members, `"m`+strconv.Itoa(i)+`": {"type": "string", "description": "a member of a wide schema"}`)
	}
	wide := `{"name": "wide", "inputSchema": {"type": "object", "properties": {` + strings.Join(members, ",") + `}}}`
	return map[string][]byte{"typical": []byte(typical), "wide-250KiB": []byte(wide)}
}

// BenchmarkDefinitionFingerprint measures fingerprinting one definition,
// which a gateway does for every tool in every upstream tools/list reply.
func BenchmarkDefinitionFingerprint(b *testing.B) {
	for name, def := range benchDefinitions() {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				DefinitionFingerprint(def)
			}
		})
	}
}

// BenchmarkReviewDefinition measures the refusal and letter-case checks a
// reviewer waits for when a definition is shown for review.
func BenchmarkReviewDefinition(b *testing.B) {
	for name, def := range benchDefinitions() {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				ReviewDefinition(name, def)
			}
		})
	}
}

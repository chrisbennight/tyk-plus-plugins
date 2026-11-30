package schemacost

import (
	"encoding/json"
	"fmt"
	"strings"
)

// shape is one input schema measured, with a call to it that leaves its
// optional members out, so filling has defaults to add.
type shape struct {
	name   string
	schema []byte
	call   []byte
}

// definition wraps an input schema in a tool definition, as an upstream
// lists it and a reviewer approves it.
func (s shape) definition() []byte {
	return mustJSON(map[string]any{
		"name":        s.name,
		"description": "A tool measured by the schema cost evaluation.",
		"inputSchema": json.RawMessage(s.schema),
		"annotations": map[string]any{"readOnlyHint": true},
	})
}

func mustJSON(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}

// realistic returns shapes modelled on the tool schemas real MCP servers
// list: most are a few hundred bytes to a few kilobytes, the largest a few
// kilobytes nested ten levels deep with oneOf and anyOf branches and shared
// $defs, and some carry one very long description.
func realistic() []shape {
	return []shape{small(), typical(), nested(), sharedDefs(), longDescription()}
}

// small is a one-argument search tool, like the example lab's.
func small() shape {
	return shape{
		name: "small",
		schema: mustJSON(map[string]any{
			"type":                 "object",
			"properties":           map[string]any{"query": map[string]any{"type": "string", "description": "Text to search for."}},
			"required":             []string{"query"},
			"additionalProperties": false,
		}),
		call: []byte(`{"query":"ada"}`),
	}
}

// typicalProperties are the members of a typical tool: described strings,
// an enum, bounded numbers and flags with defaults, an array, and a nested
// options object whose members have defaults.
func typicalProperties() map[string]any {
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	return map[string]any{
		"owner":      str("The account that owns the repository, without the @ sign."),
		"repo":       str("The repository name, without the owner."),
		"query":      str("Search text. Supports qualifiers such as is:open, label:bug and author:name."),
		"state":      map[string]any{"type": "string", "enum": []string{"open", "closed", "all"}, "default": "open", "description": "Which items to include."},
		"sort":       map[string]any{"type": "string", "enum": []string{"created", "updated", "comments"}, "default": "created"},
		"direction":  map[string]any{"type": "string", "enum": []string{"asc", "desc"}, "default": "desc"},
		"perPage":    map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "default": 30, "description": "Results per page."},
		"page":       map[string]any{"type": "integer", "minimum": 1, "default": 1},
		"labels":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Only items with all of these labels."},
		"includeAll": map[string]any{"type": "boolean", "default": false},
		"options": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"timeoutMs":    map[string]any{"type": "integer", "default": 10000},
				"retry":        map[string]any{"type": "boolean", "default": true},
				"format":       map[string]any{"type": "string", "enum": []string{"markdown", "json", "text"}, "default": "markdown"},
				"maxBodyChars": map[string]any{"type": "integer", "default": 4000},
			},
			"additionalProperties": false,
			"default":              map[string]any{},
		},
	}
}

const typicalCall = `{"owner":"octo","repo":"hello","query":"is:open label:bug","labels":["bug","p1"]}`

// typical is a tool of about two kilobytes, the size most real tools have.
func typical() shape {
	return shape{
		name: "typical",
		schema: mustJSON(map[string]any{
			"type": "object", "properties": typicalProperties(),
			"required": []string{"owner", "repo"}, "additionalProperties": false,
		}),
		call: []byte(typicalCall),
	}
}

// nested is the largest shape real servers list: about six kilobytes,
// nested ten levels deep, with oneOf and anyOf branches at each level.
func nested() shape {
	var level func(depth int) map[string]any
	level = func(depth int) map[string]any {
		props := map[string]any{
			"type":   map[string]any{"type": "string", "enum": []string{"paragraph", "heading", "list", "quote"}, "default": "paragraph"},
			"text":   map[string]any{"type": "string", "description": "Rich text content of the block, as Markdown."},
			"color":  map[string]any{"type": "string", "default": "default"},
			"anchor": map[string]any{"anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "null"}}},
		}
		if depth > 1 {
			props["child"] = level(depth - 1)
		}
		obj := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
		if depth%3 == 0 {
			obj["oneOf"] = []any{
				map[string]any{"required": []string{"text"}},
				map[string]any{"required": []string{"child"}},
			}
		}
		return obj
	}
	// The block's ten levels, each with text and the innermost without a
	// child.
	block := `{"text":"leaf"}`
	for range 9 {
		block = `{"text":"hello","child":` + block + `}`
	}
	return shape{
		name: "nested",
		schema: mustJSON(map[string]any{
			"type": "object", "properties": map[string]any{"page": map[string]any{"type": "string"}, "block": level(10)},
			"required": []string{"page"}, "additionalProperties": false,
		}),
		call: []byte(`{"page":"p1","block":` + block + `}`),
	}
}

// sharedDefs is a tool whose members refer to nine shared $defs, as one
// common server's tools all repeat the same nine.
func sharedDefs() shape {
	defs := map[string]any{}
	props := map[string]any{}
	for i := range 9 {
		name := fmt.Sprintf("def%d", i)
		defs[name] = map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":    map[string]any{"type": "string", "description": "Identifier of the referenced object."},
				"kind":  map[string]any{"type": "string", "enum": []string{"page", "database", "block", "workspace"}, "default": "page"},
				"label": map[string]any{"type": "string", "default": "untitled"},
			},
			"required":             []string{"id"},
			"additionalProperties": false,
		}
		props[fmt.Sprintf("ref%d", i)] = map[string]any{"$ref": "#/$defs/" + name}
	}
	var call strings.Builder
	call.WriteString("{")
	for i := range 9 {
		if i > 0 {
			call.WriteString(",")
		}
		fmt.Fprintf(&call, `"ref%d":{"id":"x%d"}`, i, i)
	}
	call.WriteString("}")
	return shape{
		name:   "shared-defs",
		schema: mustJSON(map[string]any{"type": "object", "$defs": defs, "properties": props, "additionalProperties": false}),
		call:   []byte(call.String()),
	}
}

// longDescription is the typical tool with one member described in ten
// kilobytes of text, as some servers copy documentation into a schema.
func longDescription() shape {
	props := typicalProperties()
	props["provider"] = map[string]any{"type": "string", "description": strings.Repeat("A storage provider the service supports, with its settings. ", 170)}
	return shape{
		name: "long-description",
		schema: mustJSON(map[string]any{
			"type": "object", "properties": props,
			"required": []string{"owner", "repo"}, "additionalProperties": false,
		}),
		call: []byte(typicalCall),
	}
}

// wide returns a schema of about the given size: many members, each with
// a small object default, and a call that leaves them all out. It shows how
// cost grows with schema size, past the size above which defaults are no
// longer checked.
func wide(bytes int) shape {
	const member = `"m%06d":{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"integer"}},"default":{"a":"value","b":7}},`
	n := max(bytes/len(fmt.Sprintf(member, 0)), 1)
	var b strings.Builder
	b.WriteString(`{"type":"object","additionalProperties":false,"properties":{`)
	for i := range n {
		fmt.Fprintf(&b, member, i)
	}
	s := strings.TrimSuffix(b.String(), ",") + "}}"
	return shape{name: fmt.Sprintf("wide-%dKiB", bytes>>10), schema: []byte(s), call: []byte(`{}`)}
}

// deep returns a schema nested depth levels deep with a default at the
// bottom, and a call that reaches the bottom.
func deep(depth int) shape {
	var schema, call strings.Builder
	for range depth {
		schema.WriteString(`{"type":"object","additionalProperties":false,"properties":{"n":`)
		call.WriteString(`{"n":`)
	}
	schema.WriteString(`{"type":"object","properties":{"v":{"type":"integer","default":1}}}`)
	call.WriteString(`{}`)
	for range depth {
		schema.WriteString(`}}`)
		call.WriteString(`}`)
	}
	return shape{name: fmt.Sprintf("deep-%d", depth), schema: []byte(schema.String()), call: []byte(call.String())}
}

// sharedDefault is the shape the cost tests guard against: many references
// to one large default, which the gateway checks only up to a byte budget.
func sharedDefault(refs, defaultBytes int) shape {
	var props strings.Builder
	for i := range refs {
		if i > 0 {
			props.WriteString(",")
		}
		fmt.Fprintf(&props, `"p%d":{"$ref":"#/$defs/big"}`, i)
	}
	big := fmt.Sprintf(`{"type":"string","default":%q}`, strings.Repeat("x", defaultBytes))
	return shape{
		name:   fmt.Sprintf("shared-default-%dx%dKiB", refs, defaultBytes>>10),
		schema: []byte(`{"type":"object","$defs":{"big":` + big + `},"properties":{` + props.String() + `}}`),
		call:   []byte(`{}`),
	}
}

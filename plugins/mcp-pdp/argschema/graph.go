package argschema

import (
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// graph is an input schema read once as a graph. Each schema in it is a
// vertex, with edges to the subschemas that apply to the same value or its
// parts and to the targets of its references, resolved against the base URI
// of the schema resource holding them. The types a member allows, and
// whether it depends on a schema in another document, are read from this
// graph, each vertex once, however many references reach it.
//
// A vertex is found by the decoded object it reads, not by its JSON Pointer,
// so a deep schema does not hold pointers whose total length grows with the
// square of its depth.
type graph struct {
	vertices map[uintptr]*vertex
	// root is the input schema's vertex.
	root *vertex
	// resources maps the URI of each schema resource in the input schema,
	// without a fragment, to its vertex; anchors maps a resource's vertex and a
	// plain-name fragment, joined by "#", to the vertex it names.
	resources map[string]*vertex
	anchors   map[anchorKey]*vertex
	// dynamic holds, for each "$dynamicAnchor" name, a vertex with an edge
	// to every schema with that anchor, and recursive one with an edge to
	// every schema with "$recursiveAnchor": true. A dynamic reference may end
	// at any of them while a value is checked, so it has one edge to the
	// shared vertex rather than one to each, keeping the edges in proportion
	// to the schema.
	dynamic   map[string]*vertex
	recursive *vertex
	// unlinked holds the vertices whose references are not resolved yet.
	unlinked []*vertex
	// counter numbers vertices as types reads them; see types.
	counter int
}

// vertex is one schema in the input schema.
type vertex struct {
	schema map[string]any
	// resource is the vertex starting the schema resource this schema is
	// in, whose base URI and dialect it has.
	resource *vertex
	base     *url.URL
	dialect  dialect
	// ref is the vertex "$ref" names, or nil when it names none the gateway
	// can find in the input schema.
	ref *vertex
	// edges are the vertices whose constraints apply to the value this
	// schema checks, or to its parts.
	edges []*vertex
	// direct is set when the schema holds a reference to another document,
	// and reaches when one can be reached from it along edges.
	direct, reaches bool
	// types holds the types the schema allows once typed is set; index,
	// low and stacked are types' bookkeeping, and group numbers the set of
	// vertices whose types depend on each other in a loop.
	types             types
	typed, stacked    bool
	index, low, group int
}

// identity returns what tells one decoded object from another.
func identity(schema map[string]any) uintptr {
	return reflect.ValueOf(schema).Pointer()
}

// dialect is what the gateway needs to know of a schema's JSON Schema
// dialect, read from "$schema" where a schema resource starts.
type dialect struct {
	// refAlone is set in drafts 3 to 7, where keywords beside "$ref" are
	// ignored.
	refAlone bool
	// constKnown is set from draft 6 on, which define "const".
	constKnown bool
	// id is the keyword that names a schema resource: "id" in drafts 3 and
	// 4, "$id" later.
	id string
	// draft3 is set in draft 3, whose "extends", "disallow" and "type" hold
	// subschemas.
	draft3 bool
	// dynamicRef is set in 2020-12, which defines "$dynamicRef" and
	// "$dynamicAnchor", and recursiveRef in 2019-09, which defines
	// "$recursiveRef" and "$recursiveAnchor".
	dynamicRef, recursiveRef bool
	// version is the draft's number (3, 4, 6 or 7) or year (2019 or
	// 2020), or 0 for a dialect the gateway does not know, in which every
	// keyword any draft defines is read.
	version int
}

// draft2020 is JSON Schema 2020-12, which MCP reads a schema without
// "$schema" as.
var draft2020 = dialect{constKnown: true, id: "$id", dynamicRef: true, version: 2020}

// dialectOf returns the dialect a schema names in "$schema", or enclosing
// when it names none. A dialect the gateway does not know is read as one in
// which keywords beside "$ref" and "const" are ignored: the types a schema
// allows without them include those it allows with them, so no value either
// reading accepts is refused.
func dialectOf(schema map[string]any, enclosing dialect) dialect {
	name, ok := schema["$schema"].(string)
	if !ok {
		return enclosing
	}
	name = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(name, "https://"), "http://"), "#")
	switch name {
	case "json-schema.org/draft/2020-12/schema":
		return draft2020
	case "json-schema.org/draft/2019-09/schema":
		return dialect{constKnown: true, id: "$id", recursiveRef: true, version: 2019}
	case "json-schema.org/draft-07/schema":
		return dialect{refAlone: true, constKnown: true, id: "$id", version: 7}
	case "json-schema.org/draft-06/schema":
		return dialect{refAlone: true, constKnown: true, id: "$id", version: 6}
	case "json-schema.org/draft-04/schema":
		return dialect{refAlone: true, id: "id", version: 4}
	case "json-schema.org/draft-03/schema":
		return dialect{refAlone: true, id: "id", draft3: true, version: 3}
	}
	return dialect{refAlone: true, id: "$id"}
}

// Keywords whose values are subschemas, as JSON Schema places them: one
// schema, a list of schemas, or a map of names to schemas. "contentSchema"
// is a subschema but only an annotation, and "$defs" and "definitions" hold
// schemas that apply only where a reference names them, so neither gives an
// edge. Draft 3 also places schemas in "extends", "disallow" and "type".
var (
	oneSchema   = []string{"additionalProperties", "additionalItems", "items", "not", "if", "then", "else", "contains", "propertyNames", "unevaluatedItems", "unevaluatedProperties", "contentSchema"}
	schemaLists = []string{"allOf", "anyOf", "oneOf", "prefixItems", "items"}
	schemaMaps  = []string{"$defs", "definitions", "properties", "patternProperties", "dependentSchemas", "dependencies"}
	draft3Only  = []string{"extends", "disallow", "type"}
	noEdge      = map[string]bool{"$defs": true, "definitions": true, "contentSchema": true}
	// defined gives the first and last versions defining a keyword that
	// some drafts lack; "items" holding a list is "items[]".
	defined = map[string][2]int{
		"additionalItems": {3, 2019}, "items[]": {3, 2019}, "prefixItems": {2020, 2020},
		"contains": {6, 2020}, "propertyNames": {6, 2020}, "if": {7, 2020}, "then": {7, 2020}, "else": {7, 2020},
		"dependencies": {3, 7}, "dependentSchemas": {2019, 2020}, "unevaluatedItems": {2019, 2020},
		"unevaluatedProperties": {2019, 2020}, "contentSchema": {2019, 2020}, "$defs": {2019, 2020},
		"allOf": {4, 2020}, "anyOf": {4, 2020}, "oneOf": {4, 2020}, "not": {4, 2020},
	}
)

// defines reports whether a dialect defines a keyword.
func (d dialect) defines(keyword string) bool {
	span, ok := defined[keyword]
	return !ok || d.version == 0 || span[0] <= d.version && d.version <= span[1]
}

// placeholderBase stands for the input schema's URI when it has no "$id".
// A relative reference resolves against it to a document the input schema
// does not hold, as it should, even one naming the placeholder itself, which
// is never recorded as a document; the name is in a domain reserved never to
// exist (RFC 2606). References that are only a fragment stay in the input
// schema without it.
var placeholderBase, _ = url.Parse("https://input-schema.invalid/schema.json")

// newGraph reads every schema of the input schema, then resolves each one's
// references, so a reference may name a schema resource placed after it.
func newGraph(root map[string]any) *graph {
	g := &graph{vertices: map[uintptr]*vertex{}, resources: map[string]*vertex{}, anchors: map[anchorKey]*vertex{}, dynamic: map[string]*vertex{}, recursive: &vertex{}}
	g.root = g.index(root, nil, placeholderBase, dialectOf(root, draft2020))
	g.linkAll()
	return g
}

// linkAll resolves the references of every vertex not yet linked, including
// those that resolving finds.
func (g *graph) linkAll() {
	for len(g.unlinked) > 0 {
		v := g.unlinked[0]
		g.unlinked = g.unlinked[1:]
		g.link(v)
	}
}

// index records a schema and every subschema in it, each in the schema
// resource enclosing it, unless it starts its own, and returns its vertex.
// enclosing is nil for the input schema itself.
func (g *graph) index(schema map[string]any, enclosing *vertex, base *url.URL, d dialect) *vertex {
	v := &vertex{schema: schema, resource: enclosing, base: base, dialect: d}
	g.vertices[identity(schema)] = v
	g.unlinked = append(g.unlinked, v)
	_, hasRef := schema["$ref"]
	// "$schema" names the dialect where a schema resource starts.
	if enclosing == nil || schema["$id"] != nil || schema["id"] != nil {
		d = dialectOf(schema, d)
	}
	starts := enclosing == nil
	idAnchor := ""
	// In drafts 3 to 7 an identifier beside "$ref" is ignored with the rest.
	if id, ok := schema[d.id].(string); ok && !(d.refAlone && hasRef) && strings.HasPrefix(id, "#") && !starts {
		// Drafts 6 and 7 name a plain-name fragment with "$id", which stays
		// in the enclosing resource, so its URI is not written out again.
		if parsed, err := url.Parse(id); err == nil && parsed.Fragment != "" && !strings.HasPrefix(parsed.Fragment, "/") {
			idAnchor = parsed.Fragment
		}
	} else if ok && !(d.refAlone && hasRef) {
		if parsed, err := url.Parse(id); err == nil {
			resolved := base.ResolveReference(parsed)
			document := withoutFragment(resolved)
			if starts || document != withoutFragment(base) {
				starts = true
				base, _ = url.Parse(document)
			}
			if fragment := resolved.Fragment; fragment != "" && !strings.HasPrefix(fragment, "/") {
				// Drafts 6 and 7 name a plain-name fragment with "$id".
				idAnchor = fragment
			}
		}
	}
	if starts {
		v.resource, v.base, v.dialect = v, base, d
		// The placeholder for an input schema without an identifier names
		// nothing a reference can write, so a relative reference that
		// happens to resolve to it is to another document.
		if document := withoutFragment(base); g.resources[document] == nil && base != placeholderBase {
			g.resources[document] = v
		}
	}
	if idAnchor != "" {
		g.anchor(idAnchor, v)
	}
	// "$anchor" is defined from 2019-09 on.
	if name, ok := schema["$anchor"].(string); ok && !d.refAlone {
		g.anchor(name, v)
	}
	if name, ok := schema["$dynamicAnchor"].(string); ok && d.dynamicRef {
		g.anchor(name, v)
		g.dynamicAnchor(name).edges = append(g.dynamicAnchor(name).edges, v)
	}
	if recursive, _ := schema["$recursiveAnchor"].(bool); recursive && d.recursiveRef {
		g.recursive.edges = append(g.recursive.edges, v)
	}
	subschemas(schema, d, func(_ string, child map[string]any) {
		if g.vertices[identity(child)] == nil {
			g.index(child, v.resource, v.base, v.dialect)
		}
	})
	return v
}

// anchorKey names an anchor by the vertex of its schema resource and its
// name, so no key copies the resource's URI.
type anchorKey struct {
	resource *vertex
	name     string
}

// anchor records a plain-name fragment in the schema resource of v, keeping
// the first of two the same.
func (g *graph) anchor(name string, v *vertex) {
	key := anchorKey{v.resource, name}
	if g.anchors[key] == nil {
		g.anchors[key] = v
	}
}

// dynamicAnchor returns the vertex shared by the schemas with a
// "$dynamicAnchor" name.
func (g *graph) dynamicAnchor(name string) *vertex {
	if g.dynamic[name] == nil {
		g.dynamic[name] = &vertex{}
	}
	return g.dynamic[name]
}

// subschemas calls f with each subschema of a schema that is an object, and
// the keyword holding it. Named subschemas come in name order, so of two
// schemas giving the same identifier the same one is always taken.
func subschemas(schema map[string]any, d dialect, f func(keyword string, child map[string]any)) {
	for _, keyword := range oneSchema {
		if child, ok := schema[keyword].(map[string]any); ok && d.defines(keyword) {
			f(keyword, child)
		}
	}
	lists := schemaLists
	if d.draft3 {
		lists = append(slices.Clone(lists), draft3Only...)
		if child, ok := schema["extends"].(map[string]any); ok {
			f("extends", child)
		}
		if child, ok := schema["disallow"].(map[string]any); ok {
			f("disallow", child)
		}
	}
	for _, keyword := range lists {
		list, _ := schema[keyword].([]any)
		if !d.defines(keyword) || keyword == "items" && !d.defines("items[]") {
			continue
		}
		for _, item := range list {
			if child, ok := item.(map[string]any); ok {
				f(keyword, child)
			}
		}
	}
	for _, keyword := range schemaMaps {
		if !d.defines(keyword) {
			continue
		}
		named, _ := schema[keyword].(map[string]any)
		for _, name := range slices.Sorted(maps.Keys(named)) {
			if child, ok := named[name].(map[string]any); ok {
				f(keyword, child)
			}
		}
	}
}

// link resolves a vertex's references and records its edges. In drafts 3
// to 7 a schema holding "$ref" is its target alone.
func (g *graph) link(v *vertex) {
	follow := func(ref string) *vertex {
		target, external := g.resolve(ref, v)
		v.direct = v.direct || external
		if target != nil {
			v.edges = append(v.edges, target)
		}
		return target
	}
	if ref, ok := v.schema["$ref"].(string); ok {
		v.ref = follow(ref)
		if v.dialect.refAlone {
			return
		}
	}
	// A dynamic reference is resolved like "$ref", and only when the schema
	// it names carries the same dynamic anchor may it end at another schema
	// with that anchor instead.
	if ref, ok := v.schema["$dynamicRef"].(string); ok && v.dialect.dynamicRef {
		target := follow(ref)
		if parsed, err := url.Parse(ref); err == nil && target != nil && parsed.Fragment != "" {
			if name, _ := target.schema["$dynamicAnchor"].(string); name == parsed.Fragment {
				v.edges = append(v.edges, g.dynamicAnchor(name))
			}
		}
	}
	if ref, ok := v.schema["$recursiveRef"].(string); ok && v.dialect.recursiveRef {
		target := follow(ref)
		if recursive, _ := target.schemaValue("$recursiveAnchor").(bool); recursive {
			v.edges = append(v.edges, g.recursive)
		}
	}
	subschemas(v.schema, v.dialect, func(keyword string, child map[string]any) {
		if !noEdge[keyword] {
			v.edges = append(v.edges, g.vertices[identity(child)])
		}
	})
}

// schemaValue returns a keyword's value in a vertex's schema, or nil for no
// vertex.
func (v *vertex) schemaValue(keyword string) any {
	if v == nil {
		return nil
	}
	return v.schema[keyword]
}

// resolve returns the vertex a reference names, resolved against the base
// URI of the schema holding it as RFC 3986 resolves a relative reference,
// and reports whether it names a document that is not the input schema or a
// schema resource inside it. A reference within the input schema that names
// no object, such as a pointer to a missing member or an unknown anchor,
// returns nil and is not external.
func (g *graph) resolve(ref string, holder *vertex) (*vertex, bool) {
	parsed, err := url.Parse(ref)
	if err != nil {
		// A reference that is not a URI names nothing the upstream can fetch
		// either; one that is only a fragment stays within the schema.
		return nil, !strings.HasPrefix(ref, "#")
	}
	// A reference with no part before its fragment, such as "#/x" or "",
	// stays in the holder's resource, so its base URI is not written out
	// again for each such reference.
	resource, fragment := holder.resource, parsed.Fragment
	if !sameDocument(parsed) {
		resolved := holder.base.ResolveReference(parsed)
		if resource = g.resources[withoutFragment(resolved)]; resource == nil {
			return nil, true
		}
		fragment = resolved.Fragment
	}
	switch {
	case fragment == "":
		return resource, false
	case strings.HasPrefix(fragment, "/"):
		return g.at(resource, pointerTokens(fragment)), false
	}
	return g.anchors[anchorKey{resource, fragment}], false
}

// rootPointer returns the tokens of the JSON Pointer a reference names
// within the input schema's root resource, as "#", "#/$defs/A" or the root's
// own absolute URI with such a fragment, or false for any other reference.
func (g *graph) rootPointer(ref string) ([]string, bool) {
	parsed, err := url.Parse(ref)
	if err != nil {
		return nil, false
	}
	fragment := parsed.Fragment
	if !sameDocument(parsed) {
		resolved := g.root.base.ResolveReference(parsed)
		if g.resources[withoutFragment(resolved)] != g.root {
			return nil, false
		}
		fragment = resolved.Fragment
	}
	switch {
	case fragment == "":
		return []string{}, true
	case strings.HasPrefix(fragment, "/"):
		return pointerTokens(fragment), true
	}
	return nil, false
}

// at returns the vertex of the object a JSON Pointer names within a schema
// resource. An object JSON Schema does not place as a subschema, such as an
// item of a list under "$defs", is read as a schema when a reference names
// it, as validators read it, in the resource the pointer starts from.
func (g *graph) at(resource *vertex, tokens []string) *vertex {
	var current any = resource.schema
	for _, token := range tokens {
		switch node := current.(type) {
		case map[string]any:
			current = node[token]
		case []any:
			index, err := strconv.Atoi(token)
			if err != nil || index < 0 || index >= len(node) || token != strconv.Itoa(index) {
				return nil
			}
			current = node[index]
		default:
			return nil
		}
	}
	schema, ok := current.(map[string]any)
	if !ok {
		return nil
	}
	if v := g.vertices[identity(schema)]; v != nil {
		return v
	}
	return g.index(schema, resource, resource.base, resource.dialect)
}

// vertexOf returns the vertex of a schema the compiler reached in the input
// schema's own resource, reading it first if no reference named it yet.
func (g *graph) vertexOf(schema map[string]any) *vertex {
	if v := g.vertices[identity(schema)]; v != nil {
		return v
	}
	v := g.index(schema, g.root, g.root.base, g.root.dialect)
	g.linkAll()
	return v
}

// external reports whether a reference held by the input schema's root
// resource names a schema in another document, and local whether it names
// one within the input schema.
func (g *graph) external(ref string) (external, local bool) {
	target, external := g.resolve(ref, g.root)
	// Resolving may read an object no reference named yet.
	g.linkAll()
	return external, target != nil
}

// markReaches sets reaches on every vertex from which a reference to
// another document can be reached along edges. The mark spreads back from
// each vertex holding one, each vertex once, so the work is in proportion to
// the edges.
func (g *graph) markReaches() {
	from := map[*vertex][]*vertex{}
	var queue []*vertex
	all := slices.Collect(maps.Values(g.vertices))
	all = append(all, g.recursive)
	for _, name := range slices.Sorted(maps.Keys(g.dynamic)) {
		all = append(all, g.dynamic[name])
	}
	for _, v := range all {
		for _, to := range v.edges {
			from[to] = append(from[to], v)
		}
		if v.direct {
			v.reaches = true
			queue = append(queue, v)
		}
	}
	for len(queue) > 0 {
		v := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		for _, u := range from[v] {
			if !u.reaches {
				u.reaches = true
				queue = append(queue, u)
			}
		}
	}
}

// typeEdges returns the vertices whose types a vertex's types are read
// from: the target of "$ref", alone in drafts 3 to 7, and the branches of
// "allOf", "anyOf" and "oneOf".
func (g *graph) typeEdges(v *vertex) []*vertex {
	var out []*vertex
	if _, ok := v.schema["$ref"]; ok {
		out = append(out, v.ref)
		if v.dialect.refAlone {
			return out
		}
	}
	for _, keyword := range []string{"allOf", "anyOf", "oneOf"} {
		if !v.dialect.defines(keyword) {
			continue
		}
		list, _ := v.schema[keyword].([]any)
		for _, item := range list {
			if child, ok := item.(map[string]any); ok {
				out = append(out, g.vertices[identity(child)])
			}
		}
	}
	return out
}

// types returns the types the schema of a vertex allows, or 0 when the
// gateway cannot tell. What it returns always includes every type the schema
// allows, so the gateway never refuses a value the schema accepts: it reads
// "type", "const" and "enum", follows "$ref", narrows by each branch of
// "allOf", and widens to every branch of "anyOf" or "oneOf" when the types
// of all of them are known. Other keywords can only narrow what a schema
// allows, so leaving them out keeps the result a superset. A schema whose
// keywords allow no type at all returns typeNone.
//
// Vertices whose types depend on each other in a loop are read together,
// each taking the types of the others as unknown, so a vertex's types do
// not depend on which member reached it first. The groups are found with
// Tarjan's algorithm, iteratively, so no chain of references, however long,
// deepens the stack, and each vertex is read once.
func (g *graph) types(start *vertex) types {
	if start == nil || start.typed {
		return start.typesOrUnknown()
	}
	type frame struct {
		v     *vertex
		edges []*vertex
		next  int
	}
	var stack []*vertex
	enter := func(v *vertex) frame {
		g.counter++
		v.index, v.low, v.stacked = g.counter, g.counter, true
		stack = append(stack, v)
		return frame{v: v, edges: g.typeEdges(v)}
	}
	frames := []frame{enter(start)}
	for len(frames) > 0 {
		f := &frames[len(frames)-1]
		if f.next < len(f.edges) {
			w := f.edges[f.next]
			f.next++
			switch {
			case w == nil || w.typed:
			case w.index == 0:
				frames = append(frames, enter(w))
			case w.stacked:
				f.v.low = min(f.v.low, w.index)
			}
			continue
		}
		v := f.v
		frames = frames[:len(frames)-1]
		if len(frames) > 0 {
			parent := frames[len(frames)-1].v
			parent.low = min(parent.low, v.low)
		}
		if v.low != v.index {
			continue
		}
		// v starts a group: everything above it on the stack.
		i := len(stack) - 1
		for stack[i] != v {
			i--
		}
		group := stack[i:]
		stack = stack[:i]
		for _, w := range group {
			w.stacked, w.group = false, v.index
		}
		for _, w := range group {
			w.types = g.readTypes(w, func(u *vertex) types {
				if u == nil || u.group == v.index && !u.typed {
					return 0
				}
				return u.types
			})
		}
		for _, w := range group {
			w.typed = true
		}
	}
	return start.types
}

// typesOrUnknown returns a vertex's types, or 0 for no vertex.
func (v *vertex) typesOrUnknown() types {
	if v == nil {
		return 0
	}
	return v.types
}

// readTypes reads the types a vertex's own keywords allow, with of giving
// the types of the vertices it reads them from.
func (g *graph) readTypes(v *vertex, of func(*vertex) types) types {
	allowed, known := allTypes, false
	narrow := func(t types) {
		switch t {
		case 0:
		case typeNone:
			allowed, known = 0, true
		default:
			allowed &= t
			known = true
		}
	}
	schema := v.schema
	if t := typeKeyword(schema["type"]); t != 0 {
		// OpenAPI 3.0 writes a nullable type as "nullable": true beside
		// "type". JSON Schema does not, but allowing null as well keeps the
		// result a superset either way.
		if nullable, _ := schema["nullable"].(bool); nullable {
			t |= typeNull
		}
		narrow(t)
	}
	if value, ok := schema["const"]; ok && v.dialect.constKnown {
		narrow(valueType(value))
	}
	if values, ok := schema["enum"].([]any); ok && len(values) > 0 {
		var t types
		for _, value := range values {
			t |= valueType(value)
		}
		narrow(t)
	}
	if _, ok := schema["$ref"]; ok {
		t := of(v.ref)
		if v.dialect.refAlone {
			return t
		}
		narrow(t)
	}
	branch := func(item any) types {
		child, ok := item.(map[string]any)
		if !ok {
			return 0
		}
		return of(g.vertices[identity(child)])
	}
	if branches, ok := schema["allOf"].([]any); ok && v.dialect.defines("allOf") {
		for _, item := range branches {
			narrow(branch(item))
		}
	}
	for _, keyword := range []string{"anyOf", "oneOf"} {
		branches, ok := schema[keyword].([]any)
		if !ok || len(branches) == 0 || !v.dialect.defines(keyword) {
			continue
		}
		var union types
		unknown := false
		for _, item := range branches {
			t := branch(item)
			unknown = unknown || t == 0
			if t != typeNone {
				union |= t
			}
		}
		switch {
		case unknown:
		case union == 0:
			// Every branch allows nothing.
			narrow(typeNone)
		default:
			narrow(union)
		}
	}
	switch {
	case !known:
		return 0
	case allowed == 0:
		return typeNone
	}
	return allowed
}

// sameDocument reports whether a reference names the document holding it:
// it has no scheme, authority, path or query, as "" and "#/x" do (RFC 3986,
// section 4.4).
func sameDocument(ref *url.URL) bool {
	return ref.Scheme == "" && ref.Opaque == "" && ref.Host == "" && ref.User == nil && ref.Path == "" && !ref.ForceQuery && ref.RawQuery == ""
}

// withoutFragment returns a URI as text without its fragment.
func withoutFragment(u *url.URL) string {
	plain := *u
	plain.Fragment, plain.RawFragment = "", ""
	return plain.String()
}

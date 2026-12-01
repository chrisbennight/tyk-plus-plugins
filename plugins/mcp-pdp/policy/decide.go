package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cedar-policy/cedar-go"
	jsonv2 "github.com/go-json-experiment/json"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/argschema"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/toolcall"
)

type Caller struct {
	Issuer  string   `json:"issuer"`
	Subject string   `json:"subject"`
	Roles   []string `json:"roles"`
	Groups  []string `json:"groups"`
	Scopes  []string `json:"scopes"`
}

func stringsSet(items []string) cedar.Set {
	values := make([]cedar.Value, 0, len(items))
	for _, item := range items {
		values = append(values, cedar.String(item))
	}
	return cedar.NewSet(values...)
}

type scalarFacts map[string][]cedar.Value

func (f scalarFacts) add(kind, name string, value cedar.Value) {
	f[kind] = append(f[kind], cedar.NewRecord(cedar.RecordMap{"name": cedar.String(name), "value": value}))
}

func (f scalarFacts) fields() cedar.RecordMap {
	return cedar.RecordMap{"strings": cedar.NewSet(f["string"]...), "numbers": cedar.NewSet(f["long"]...), "flags": cedar.NewSet(f["boolean"]...)}
}

// errAmbiguous reports call arguments that an upstream could read
// differently from the plug-in: names that differ only by letter case or hold
// control characters, or integers beyond maxSafeInteger.
var errAmbiguous = errors.New("argument names that differ only by letter case or hold control characters, or an integer beyond 2^53-1")

// maxSafeInteger is 2^53-1, JavaScript's Number.MAX_SAFE_INTEGER: up to it,
// every integer has its own IEEE 754 double. Beyond it, neighbouring integers
// share one, so a JavaScript upstream reads 9007199254740993 as
// 9007199254740992 while Cedar reads it exactly. RFC 8259 calls only integers
// in [-maxSafeInteger, maxSafeInteger] interoperable.
const maxSafeInteger = 1<<53 - 1

// argumentFacts reads the declared arguments of a call for rules. The
// arguments are read with exact names, and rejected when they hold duplicate
// names or invalid UTF-8, when ambiguousNames finds a name another parser
// could read differently, when toolcall.CheckNames finds such names in an
// object at any level, or when an integer lies beyond maxSafeInteger. Live
// calls have passed toolcall.Parse, which makes the same check; activation
// checks have not, and are decided as live calls are.
func argumentFacts(selected map[string]string, raw json.RawMessage) (cedar.Record, error) {
	var args map[string]json.RawMessage
	if len(raw) > 0 {
		if err := jsonv2.Unmarshal(raw, &args); err != nil {
			return cedar.Record{}, err
		}
	}
	if ambiguousNames(args, selected) {
		return cedar.Record{}, errAmbiguous
	}
	if len(raw) > 0 {
		if err := toolcall.CheckNames(raw); errors.Is(err, toolcall.ErrAmbiguous) {
			return cedar.Record{}, errAmbiguous
		} else if err != nil {
			return cedar.Record{}, err
		}
	}
	sets := scalarFacts{}
	// An ambiguous value is reported ahead of a mistyped one whatever the
	// order the arguments are read in, because only the first can never
	// satisfy an activation check that expects a denial.
	var mistyped error
	for name, kind := range selected {
		data, exists := args[name]
		if !exists {
			continue
		}
		var v cedar.Value
		switch kind {
		case "string":
			var s *string
			if jsonv2.Unmarshal(data, &s) != nil || s == nil {
				mistyped = fmt.Errorf("expected string")
				continue
			}
			v = cedar.String(*s)
		case "boolean":
			var b *bool
			if jsonv2.Unmarshal(data, &b) != nil || b == nil {
				mistyped = fmt.Errorf("expected boolean")
				continue
			}
			v = cedar.Boolean(*b)
		case "long":
			var n *int64
			if jsonv2.Unmarshal(data, &n) != nil || n == nil {
				mistyped = fmt.Errorf("expected integer")
				continue
			}
			if *n < -maxSafeInteger || *n > maxSafeInteger {
				return cedar.Record{}, errAmbiguous
			}
			v = cedar.Long(*n)
		}
		sets.add(kind, name, v)
	}
	if mistyped != nil {
		return cedar.Record{}, mistyped
	}
	return cedar.NewRecord(sets.fields()), nil
}

// ambiguousNames reports whether the top-level argument names of a call
// could be read differently by an upstream that matches names regardless of
// letter case: two names equal under Unicode case folding, a name equal under
// folding to a declared argument but not spelled exactly as declared, a name
// equal under folding to two declared arguments, or a name holding a control
// character, which some parsers drop.
func ambiguousNames(args map[string]json.RawMessage, declared map[string]string) bool {
	declaredFolds := make(map[string]int, len(declared))
	for name := range declared {
		declaredFolds[toolcall.FoldName(name)]++
	}
	seen := make(map[string]bool, len(args))
	for name := range args {
		if strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return true
		}
		folded := toolcall.FoldName(name)
		if seen[folded] {
			return true
		}
		seen[folded] = true
		// A tool declaring both id and Id cannot tell which one a
		// case-insensitive upstream reads an id argument as.
		if _, exact := declared[name]; declaredFolds[folded] > 1 || (!exact && declaredFolds[folded] > 0) {
			return true
		}
	}
	return false
}

// Decide decides a call to an upstream tool, with JSON strings read as
// ReadStrings reads them and then the defaults of the tool's approved
// definition filled in, as FillDefaults does, so the rules read the call the
// upstream receives. A call Cedar permits is refused with
// "mistyped_argument" when a member's JSON type is one its schema does not
// allow, see MistypedArguments, and then with "undeclared_argument" when it
// carries members the tool's approved definition does not declare, in an
// object the gateway closes; see UndeclaredArguments. A call that reading
// or filling would make too large is refused with "invalid_call".
func (s *Snapshot) Decide(who Caller, proxy, upstream, name string, args json.RawMessage) (string, []string) {
	args, _, err := s.ReadStrings(proxy, name, args)
	if err != nil {
		return "invalid_call", nil
	}
	args, _, err = s.FillDefaults(proxy, name, args)
	if err != nil {
		return "invalid_call", nil
	}
	return s.DecideFilled(who, proxy, upstream, name, args)
}

// DecideFilled decides a call as Decide does, on arguments ReadStrings has
// read and FillDefaults has filled in. Neither is repeated: a second fill
// would reach into objects the first one added, so the call decided would
// differ from the one forwarded. Types and undeclared members are checked
// only once the rules permit the call, so a caller they refuse learns
// nothing about the tool's schema.
func (s *Snapshot) DecideFilled(who Caller, proxy, upstream, name string, args json.RawMessage) (string, []string) {
	reason, ids := s.decideRules(who, proxy, upstream, name, args)
	if reason != "permitted" {
		return reason, ids
	}
	if s.MistypedArguments(proxy, name, args) != "" {
		return "mistyped_argument", ids
	}
	if s.UndeclaredArguments(proxy, name, args) != "" {
		return "undeclared_argument", ids
	}
	return reason, ids
}

// ReadStrings returns a call's arguments with each JSON string sent where
// the tool's approved definition does not allow a string replaced by the
// value its text holds, and the members read; see
// argschema.Shape.ReadStrings. A tool without an approved definition, or
// one opted out with undeclaredArguments, has nothing read.
func (s *Snapshot) ReadStrings(proxy, name string, args json.RawMessage) (json.RawMessage, []argschema.Read, error) {
	t := s.tools[proxy].Tools[name]
	if t == nil || t.shape == nil {
		return args, nil, nil
	}
	return t.shape.ReadStrings(args)
}

// MistypedArguments returns the message refusing a call's members whose JSON
// type the tool's approved definition does not allow, or "" when there are
// none or the tool has no approved definition.
func (s *Snapshot) MistypedArguments(proxy, name string, args json.RawMessage) string {
	t := s.tools[proxy].Tools[name]
	if t == nil || t.shape == nil {
		return ""
	}
	return t.shape.Mistyped(args)
}

// FillDefaults returns a call's arguments with the defaults of the tool's
// approved definition filled in where the call leaves out an optional
// member, and the members filled; see argschema.Shape.Fill. Filling the
// result again may add defaults inside the objects it added, so a call is
// filled once. A tool without an approved definition has no
// defaults to fill.
func (s *Snapshot) FillDefaults(proxy, name string, args json.RawMessage) (json.RawMessage, []argschema.Filled, error) {
	t := s.tools[proxy].Tools[name]
	if t == nil || t.shape == nil {
		return args, nil, nil
	}
	return t.shape.Fill(args)
}

// CheckParamHeaders reports whether a call's Mcp-Param headers, which
// values returns by canonical name, are those a client writes for its
// arguments under the tool's approved definition; see
// argschema.Shape.CheckHeaders. A tool without an approved definition
// declares no headers the gateway can check.
func (s *Snapshot) CheckParamHeaders(proxy, name string, args json.RawMessage, values func(string) []string) bool {
	t := s.tools[proxy].Tools[name]
	if t == nil || t.shape == nil {
		return true
	}
	return t.shape.CheckHeaders(args, values)
}

// ParamHeaders returns the Mcp-Param headers the upstream receives with a
// call's arguments under the tool's approved definition, and false when an
// annotated argument holds a value no header can carry. governed is false
// for a tool without an approved definition, whose headers the gateway
// leaves as the client sent them.
func (s *Snapshot) ParamHeaders(proxy, name string, args json.RawMessage) (headers []argschema.Header, ok, governed bool) {
	t := s.tools[proxy].Tools[name]
	if t == nil || t.shape == nil {
		return nil, true, false
	}
	headers, ok = t.shape.ParamHeaders(args)
	return headers, ok, true
}

// UndeclaredArguments returns the message refusing a call's members that the
// tool's approved definition does not declare, or "" when there are none or
// the tool has no approved definition.
func (s *Snapshot) UndeclaredArguments(proxy, name string, args json.RawMessage) string {
	t := s.tools[proxy].Tools[name]
	if t == nil || t.shape == nil {
		return ""
	}
	return t.shape.Undeclared(args)
}

func (s *Snapshot) decideRules(who Caller, proxy, upstream, name string, args json.RawMessage) (string, []string) {
	inv, exists := s.tools[proxy]
	if exists && upstream != inv.Upstream {
		return "unreviewed_upstream", nil
	}
	t, ok := inv.Tools[name]
	if !ok {
		return "unknown_tool", nil
	}
	facts, err := argumentFacts(t.Arguments, args)
	if errors.Is(err, errAmbiguous) {
		return "ambiguous_call", nil
	}
	if err != nil {
		return "invalid_argument", nil
	}
	// Tuple encoding keeps issuer/subject and proxy/tool identifiers unambiguous.
	principalID, _ := json.Marshal([2]string{who.Issuer, who.Subject})
	toolID, _ := json.Marshal([2]string{proxy, name})
	principal := cedar.NewEntityUID("Caller", cedar.String(principalID))
	resource := cedar.NewEntityUID("Tool", cedar.String(toolID))
	annotations := scalarFacts(nil).fields()
	if t.Definition != nil {
		annotations = t.Definition.facts
	}
	callerFacts := cedar.RecordMap{
		"issuer": cedar.String(who.Issuer), "subject": cedar.String(who.Subject),
		"roles": stringsSet(who.Roles), "groups": stringsSet(who.Groups), "scopes": stringsSet(who.Scopes),
	}
	toolFacts := cedar.RecordMap{
		"proxy": cedar.String(proxy), "upstream": cedar.String(upstream), "name": cedar.String(name),
		"reviewed": t.reviewed, "upstreamAnnotations": cedar.NewRecord(annotations),
	}
	entities := cedar.EntityMap{
		principal: {UID: principal, Attributes: cedar.NewRecord(callerFacts)},
		resource:  {UID: resource, Attributes: cedar.NewRecord(toolFacts)},
	}
	req := cedar.Request{Principal: principal, Action: cedar.NewEntityUID("Action", "tools/call"), Resource: resource, Context: facts}
	outcome, ids := s.evaluate(entities, req)
	if outcome == "permitted" && t.Definition != nil && len(t.Definition.Annotations) > 0 {
		// An upstream hint may narrow access. Permission must be justified
		// by trusted facts even if the upstream supplies no annotations.
		attrs := entities[resource].Attributes.Map()
		attrs["upstreamAnnotations"] = cedar.NewRecord(scalarFacts(nil).fields())
		entities[resource] = cedar.Entity{UID: resource, Attributes: cedar.NewRecord(attrs)}
		baseline, baselineIDs := s.evaluate(entities, req)
		if baseline != "permitted" {
			return baseline, baselineIDs
		}
		ids = append(ids, baselineIDs...)
		slices.Sort(ids)
		return baseline, slices.Compact(ids)
	}
	return outcome, ids
}

func (s *Snapshot) evaluate(entities cedar.EntityMap, req cedar.Request) (string, []string) {
	return evaluateWith(s.policies, entities, req)
}

// evaluateWith decides a request with a policy set. A forbid that fails to
// evaluate denies the request.
func evaluateWith(policies *cedar.PolicySet, entities cedar.EntityMap, req cedar.Request) (string, []string) {
	decision, diag := cedar.Authorize(policies, entities, req)
	return outcomeOf(policies, decision, diag), reasons(policies, diag)
}

// outcomeOf names a decision, treating a forbid that failed to evaluate as a
// denial.
func outcomeOf(policies *cedar.PolicySet, decision cedar.Decision, diag cedar.Diagnostic) string {
	outcome := "policy_denied"
	if decision == cedar.Allow {
		outcome = "permitted"
	}
	for _, failure := range diag.Errors {
		if policies.Get(failure.PolicyID).Effect() == cedar.Forbid {
			outcome = "forbid_error"
		}
	}
	return outcome
}

// reasons lists the policies that decided a request: those that applied,
// or every forbid that failed to evaluate.
func reasons(policies *cedar.PolicySet, diag cedar.Diagnostic) []string {
	var ids []string
	for _, reason := range diag.Reasons {
		ids = append(ids, string(reason.PolicyID))
	}
	var failed []string
	for _, failure := range diag.Errors {
		if policies.Get(failure.PolicyID).Effect() == cedar.Forbid {
			failed = append(failed, string(failure.PolicyID))
		}
	}
	if len(failed) > 0 {
		// The permits that applied did not decide a request a forbid denied.
		var forbids []string
		for _, id := range ids {
			if policies.Get(cedar.PolicyID(id)).Effect() == cedar.Forbid {
				forbids = append(forbids, id)
			}
		}
		ids = append(forbids, failed...)
	}
	slices.Sort(ids)
	return ids
}

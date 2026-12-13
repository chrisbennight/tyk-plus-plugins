package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/driftreview"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
)

// The Policy pages let reviewers change everything in the active set that
// drift review does not: rules, activation checks, proxies, and the facts,
// tags and arguments of tools. Each change is previewed, then published as a
// new set with policy.Edit, which logs the reviewer and the reason. Approved
// tool definitions, approved instructions and rejections change only through
// drift review, so no editor here can add or change them; the tool editor
// can only withdraw an approved definition. The editors work on the active
// set's files without compiling it first, so they also fix a set that a
// newer build no longer accepts.

// policyState is the active set as the Policy pages read it. The set is not
// required to compile, so a set a newer build refuses can still be fixed.
type policyState struct {
	set, promoted, label string
	files                map[string][]byte
	// problem says why the active set does not compile, or is nil.
	problem error
}

func (s *server) readPolicy() (*policyState, error) {
	pointer, err := policy.ReadPointer(s.cfg.store)
	if err != nil {
		return nil, fmt.Errorf("the policy store's active pointer cannot be read: %w", err)
	}
	manifest, files, err := policy.ReadFiles(s.cfg.store, pointer.Set)
	if err != nil {
		return nil, fmt.Errorf("the active policy set cannot be read: %w", err)
	}
	st := &policyState{set: pointer.Set, promoted: pointer.PromotedAt, label: manifest.Label, files: files}
	_, _, st.problem = s.sets.load(pointer.Set)
	return st, nil
}

// proxyEntry and toolEntry read approved_tools.json for display only;
// edits change the parsed file member by member, keeping what they do not
// edit exactly as it was.
type proxyEntry struct {
	Upstream string               `json:"upstream"`
	Tools    map[string]toolEntry `json:"tools"`
	Drift    *struct {
		ChangedTools        string `json:"changedTools"`
		ChangedInstructions string `json:"changedInstructions"`
	} `json:"drift"`
}

type toolEntry struct {
	Facts      map[string]jsontext.Value `json:"facts"`
	Tags       []string                  `json:"tags"`
	Arguments  map[string]string         `json:"arguments"`
	Definition jsontext.Value            `json:"definition"`
}

func readInventory(files map[string][]byte) (map[string]proxyEntry, error) {
	var inventory map[string]proxyEntry
	if err := jsonv2.Unmarshal(files["approved_tools.json"], &inventory); err != nil {
		return nil, fmt.Errorf("approved_tools.json cannot be read: %w", err)
	}
	return inventory, nil
}

// proxyRow is one proxy on the Policy page.
type proxyRow struct {
	Name, Shown, Upstream string
	Drift                 bool
	Tools                 int
}

func (s *server) policyPage(w http.ResponseWriter, r *http.Request, sess *session) {
	st, err := s.readPolicy()
	if err != nil {
		s.fail(w, sess, http.StatusServiceUnavailable, err.Error())
		return
	}
	data := map[string]any{"Set": st.set, "Label": st.label, "Promoted": st.promoted, "Done": policyMessage(r.URL.Query().Get("done"))}
	if st.problem != nil {
		data["Problem"] = driftreview.ShownName(st.problem.Error())
	}
	inventory, err := readInventory(st.files)
	if err != nil {
		data["InventoryProblem"] = driftreview.ShownName(err.Error())
	}
	var rows []proxyRow
	for _, name := range slices.Sorted(maps.Keys(inventory)) {
		p := inventory[name]
		rows = append(rows, proxyRow{Name: name, Shown: driftreview.ShownName(name), Upstream: driftreview.VisibleLine(p.Upstream), Drift: p.Drift != nil, Tools: len(p.Tools)})
	}
	data["Proxies"] = rows
	s.render(w, "policy", s.page(sess, "Policy", data))
}

func policyMessage(code string) string {
	return map[string]string{
		"published": "Published. Gateways enforce the new set within their refresh interval.",
		"stale":     "Nothing was changed: the active set moved on while you edited. Review the current set and make the change again.",
	}[code]
}

// policyFile shows one file of the active set in an editor.
func (s *server) policyFile(kind, file, title string) func(http.ResponseWriter, *http.Request, *session) {
	return func(w http.ResponseWriter, r *http.Request, sess *session) {
		st, err := s.readPolicy()
		if err != nil {
			s.fail(w, sess, http.StatusServiceUnavailable, err.Error())
			return
		}
		s.render(w, "policy-file", s.page(sess, title, map[string]any{"Kind": kind, "File": file, "Text": string(st.files[file]),
			"Base": st.set, "Promoted": st.promoted}))
	}
}

// toolForm is one tool's editable members on a proxy's Policy page.
type toolForm struct {
	Name, Shown, Facts, Tags, Arguments string
	Approved                            bool
}

func (s *server) policyProxy(w http.ResponseWriter, r *http.Request, sess *session) {
	st, err := s.readPolicy()
	if err != nil {
		s.fail(w, sess, http.StatusServiceUnavailable, err.Error())
		return
	}
	inventory, err := readInventory(st.files)
	if err != nil {
		s.fail(w, sess, http.StatusServiceUnavailable, driftreview.ShownName(err.Error())+" Fix the file itself with the break-glass command line.")
		return
	}
	proxy := r.URL.Query().Get("proxy")
	entry, ok := inventory[proxy]
	if !ok {
		s.fail(w, sess, http.StatusNotFound, "The active set has no such proxy.")
		return
	}
	var tools []toolForm
	for _, name := range slices.Sorted(maps.Keys(entry.Tools)) {
		t := entry.Tools[name]
		form := toolForm{Name: name, Shown: driftreview.ShownName(name), Facts: factsText(t.Facts), Tags: tagsText(t.Tags),
			Arguments: argumentsText(t.Arguments), Approved: canonical(t.Definition) != ""}
		tools = append(tools, form)
	}
	data := map[string]any{"Proxy": proxy, "ProxyShown": driftreview.ShownName(proxy), "Upstream": entry.Upstream, "Drift": entry.Drift != nil,
		"Tools": tools, "Base": st.set, "Promoted": st.promoted}
	if entry.Drift != nil {
		data["ChangedTools"], data["ChangedInstructions"] = entry.Drift.ChangedTools, entry.Drift.ChangedInstructions
	}
	s.render(w, "policy-proxy", s.page(sess, "Proxy "+driftreview.ShownName(proxy), data))
}

func (s *server) policyFix(w http.ResponseWriter, r *http.Request, sess *session) {
	st, err := s.readPolicy()
	if err != nil {
		s.fail(w, sess, http.StatusServiceUnavailable, err.Error())
		return
	}
	if st.problem == nil {
		s.fail(w, sess, http.StatusConflict, "The active set compiles, so it needs no fix. Change it with the editors on the Policy page.")
		return
	}
	tools, err := withPlaceholders(st.files["approved_tools.json"])
	if err != nil {
		s.fail(w, sess, http.StatusServiceUnavailable, driftreview.ShownName(err.Error())+" Fix it with the break-glass command line.")
		return
	}
	s.render(w, "policy-fix", s.page(sess, "Fix", map[string]any{"Problem": driftreview.ShownName(st.problem.Error()),
		"Rules": string(st.files["rules.cedar"]), "Tools": string(tools), "Checks": string(st.files["checks.json"]),
		"Base": st.set, "Promoted": st.promoted}))
}

// editFields are the form fields an edit is made of. The preview carries
// them unchanged to the publish form, which applies them again to the set
// active then.
var editFields = []string{"kind", "proxy", "tool", "new", "upstream", "drift", "changed_tools", "changed_instructions",
	"facts", "tags", "arguments", "withdraw", "rules", "checks", "tools_json"}

// edit is one change an editor asks for.
type edit struct{ form url.Values }

func (e edit) get(name string) string { return e.form.Get(name) }

// action names the edit in the decision log.
func (e edit) action() (string, error) {
	kind, isNew := e.get("kind"), e.get("new") == "1"
	switch kind {
	case "rules", "checks":
		return "edit-" + kind, nil
	case "proxy", "tool":
		if isNew {
			return "add-" + kind, nil
		}
		return "edit-" + kind, nil
	case "remove-proxy", "remove-tool", "fix":
		return kind, nil
	}
	return "", errors.New("unknown kind of edit")
}

// apply makes the edit in a set's files, laid out as format 2, and returns
// the decision to log. It changes only the members its kind edits.
func (e edit) apply(files map[string][]byte) (policy.LogEntry, error) {
	action, err := e.action()
	if err != nil {
		return policy.LogEntry{}, err
	}
	entry := policy.LogEntry{Action: action}
	switch e.get("kind") {
	case "rules":
		files["rules.cedar"] = text(e.get("rules"), "")
	case "checks":
		files["checks.json"] = text(e.get("checks"), "[]")
	case "fix":
		// Fix edits several files at once, for a set that a newer build
		// refuses in more than one place, so it is offered only while the
		// active set does not compile, and onlyFixes limits what it may
		// change.
		if _, err := policy.Compile(policy.InputsOf(policy.FormatVersion, files), ""); err == nil {
			return entry, errors.New("the active set compiles, so it needs no fix; change it with the editors")
		}
		tools, err := restoreDefinitions(files["approved_tools.json"], text(e.get("tools_json"), "{}"))
		if err != nil {
			return entry, err
		}
		// The fix's file passed through the editor's JSON encoding, which
		// writes strings with its own escapes; the active file is compared
		// after the same encoding, so a value left as it was never counts
		// as changed.
		active, err := mapDefinitions(files["approved_tools.json"], func(_, _ string, definition jsontext.Value) (jsontext.Value, error) {
			return definition, nil
		})
		if err != nil {
			return entry, err
		}
		if err := onlyFixes(active, tools); err != nil {
			return entry, err
		}
		files["rules.cedar"], files["approved_tools.json"], files["checks.json"] = text(e.get("rules"), ""), tools, text(e.get("checks"), "[]")
	default:
		entry.Proxy = e.get("proxy")
		if entry.Proxy == "" {
			return entry, errors.New("name the proxy")
		}
		var inventory map[string]map[string]jsontext.Value
		if err := jsonv2.Unmarshal(files["approved_tools.json"], &inventory); err != nil || inventory == nil {
			return entry, errors.New("approved_tools.json cannot be read, so it can only be fixed with the break-glass command line")
		}
		switch e.get("kind") {
		case "proxy":
			err = e.editProxy(inventory, files)
		case "remove-proxy":
			err = removeProxy(inventory, files, entry.Proxy)
		case "tool", "remove-tool":
			entry.Tool = e.get("tool")
			err = e.editTool(inventory)
		}
		if err != nil {
			return entry, err
		}
		if files["approved_tools.json"], err = indented(inventory); err != nil {
			return entry, err
		}
	}
	return entry, nil
}

func (e edit) editProxy(inventory map[string]map[string]jsontext.Value, files map[string][]byte) error {
	name, upstream := e.get("proxy"), strings.TrimSpace(e.get("upstream"))
	if upstream == "" {
		return errors.New("give the proxy's upstream URL")
	}
	proxy, exists := inventory[name]
	switch {
	case e.get("new") == "1" && exists:
		return errors.New("the active set already has a proxy with that name")
	case e.get("new") == "1":
		proxy = map[string]jsontext.Value{"tools": jsontext.Value("{}")}
		// Instructions left under this name were approved for another
		// upstream.
		if err := removeInstructions(files, name); err != nil {
			return err
		}
	case !exists:
		return errors.New("the active set has no such proxy")
	}
	var err error
	upstreamChanged := false
	if exists {
		var previous string
		jsonv2.Unmarshal(proxy["upstream"], &previous)
		if previous != upstream {
			// Everything reviewed about the proxy's tools, and its approved
			// instructions, describes the previous upstream; a tool of the
			// same name on the new one is a different tool, reviewed afresh.
			proxy["tools"] = jsontext.Value("{}")
			if err := removeInstructions(files, name); err != nil {
				return err
			}
			upstreamChanged = true
		}
	}
	if proxy["upstream"], err = jsonv2.Marshal(upstream); err != nil {
		return err
	}
	if e.get("drift") != "1" {
		delete(proxy, "drift")
	} else {
		// Turning drift review on, or changing how it handles changes,
		// keeps the rejections reviewers made.
		settings := map[string]jsontext.Value{}
		if underDrift(proxy) {
			if err := jsonv2.Unmarshal(proxy["drift"], &settings); err != nil || settings == nil {
				return fmt.Errorf("the proxy's drift settings cannot be read: %v", err)
			}
		}
		if upstreamChanged {
			// Rejections, like approvals, were decisions about the previous
			// upstream's tools.
			delete(settings, "rejectedTools")
			delete(settings, "rejectedInstructions")
		}
		for key, field := range map[string]string{"changedTools": "changed_tools", "changedInstructions": "changed_instructions"} {
			if value := e.get(field); value == "" {
				delete(settings, key)
			} else if settings[key], err = jsonv2.Marshal(value); err != nil {
				return err
			}
		}
		if proxy["drift"], err = jsonv2.Marshal(settings, jsonv2.Deterministic(true)); err != nil {
			return err
		}
	}
	inventory[name] = proxy
	return nil
}

// underDrift reports whether drift review applies to a proxy: a drift
// member that is null leaves it off, as the gateway reads it.
func underDrift(proxy map[string]jsontext.Value) bool {
	raw, ok := proxy["drift"]
	return ok && string(bytes.TrimSpace(raw)) != "null"
}

func removeProxy(inventory map[string]map[string]jsontext.Value, files map[string][]byte, name string) error {
	if _, ok := inventory[name]; !ok {
		return errors.New("the active set has no such proxy")
	}
	delete(inventory, name)
	// Instructions approved for a proxy that no longer exists would apply
	// to a new proxy given the same name, so they go with it.
	return removeInstructions(files, name)
}

func removeInstructions(files map[string][]byte, name string) error {
	var instructions map[string]jsontext.Value
	if err := jsonv2.Unmarshal(files["approved_instructions.json"], &instructions); err != nil {
		return fmt.Errorf("approved_instructions.json cannot be read: %w", err)
	}
	if _, ok := instructions[name]; ok {
		delete(instructions, name)
		var err error
		if files["approved_instructions.json"], err = indented(instructions); err != nil {
			return err
		}
	}
	return nil
}

func (e edit) editTool(inventory map[string]map[string]jsontext.Value) error {
	proxyName, name := e.get("proxy"), e.get("tool")
	proxy, ok := inventory[proxyName]
	if !ok {
		return errors.New("the active set has no such proxy")
	}
	if name == "" {
		return errors.New("name the tool")
	}
	var tools map[string]map[string]jsontext.Value
	if err := jsonv2.Unmarshal(proxy["tools"], &tools); err != nil || tools == nil {
		return errors.New("the proxy's tools cannot be read, so they can only be fixed with the break-glass command line")
	}
	drift := underDrift(proxy)
	tool, exists := tools[name]
	switch {
	case e.get("kind") == "remove-tool" && !exists:
		return errors.New("the proxy has no such tool")
	case e.get("kind") == "remove-tool" && drift && canonical(tool["definition"]) != "":
		// Under drift review, an entry goes only once its approval is
		// withdrawn, so removing it never takes away a reviewed decision
		// unseen.
		return errors.New("on a proxy under drift review, withdraw the tool's approved definition before removing it")
	case e.get("kind") == "remove-tool":
		delete(tools, name)
	case e.get("new") == "1" && drift:
		// Under drift review a tool is listed once its definition is
		// approved, which adds its entry.
		return errors.New("on a proxy under drift review, a tool is added by approving its definition in the review queue")
	case e.get("new") == "1" && exists:
		return errors.New("the proxy already has a tool with that name")
	case e.get("new") == "1":
		tool = map[string]jsontext.Value{}
	case !exists:
		return errors.New("the proxy has no such tool")
	}
	if e.get("kind") == "tool" {
		if e.get("withdraw") == "1" && !drift {
			// Without drift review, calls do not need an approved
			// definition, and rules that read its annotations would stop
			// matching, which can allow more.
			return errors.New("withdrawing a definition stops calls only under drift review; on this proxy, remove the tool instead")
		}
		// The entry keeps only what the gateway reads, so editing a tool
		// also drops a setting a newer build refuses, such as the removed
		// undeclaredArguments.
		for key := range tool {
			if key != "definition" {
				delete(tool, key)
			}
		}
		if e.get("withdraw") == "1" {
			// Withdrawing an approval only narrows what is allowed; adding
			// one is left to drift review.
			delete(tool, "definition")
		}
		if err := setToolMembers(tool, e.get("facts"), e.get("tags"), e.get("arguments")); err != nil {
			return err
		}
		tools[name] = tool
	}
	encoded, err := jsonv2.Marshal(tools, jsonv2.Deterministic(true))
	if err != nil {
		return err
	}
	proxy["tools"] = encoded
	return nil
}

// setToolMembers sets a tool's facts, tags and arguments from their editor
// text, each written as JSON so every value, spaces and line breaks
// included, round-trips exactly, and removes those left empty.
func setToolMembers(tool map[string]jsontext.Value, facts, tags, arguments string) error {
	set := func(key, text, example string, value any) error {
		if strings.TrimSpace(text) == "" {
			delete(tool, key)
			return nil
		}
		if err := jsonv2.Unmarshal([]byte(text), value); err != nil {
			return fmt.Errorf("write %s as JSON, such as %s: %v", key, example, err)
		}
		encoded, err := jsonv2.Marshal(value, jsonv2.Deterministic(true))
		if err != nil {
			return err
		}
		tool[key] = encoded
		return nil
	}
	var factValues map[string]jsontext.Value
	var tagList []string
	var argTypes map[string]string
	if err := set("facts", facts, `{"readOnly": true}`, &factValues); err != nil {
		return err
	}
	if err := set("tags", tags, `["billing", "read"]`, &tagList); err != nil {
		return err
	}
	return set("arguments", arguments, `{"count": "long"}`, &argTypes)
}

// factsText, tagsText and argumentsText write a tool's members as the
// editor shows them: as JSON, or nothing when empty.
func factsText(facts map[string]jsontext.Value) string { return jsonText(facts, len(facts)) }

func tagsText(tags []string) string { return jsonText(tags, len(tags)) }

func argumentsText(arguments map[string]string) string { return jsonText(arguments, len(arguments)) }

func jsonText(v any, n int) string {
	if n == 0 {
		return ""
	}
	data, _ := jsonv2.Marshal(v, jsonv2.Deterministic(true), jsontext.WithIndent("  "))
	return string(data)
}

// withdrawals lists, as decisions to log, each approved definition an edit
// removed, whether by withdrawing it, removing its tool or proxy, changing
// the proxy's upstream or a fix, with the fingerprint withdrawn, as Revoke
// logs it, so History shows every approval an edit took away.
func withdrawals(before, after []byte) []policy.LogEntry {
	approved := func(data []byte) map[[2]string]jsontext.Value {
		out := map[[2]string]jsontext.Value{}
		var inventory map[string]struct {
			Tools map[string]struct {
				Definition jsontext.Value `json:"definition"`
			} `json:"tools"`
		}
		jsonv2.Unmarshal(data, &inventory)
		for proxy, p := range inventory {
			for tool, t := range p.Tools {
				if canonical(t.Definition) != "" {
					out[[2]string{proxy, tool}] = t.Definition
				}
			}
		}
		return out
	}
	old, kept := approved(before), approved(after)
	var entries []policy.LogEntry
	for _, key := range slices.SortedFunc(maps.Keys(old), func(a, b [2]string) int {
		return strings.Compare(a[0]+"\x00"+a[1], b[0]+"\x00"+b[1])
	}) {
		if _, ok := kept[key]; ok {
			continue
		}
		fingerprint, err := policy.DefinitionFingerprint(old[key])
		if err != nil {
			fingerprint = "unreadable"
		}
		entries = append(entries, policy.LogEntry{Action: "withdraw-definition", Proxy: key[0], Tool: key[1], Fingerprint: fingerprint})
	}
	return entries
}

// placeholderPrefix starts the text Fix shows in place of an approved
// definition. The definition itself is never sent to the browser and back:
// that keeps the form small, and a fix can only keep a definition, by
// leaving its placeholder, or remove it.
const placeholderPrefix = "approved definition sha256:"

func placeholder(definition jsontext.Value) string {
	sum := sha256.Sum256([]byte(canonical(definition)))
	return placeholderPrefix + hex.EncodeToString(sum[:])
}

// withPlaceholders writes approved_tools.json with each approved definition
// replaced by its placeholder.
func withPlaceholders(data []byte) ([]byte, error) {
	return mapDefinitions(data, func(proxy, tool string, definition jsontext.Value) (jsontext.Value, error) {
		return jsonv2.Marshal(placeholder(definition))
	})
}

// restoreDefinitions turns the placeholders in a fix back into the active
// set's definitions. Anything else written as a definition is refused.
func restoreDefinitions(active, fixed []byte) ([]byte, error) {
	var inventory map[string]struct {
		Tools map[string]struct {
			Definition jsontext.Value `json:"definition"`
		} `json:"tools"`
	}
	if err := jsonv2.Unmarshal(active, &inventory); err != nil {
		return nil, errors.New("the active approved_tools.json cannot be read, so it can only be fixed with the break-glass command line")
	}
	return mapDefinitions(fixed, func(proxy, tool string, definition jsontext.Value) (jsontext.Value, error) {
		var text string
		original := inventory[proxy].Tools[tool].Definition
		if jsonv2.Unmarshal(definition, &text) != nil || canonical(original) == "" || text != placeholder(original) {
			return nil, fmt.Errorf("a fix cannot add or change the approved definition of %s on %s: leave its placeholder to keep it, or delete it; approve definitions in the review queue",
				driftreview.ShownName(tool), driftreview.ShownName(proxy))
		}
		return original, nil
	})
}

// mapDefinitions rewrites each tool's definition that is present and not
// null, and writes the inventory indented.
func mapDefinitions(data []byte, change func(proxy, tool string, definition jsontext.Value) (jsontext.Value, error)) ([]byte, error) {
	var inventory map[string]map[string]jsontext.Value
	if err := jsonv2.Unmarshal(data, &inventory); err != nil || inventory == nil {
		return nil, fmt.Errorf("approved_tools.json cannot be read: %v", err)
	}
	for proxy, entry := range inventory {
		var tools map[string]map[string]jsontext.Value
		if err := jsonv2.Unmarshal(entry["tools"], &tools); err != nil {
			return nil, fmt.Errorf("the tools of %s cannot be read: %v", driftreview.ShownName(proxy), err)
		}
		for tool, t := range tools {
			if canonical(t["definition"]) == "" {
				continue
			}
			changed, err := change(proxy, tool, t["definition"])
			if err != nil {
				return nil, err
			}
			t["definition"] = changed
		}
		encoded, err := jsonv2.Marshal(tools, jsonv2.Deterministic(true))
		if err != nil {
			return nil, err
		}
		entry["tools"] = encoded
	}
	return indented(inventory)
}

// onlyFixes refuses a fix that changes what drift review or the proxy
// editor decides: proxies, their upstreams and drift settings, and approved
// definitions. A fix may remove a tool, or, under drift review, its
// approved definition; it may change anything else in a tool entry.
// Values are compared as written, ignoring only whitespace, so a definition
// differing in a member its fingerprint leaves out, such as _meta, or only in
// how a number is spelled, which the gateway fingerprints apart, counts as
// changed.
func onlyFixes(before, after []byte) error {
	var old, fixed map[string]map[string]jsontext.Value
	if err := jsonv2.Unmarshal(before, &old); err != nil {
		return errors.New("the active approved_tools.json cannot be read, so it can only be fixed with the break-glass command line")
	}
	if err := jsonv2.Unmarshal(after, &fixed); err != nil || fixed == nil {
		return fmt.Errorf("approved_tools.json cannot be read: %v", err)
	}
	if len(old) != len(fixed) {
		return errors.New("a fix cannot add or remove proxies; use the proxy editor once the set compiles")
	}
	for name, proxy := range fixed {
		before, ok := old[name]
		if !ok {
			return errors.New("a fix cannot add or remove proxies; use the proxy editor once the set compiles")
		}
		shown := driftreview.ShownName(name)
		for _, key := range []string{"upstream", "drift"} {
			if canonical(before[key]) != canonical(proxy[key]) {
				return fmt.Errorf("a fix cannot change the upstream or drift settings of %s", shown)
			}
		}
		var oldTools, tools map[string]map[string]jsontext.Value
		jsonv2.Unmarshal(before["tools"], &oldTools)
		if err := jsonv2.Unmarshal(proxy["tools"], &tools); err != nil {
			return fmt.Errorf("the tools of %s cannot be read: %v", shown, err)
		}
		for tool, entry := range tools {
			previous, ok := oldTools[tool]
			if !ok {
				return fmt.Errorf("a fix cannot add tool %s to %s", driftreview.ShownName(tool), shown)
			}
			was, is := canonical(previous["definition"]), canonical(entry["definition"])
			switch {
			case is != "" && is != was:
				return fmt.Errorf("a fix cannot add or change the approved definition of %s on %s; approve definitions in the review queue", driftreview.ShownName(tool), shown)
			case is == "" && was != "" && !underDrift(before):
				return fmt.Errorf("on %s, which is not under drift review, removing the definition of %s can allow more; remove the tool instead", shown, driftreview.ShownName(tool))
			}
		}
	}
	return nil
}

// canonical writes a JSON value without whitespace, keeping member order
// and the spelling of numbers and strings, or "" for none or null.
func canonical(v jsontext.Value) string {
	if len(bytes.TrimSpace(v)) == 0 || string(bytes.TrimSpace(v)) == "null" {
		return ""
	}
	c := v.Clone()
	if err := c.Compact(); err != nil {
		return string(v)
	}
	return string(c)
}

// text turns editor text into a file: browsers send line breaks as CRLF,
// and a file ends with a line break. Empty text becomes empty.
func text(value, empty string) []byte {
	value = strings.TrimSpace(strings.ReplaceAll(value, "\r\n", "\n"))
	if value == "" {
		value = empty
	}
	if value == "" {
		return nil
	}
	return []byte(value + "\n")
}

// maxIndented bounds indented output. Indentation grows with nesting depth,
// so a deeply nested definition can indent to many times its size; past the
// bound the value is written compact, which is still valid JSON.
const maxIndented = 8 << 20

// indented writes v as indented JSON ending with a line break, or compact
// when indenting it would pass maxIndented.
func indented(v any) ([]byte, error) {
	compact, err := jsonv2.Marshal(v, jsonv2.Deterministic(true))
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	dec := jsontext.NewDecoder(bytes.NewReader(compact))
	enc := jsontext.NewEncoder(&out, jsontext.WithIndent("  "))
	for {
		token, err := dec.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil || enc.WriteToken(token) != nil || out.Len() > maxIndented {
			return append(compact, '\n'), nil
		}
	}
	return out.Bytes(), nil
}

// field is a form field the preview carries to the publish form.
type field struct{ Name, Value string }

// fileDiff is one changed part of the set, as the preview shows it.
type fileDiff struct {
	Title string
	Rows  []diffRow
	// TooLarge marks a change too large to show line by line, which is
	// not published, since the reviewer could not see it.
	TooLarge bool
}

// policyPreview shows what an edit changes and whether the result would be
// accepted, before anything is published.
func (s *server) policyPreview(w http.ResponseWriter, r *http.Request, sess *session) {
	st, err := s.readPolicy()
	if err != nil {
		s.fail(w, sess, http.StatusServiceUnavailable, err.Error())
		return
	}
	// The edit was made on the page of one activation; the preview must
	// show it against that same activation.
	if st.set != r.PostFormValue("base") || st.promoted != r.PostFormValue("promoted") {
		http.Redirect(w, r, s.auth.link("/policy?done=stale"), http.StatusSeeOther)
		return
	}
	e := edit{form: r.PostForm}
	var fields []field
	for _, name := range editFields {
		if values, ok := r.PostForm[name]; ok {
			fields = append(fields, field{Name: name, Value: values[0]})
		}
	}
	data := map[string]any{"Fields": fields, "Base": st.set, "Promoted": st.promoted}
	data["Action"], _ = e.action()
	edited := maps.Clone(st.files)
	if _, err := e.apply(edited); err != nil {
		data["Refused"] = driftreview.ShownName(err.Error())
		s.render(w, "policy-preview", s.page(sess, "Preview", data))
		return
	}
	diffs := changes(st.files, edited)
	data["Diffs"] = diffs
	tooLarge := slices.ContainsFunc(diffs, func(d fileDiff) bool { return d.TooLarge })
	if len(diffs) == 0 {
		data["Refused"] = "This changes nothing in the active set."
	} else if tooLarge {
		data["Refused"] = "This change is too large to show, so it cannot be published from here. Make it in smaller edits."
	} else if _, err := policy.Compile(policy.InputsOf(policy.FormatVersion, edited), ""); err != nil {
		data["Refused"] = "The new set would be refused, so it cannot be published: " + driftreview.ShownName(err.Error())
	} else {
		var checks []jsontext.Value
		jsonv2.Unmarshal(edited["checks.json"], &checks)
		data["Checks"] = len(checks)
		expect := setFingerprint(edited)
		data["Expect"], data["Token"] = expect, s.previewToken(sess, st.set, st.promoted, expect)
		data["Warnings"] = droppedRejections(e, st.files)
	}
	s.render(w, "policy-preview", s.page(sess, "Preview", data))
}

// previewToken signs what a preview showed: the session, the activation it
// was made against, and the set it would publish. Publishing requires it,
// so no change is published that the dashboard did not preview.
func (s *server) previewToken(sess *session, base, promoted, expect string) string {
	mac := hmac.New(sha256.New, s.previewKey)
	for _, part := range []string{sess.csrf, base, promoted, expect} {
		mac.Write([]byte(part))
		mac.Write([]byte{0})
	}
	return hex.EncodeToString(mac.Sum(nil))
}

// droppedRejections warns when turning drift review off would drop the
// proxy's rejections, which live in its drift settings: if review is turned
// on again, those definitions return to the queue to be decided again.
func droppedRejections(e edit, files map[string][]byte) []string {
	if e.get("kind") != "proxy" || e.get("new") == "1" || e.get("drift") == "1" {
		return nil
	}
	var inventory map[string]struct {
		Drift *struct {
			RejectedTools        map[string][]string `json:"rejectedTools"`
			RejectedInstructions []string            `json:"rejectedInstructions"`
		} `json:"drift"`
	}
	jsonv2.Unmarshal(files["approved_tools.json"], &inventory)
	d := inventory[e.get("proxy")].Drift
	if d == nil {
		return nil
	}
	n := len(d.RejectedInstructions)
	for _, fps := range d.RejectedTools {
		n += len(fps)
	}
	if n == 0 {
		return nil
	}
	return []string{fmt.Sprintf("Turning drift review off drops this proxy's %d rejected definition(s) and instructions. They allowed nothing; if drift review is turned on again, those definitions are no longer marked rejected and are queued for review again when a gateway next sees them (a gateway that already saw one queues it again only after it restarts).", n)}
}

// maxReason bounds a change's reason, which becomes part of the set's
// label in gateways' status and logs.
const maxReason = 200

// policyPublish makes the edit the preview showed against the set active
// now, provided it is still the set the preview was made from.
func (s *server) policyPublish(w http.ResponseWriter, r *http.Request, sess *session) {
	e := edit{form: r.PostForm}
	action, err := e.action()
	if err != nil {
		s.fail(w, sess, http.StatusBadRequest, err.Error())
		return
	}
	reason := strings.Join(strings.Fields(r.PostFormValue("reason")), " ")
	if reason == "" || len([]rune(reason)) > maxReason {
		s.fail(w, sess, http.StatusBadRequest, fmt.Sprintf("Give a reason for the change, of at most %d characters. It is recorded with it.", maxReason))
		return
	}
	if !s.sameActivation(r) {
		http.Redirect(w, r, s.auth.link("/policy?done=stale"), http.StatusSeeOther)
		return
	}
	base, expect := r.PostFormValue("base"), r.PostFormValue("expect")
	// Only a set this dashboard previewed, in this session, against this
	// activation, is published.
	if !hmac.Equal([]byte(r.PostFormValue("token")), []byte(s.previewToken(sess, base, r.PostFormValue("promoted"), expect))) {
		s.fail(w, sess, http.StatusBadRequest, "This change was not previewed in this session. Preview it again, then publish.")
		return
	}
	// The label travels into gateways' status and logs, so it names the
	// change and its reason; the decision log records who made it.
	label := fmt.Sprintf("dashboard %s: %s", action, reason)
	promoted := r.PostFormValue("promoted")
	set, err := policy.Edit(s.cfg.store, label, sess.actor, s.now, func(active policy.Pointer, files map[string][]byte) ([]policy.LogEntry, error) {
		if active.Set != base || active.PromotedAt != promoted {
			return nil, driftreview.ErrStale
		}
		before := files["approved_tools.json"]
		entry, err := e.apply(files)
		// Only the set the preview showed is published.
		if err == nil && setFingerprint(files) != expect {
			err = driftreview.ErrStale
		}
		return append([]policy.LogEntry{entry}, withdrawals(before, files["approved_tools.json"])...), err
	})
	switch {
	case errors.Is(err, driftreview.ErrStale):
		http.Redirect(w, r, s.auth.link("/policy?done=stale"), http.StatusSeeOther)
		return
	case err != nil:
		slog.Error("A policy edit failed", "action", action, "proxy", e.get("proxy"), "tool", e.get("tool"),
			"issuer", sess.actor.Issuer, "subject", sess.actor.Subject, "error", err)
		s.fail(w, sess, http.StatusBadRequest, "The change failed: "+driftreview.ShownName(err.Error()))
		return
	}
	slog.Info("Policy edited", "action", action, "proxy", e.get("proxy"), "tool", e.get("tool"), "set", set,
		"issuer", sess.actor.Issuer, "subject", sess.actor.Subject)
	http.Redirect(w, r, s.auth.link("/policy?done=published"), http.StatusSeeOther)
}

// setFingerprint names the set a policy store would store these files as.
func setFingerprint(files map[string][]byte) string {
	hashes := map[string]string{}
	for _, name := range policy.Files {
		sum := sha256.Sum256(files[name])
		hashes[name] = hex.EncodeToString(sum[:])
	}
	return policy.Fingerprint(policy.FormatVersion, hashes)
}

// changes lists what differs between two sets' files: the rules and checks
// as text, and approved_tools.json proxy by proxy and tool by tool, so a
// small edit to a large inventory shows as a small diff.
func changes(before, after map[string][]byte) []fileDiff {
	var diffs []fileDiff
	for _, name := range policy.Files {
		if bytes.Equal(before[name], after[name]) {
			continue
		}
		if name == "approved_tools.json" {
			if d, ok := inventoryChanges(before[name], after[name]); ok {
				diffs = append(diffs, d...)
				continue
			}
		}
		diffs = append(diffs, textChange(name, string(before[name]), string(after[name])))
	}
	return diffs
}

// maxChangedLines bounds the lines a preview may show as removed or
// added. The comparison finds the fewest changed lines (Myers' algorithm),
// so its cost grows with the changes, not with the file's length or the
// distance between them; a change with more is too large to show, and is
// not published.
const maxChangedLines = 1000

// maxComparedBytes bounds the text of the lines a preview shows.
const maxComparedBytes = 1 << 20

// lineEdit is one step of a line diff: a kept line ('='), a removed line ('-')
// from old, or an added line ('+') from new.
type lineEdit struct {
	op   byte
	line string
}

// editScript finds the fewest lines to remove from old and add from new
// that turn one into the other, or reports false if more than maxD are
// needed. Memory grows with the square of the changes, not the lengths.
func editScript(old, new []string, maxD int) ([]lineEdit, bool) {
	n, m := len(old), len(new)
	limit := min(n+m, maxD)
	offset := limit + 1
	v := make([]int, 2*limit+3)
	var trace [][]int
	for d := 0; d <= limit; d++ {
		// The furthest point on each diagonal after d-1 steps, which the
		// walk back from the end needs.
		snapshot := make([]int, 2*d+1)
		copy(snapshot, v[offset-d:offset+d+1])
		trace = append(trace, snapshot)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[k-1+offset] < v[k+1+offset]) {
				x = v[k+1+offset]
			} else {
				x = v[k-1+offset] + 1
			}
			y := x - k
			for x < n && y < m && old[x] == new[y] {
				x, y = x+1, y+1
			}
			v[k+offset] = x
			if x >= n && y >= m {
				return walkBack(trace, old, new), true
			}
		}
	}
	return nil, false
}

// walkBack turns the trace of editScript into the edits, in order.
func walkBack(trace [][]int, old, new []string) []lineEdit {
	x, y := len(old), len(new)
	var edits []lineEdit
	for d := len(trace) - 1; d > 0; d-- {
		at := func(k int) int { return trace[d][k+d] }
		k := x - y
		previous := k - 1
		if k == -d || (k != d && at(k-1) < at(k+1)) {
			previous = k + 1
		}
		px := at(previous)
		py := px - previous
		for x > px && y > py {
			x, y = x-1, y-1
			edits = append(edits, lineEdit{'=', old[x]})
		}
		if x == px {
			y--
			edits = append(edits, lineEdit{'+', new[y]})
		} else {
			x--
			edits = append(edits, lineEdit{'-', old[x]})
		}
	}
	for x > 0 && y > 0 {
		x, y = x-1, y-1
		edits = append(edits, lineEdit{'=', old[x]})
	}
	slices.Reverse(edits)
	return edits
}

func textChange(title, before, after string) fileDiff {
	shown := driftreview.ShownName(title)
	tooLarge := func(why string) fileDiff {
		return fileDiff{Title: shown, TooLarge: true, Rows: []diffRow{{Op: "h", Parts: []diffPart{{Text: "Too large to show: " + why + ". Make the change in smaller edits."}}}}}
	}
	old := strings.Split(strings.TrimSuffix(before, "\n"), "\n")
	new := strings.Split(strings.TrimSuffix(after, "\n"), "\n")
	edits, ok := editScript(old, new, maxChangedLines)
	if !ok {
		return tooLarge(fmt.Sprintf("more than %d lines change", maxChangedLines))
	}
	// Keep the changed lines and diffContext kept lines around each run of
	// them, marking what is left out.
	keep := make([]bool, len(edits))
	for i, e := range edits {
		if e.op != '=' {
			for j := max(0, i-diffContext); j <= min(len(edits)-1, i+diffContext); j++ {
				keep[j] = true
			}
		}
	}
	var lines []driftreview.DiffLine
	shownBytes, skipped := 0, 0
	for i, e := range edits {
		if !keep[i] {
			skipped++
			continue
		}
		if skipped > 0 {
			lines = append(lines, driftreview.DiffLine{Op: 'h', Text: fmt.Sprintf("… %d unchanged lines", skipped)})
			skipped = 0
		}
		shownBytes += len(e.line)
		if shownBytes > maxComparedBytes {
			return tooLarge(fmt.Sprintf("the changed lines hold more than %d bytes", maxComparedBytes))
		}
		op := e.op
		if op == '=' {
			op = ' '
		}
		lines = append(lines, driftreview.DiffLine{Op: op, Text: driftreview.VisibleLine(e.line)})
	}
	if skipped > 0 {
		lines = append(lines, driftreview.DiffLine{Op: 'h', Text: fmt.Sprintf("… %d unchanged lines", skipped)})
	}
	return fileDiff{Title: shown, Rows: highlight(lines)}
}

func inventoryChanges(before, after []byte) ([]fileDiff, bool) {
	var old, new map[string]map[string]jsontext.Value
	if jsonv2.Unmarshal(before, &old) != nil || jsonv2.Unmarshal(after, &new) != nil {
		return nil, false
	}
	var diffs []fileDiff
	for _, proxy := range slices.Sorted(maps.Keys(union(old, new))) {
		settings := func(p map[string]jsontext.Value) string {
			if p == nil {
				return ""
			}
			rest := maps.Clone(p)
			delete(rest, "tools")
			return indentedText(rest)
		}
		shown := driftreview.ShownName(proxy)
		if a, b := settings(old[proxy]), settings(new[proxy]); a != b {
			diffs = append(diffs, textChange("proxy "+shown, a, b))
		}
		var oldTools, newTools map[string]jsontext.Value
		jsonv2.Unmarshal(old[proxy]["tools"], &oldTools)
		jsonv2.Unmarshal(new[proxy]["tools"], &newTools)
		for _, tool := range slices.Sorted(maps.Keys(union(oldTools, newTools))) {
			// Only a tool that changed is formatted, so a small edit never
			// formats every definition in the inventory.
			if canonical(oldTools[tool]) == canonical(newTools[tool]) {
				continue
			}
			diffs = append(diffs, textChange("proxy "+shown+", tool "+driftreview.ShownName(tool),
				indentedText(shownTool(oldTools[tool])), indentedText(shownTool(newTools[tool]))))
		}
	}
	return diffs, true
}

func union[V any](a, b map[string]V) map[string]bool {
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	return keys
}

// shownTool writes a tool entry for the preview with its approved
// definition as the placeholder Fix shows: the editors only ever keep or
// remove a definition, so its text adds nothing to the preview but size.
func shownTool(raw jsontext.Value) jsontext.Value {
	var tool map[string]jsontext.Value
	if len(raw) == 0 || jsonv2.Unmarshal(raw, &tool) != nil || canonical(tool["definition"]) == "" {
		return raw
	}
	shown, err := jsonv2.Marshal(placeholder(tool["definition"]))
	if err != nil {
		return raw
	}
	tool["definition"] = shown
	encoded, err := jsonv2.Marshal(tool, jsonv2.Deterministic(true))
	if err != nil {
		return raw
	}
	return encoded
}

// indentedText writes a value as indented JSON, or "" for none.
func indentedText(v any) string {
	if raw, ok := v.(jsontext.Value); ok && len(raw) == 0 {
		return ""
	}
	data, err := indented(v)
	if err != nil {
		return ""
	}
	return string(data)
}

// diffContext is how many unchanged lines are shown around each change.
const diffContext = 3

// aroundChanges keeps the rows within diffContext of a change, marking the
// lines left out.
func aroundChanges(rows []diffRow) []diffRow {
	keep := make([]bool, len(rows))
	for i, row := range rows {
		if row.Op == "-" || row.Op == "+" {
			for j := max(0, i-diffContext); j <= min(len(rows)-1, i+diffContext); j++ {
				keep[j] = true
			}
		}
	}
	var out []diffRow
	for i, row := range rows {
		if keep[i] {
			out = append(out, row)
		} else if i == 0 || keep[i-1] {
			out = append(out, diffRow{Op: "h", Parts: []diffPart{{Text: "…"}}})
		}
	}
	return out
}

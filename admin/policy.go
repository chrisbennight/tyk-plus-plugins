package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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
// drift review, so no editor here can change them, except repair, which is
// offered only when the active set no longer compiles.

// policyState is the active set as the Policy pages read it. The set is not
// required to compile, so a set a newer build refuses can still be repaired.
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
		s.fail(w, sess, http.StatusServiceUnavailable, driftreview.ShownName(err.Error())+" Repair the set on the Policy page.")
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
		form := toolForm{Name: name, Shown: driftreview.ShownName(name), Tags: strings.Join(t.Tags, "\n"), Approved: t.Definition != nil}
		if len(t.Facts) > 0 {
			facts, _ := jsonv2.Marshal(t.Facts, jsonv2.Deterministic(true), jsontext.WithIndent("  "))
			form.Facts = string(facts)
		}
		for _, arg := range slices.Sorted(maps.Keys(t.Arguments)) {
			form.Arguments += arg + " " + t.Arguments[arg] + "\n"
		}
		tools = append(tools, form)
	}
	data := map[string]any{"Proxy": proxy, "ProxyShown": driftreview.ShownName(proxy), "Upstream": entry.Upstream, "Drift": entry.Drift != nil,
		"Tools": tools, "Base": st.set, "Promoted": st.promoted}
	if entry.Drift != nil {
		data["ChangedTools"], data["ChangedInstructions"] = entry.Drift.ChangedTools, entry.Drift.ChangedInstructions
	}
	s.render(w, "policy-proxy", s.page(sess, "Proxy "+driftreview.ShownName(proxy), data))
}

func (s *server) policyRepair(w http.ResponseWriter, r *http.Request, sess *session) {
	st, err := s.readPolicy()
	if err != nil {
		s.fail(w, sess, http.StatusServiceUnavailable, err.Error())
		return
	}
	if st.problem == nil {
		s.fail(w, sess, http.StatusConflict, "The active set compiles, so it needs no repair. Change it with the editors on the Policy page.")
		return
	}
	s.render(w, "policy-repair", s.page(sess, "Repair", map[string]any{"Problem": driftreview.ShownName(st.problem.Error()),
		"Rules": string(st.files["rules.cedar"]), "Tools": string(st.files["approved_tools.json"]),
		"Instructions": string(st.files["approved_instructions.json"]), "Checks": string(st.files["checks.json"]),
		"Base": st.set, "Promoted": st.promoted}))
}

// editFields are the form fields an edit is made of. The preview carries
// them unchanged to the publish form, which applies them again to the set
// active then.
var editFields = []string{"kind", "proxy", "tool", "new", "upstream", "drift", "changed_tools", "changed_instructions",
	"facts", "tags", "arguments", "rules", "checks", "tools_json", "instructions_json"}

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
	case "remove-proxy", "remove-tool", "repair":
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
	case "repair":
		// Repair replaces the files outright, so it is refused unless the
		// set it replaces fails to compile; otherwise it could change
		// approved definitions without drift review.
		if _, err := policy.Compile(policy.InputsOf(policy.FormatVersion, files), ""); err == nil {
			return entry, errors.New("the active set compiles, so it needs no repair; change it with the editors")
		}
		repaired := map[string][]byte{"rules.cedar": text(e.get("rules"), ""), "approved_tools.json": text(e.get("tools_json"), "{}"),
			"approved_instructions.json": text(e.get("instructions_json"), "{}"), "checks.json": text(e.get("checks"), "[]")}
		if err := keepsApprovals(files, repaired); err != nil {
			return entry, err
		}
		maps.Copy(files, repaired)
	default:
		entry.Proxy = e.get("proxy")
		if entry.Proxy == "" {
			return entry, errors.New("name the proxy")
		}
		var inventory map[string]map[string]jsontext.Value
		if err := jsonv2.Unmarshal(files["approved_tools.json"], &inventory); err != nil || inventory == nil {
			return entry, errors.New("approved_tools.json cannot be read; repair the set first")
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
	case !exists:
		return errors.New("the active set has no such proxy")
	}
	var err error
	if exists {
		var previous string
		jsonv2.Unmarshal(proxy["upstream"], &previous)
		if previous != upstream {
			// Approved definitions and instructions were reviewed for the
			// previous upstream, so the new one's are reviewed afresh. Facts,
			// tags and arguments stay, ready for the new approvals.
			if err := withoutApprovals(proxy, files, name); err != nil {
				return err
			}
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

// withoutApprovals removes a proxy's approved tool definitions and
// instructions.
func withoutApprovals(proxy map[string]jsontext.Value, files map[string][]byte, name string) error {
	var tools map[string]map[string]jsontext.Value
	if err := jsonv2.Unmarshal(proxy["tools"], &tools); err != nil {
		return errors.New("the proxy's tools cannot be read; repair the set first")
	}
	for _, tool := range tools {
		delete(tool, "definition")
	}
	encoded, err := jsonv2.Marshal(tools, jsonv2.Deterministic(true))
	if err != nil {
		return err
	}
	proxy["tools"] = encoded
	return removeInstructions(files, name)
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
		return errors.New("the proxy's tools cannot be read; repair the set first")
	}
	drift := underDrift(proxy)
	tool, exists := tools[name]
	switch {
	case e.get("kind") == "remove-tool" && drift:
		// Removing the entry would also drop the tool's facts; revoking the
		// approval refuses its calls and keeps them.
		return errors.New("on a proxy under drift review, withdraw a tool with Revoke on its Tools page")
	case e.get("kind") == "remove-tool" && !exists:
		return errors.New("the proxy has no such tool")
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
// text, removing those left empty, and leaves its other members, such as its
// approved definition, as they are.
func setToolMembers(tool map[string]jsontext.Value, facts, tags, arguments string) error {
	set := func(key string, value any, empty bool) error {
		if empty {
			delete(tool, key)
			return nil
		}
		encoded, err := jsonv2.Marshal(value, jsonv2.Deterministic(true))
		tool[key] = encoded
		return err
	}
	var factValues map[string]jsontext.Value
	if strings.TrimSpace(facts) != "" {
		if err := jsonv2.Unmarshal([]byte(facts), &factValues); err != nil || factValues == nil {
			return errors.New(`write facts as a JSON object, such as {"readOnly": true}`)
		}
	}
	if err := set("facts", factValues, len(factValues) == 0); err != nil {
		return err
	}
	// Rules match tags exactly, so a tag keeps its spaces; only blank
	// lines are skipped.
	var tagList []string
	for _, line := range strings.Split(tags, "\n") {
		if tag := strings.TrimSuffix(line, "\r"); strings.TrimSpace(tag) != "" && !slices.Contains(tagList, tag) {
			tagList = append(tagList, tag)
		}
	}
	if err := set("tags", tagList, len(tagList) == 0); err != nil {
		return err
	}
	argTypes := map[string]string{}
	// The type is the last word, so a name keeps any other character.
	for _, line := range strings.Split(arguments, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		i := strings.LastIndexAny(line, " \t")
		if i < 0 {
			return fmt.Errorf("write each argument as its name and type, such as \"count long\", not %q", line)
		}
		argTypes[strings.TrimSpace(line[:i])] = line[i+1:]
	}
	return set("arguments", argTypes, len(argTypes) == 0)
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

func indented(v any) ([]byte, error) {
	data, err := jsonv2.Marshal(v, jsonv2.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// field is a form field the preview carries to the publish form.
type field struct{ Name, Value string }

// fileDiff is one changed part of the set, as the preview shows it.
type fileDiff struct {
	Title string
	Rows  []diffRow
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
	if len(diffs) == 0 {
		data["Refused"] = "This changes nothing in the active set."
	} else if _, err := policy.Compile(policy.InputsOf(policy.FormatVersion, edited), ""); err != nil {
		data["Refused"] = "The new set would be refused, so it cannot be published: " + driftreview.ShownName(err.Error())
	} else {
		var checks []jsontext.Value
		jsonv2.Unmarshal(edited["checks.json"], &checks)
		data["Checks"] = len(checks)
		data["Expect"] = setFingerprint(edited)
	}
	s.render(w, "policy-preview", s.page(sess, "Preview", data))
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
	// The label travels into gateways' status and logs, so it names the
	// change and its reason; the decision log records who made it.
	label := fmt.Sprintf("dashboard %s: %s", action, reason)
	set, err := policy.Edit(s.cfg.store, label, sess.actor, s.now, func(set string, files map[string][]byte) ([]policy.LogEntry, error) {
		if set != base {
			return nil, driftreview.ErrStale
		}
		entry, err := e.apply(files)
		// Only the set the preview showed is published.
		if err == nil && setFingerprint(files) != expect {
			err = driftreview.ErrStale
		}
		return []policy.LogEntry{entry}, err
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

// keepsApprovals refuses a repair that adds or changes an approved tool
// definition or approved instructions. Those are approved only through
// drift review, where the reviewer sees what the upstream declared; a repair
// may only keep or remove them.
func keepsApprovals(before, after map[string][]byte) error {
	type approvals struct {
		tools        map[string]string
		instructions map[string]string
	}
	read := func(files map[string][]byte) (approvals, error) {
		a := approvals{tools: map[string]string{}}
		var inventory map[string]struct {
			Tools map[string]struct {
				Definition jsontext.Value `json:"definition"`
			} `json:"tools"`
		}
		if err := jsonv2.Unmarshal(files["approved_tools.json"], &inventory); err != nil {
			return a, fmt.Errorf("approved_tools.json cannot be read: %w", err)
		}
		for proxy, p := range inventory {
			for tool, t := range p.Tools {
				if len(t.Definition) == 0 || string(t.Definition) == "null" {
					continue
				}
				fp, err := policy.DefinitionFingerprint(t.Definition)
				if err != nil {
					fp = "unreadable:" + string(t.Definition)
				}
				a.tools[proxy+"\x00"+tool] = fp
			}
		}
		if err := jsonv2.Unmarshal(files["approved_instructions.json"], &a.instructions); err != nil {
			return a, fmt.Errorf("approved_instructions.json cannot be read: %w", err)
		}
		return a, nil
	}
	old, _ := read(before)
	repaired, err := read(after)
	if err != nil {
		return err
	}
	for key, fp := range repaired.tools {
		if old.tools[key] != fp {
			proxy, tool, _ := strings.Cut(key, "\x00")
			return fmt.Errorf("repair cannot add or change the approved definition of %s on %s; approve definitions in the review queue", driftreview.ShownName(tool), driftreview.ShownName(proxy))
		}
	}
	for proxy, text := range repaired.instructions {
		if previous, ok := old.instructions[proxy]; !ok || previous != text {
			return fmt.Errorf("repair cannot add or change the approved instructions of %s; approve instructions in the review queue", driftreview.ShownName(proxy))
		}
	}
	return nil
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

func textChange(title, before, after string) fileDiff {
	var b strings.Builder
	driftreview.LineDiff(&b, strings.TrimSuffix(before, "\n"), strings.TrimSuffix(after, "\n"))
	return fileDiff{Title: driftreview.ShownName(title), Rows: aroundChanges(highlight(driftreview.ParseDiff(b.String())))}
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
			a, b := indentedText(oldTools[tool]), indentedText(newTools[tool])
			if a != b {
				diffs = append(diffs, textChange("proxy "+shown+", tool "+driftreview.ShownName(tool), a, b))
			}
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

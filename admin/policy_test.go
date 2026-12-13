package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
	"github.com/go-json-experiment/json/jsontext"
)

// edit previews a change, then publishes it with the fields the preview
// carried, as a reviewer does. It returns the preview page and the publish
// response.
func (d *dashboard) edit(cookie *http.Cookie, csrf string, form url.Values, reason string) (string, *http.Response) {
	d.t.Helper()
	form.Set("csrf", csrf)
	form.Set("base", active(d.t, d.cfg.store))
	form.Del("promoted")
	preview := d.post("/policy/preview", cookie, form)
	page := body(d.t, preview)
	if preview.StatusCode != http.StatusOK {
		d.t.Fatalf("preview: %d %s", preview.StatusCode, page)
	}
	if reason == "" {
		return page, nil
	}
	// Publish with exactly the fields the preview's form carries, as a
	// browser does.
	published := url.Values{}
	for _, m := range hiddenField.FindAllStringSubmatch(page, -1) {
		published.Set(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
	}
	published.Set("reason", reason)
	return page, d.post("/policy/publish", cookie, published)
}

var hiddenField = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

// activeFiles reads the active set's files.
func activeFiles(t *testing.T, store string) map[string][]byte {
	t.Helper()
	_, files, err := policy.ReadFiles(store, active(t, store))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func lastEntry(t *testing.T, store string) policy.LogEntry {
	t.Helper()
	log, err := policy.ReadLog(store)
	if err != nil || len(log) == 0 {
		t.Fatalf("log %+v, %v", log, err)
	}
	return log[len(log)-1]
}

func TestAReviewerEditsTheRules(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	if page := body(t, d.get("/policy/rules", cookie)); !strings.Contains(page, "permit (principal, action, resource);") {
		t.Fatalf("rules page does not show the rules: %s", page)
	}
	// Browsers send textarea line breaks as CRLF.
	rules := "// Only reviewed tools.\r\nforbid (principal, action, resource);"
	page, res := d.edit(cookie, csrf, url.Values{"kind": {"rules"}, "rules": {rules}}, "lock everything down")
	if !strings.Contains(page, "forbid (principal, action, resource);") || !strings.Contains(page, "Publish") {
		t.Fatalf("preview does not show the change: %s", page)
	}
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "done=published") {
		t.Fatalf("publish: %d %s", res.StatusCode, body(t, res))
	}
	if got := string(activeFiles(t, d.cfg.store)["rules.cedar"]); got != "// Only reviewed tools.\nforbid (principal, action, resource);\n" {
		t.Fatalf("rules %q", got)
	}
	entry := lastEntry(t, d.cfg.store)
	if entry.Action != "edit-rules" || entry.Actor.Subject != "alice" || !strings.Contains(entry.Label, "lock everything down") {
		t.Fatalf("log entry %+v", entry)
	}
}

func TestASetThatWouldBeRefusedIsNotPublished(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	before := active(t, d.cfg.store)
	page, res := d.edit(cookie, csrf, url.Values{"kind": {"rules"}, "rules": {"permit (principal"}}, "broken")
	if !strings.Contains(page, "would be refused") || strings.Contains(page, `action="/extensions/admin/policy/publish"`) {
		t.Fatalf("preview offers to publish a refused set: %s", page)
	}
	if res.StatusCode != http.StatusBadRequest || active(t, d.cfg.store) != before {
		t.Fatalf("publish: %d, active %s", res.StatusCode, active(t, d.cfg.store))
	}
	// A check the new set fails refuses it too.
	checks := `[{"caller":{"issuer":"i","subject":"s"},"proxy":"governed","upstream":"` + upstream + `","tool":"change","expect":"policy_denied"}]`
	if page, _ := d.edit(cookie, csrf, url.Values{"kind": {"checks"}, "checks": {checks}}, ""); !strings.Contains(page, "activation check 0 expected policy_denied") {
		t.Fatalf("failing check not reported: %s", page)
	}
}

func TestAReviewerAddsAProxyUnderDriftReview(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	_, res := d.edit(cookie, csrf, url.Values{"kind": {"proxy"}, "new": {"1"}, "proxy": {"billing"}, "upstream": {"https://billing.example/mcp"}, "drift": {"1"}}, "new upstream")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("publish: %d %s", res.StatusCode, body(t, res))
	}
	snapshot, _, err := policy.LoadSet(d.cfg.store, active(t, d.cfg.store))
	if err != nil {
		t.Fatal(err)
	}
	if view, ok := snapshot.Drift("billing"); !ok || view.Upstream() != "https://billing.example/mcp" {
		t.Fatal("the new proxy is not under drift review")
	}
	// The queue for the new proxy works, so its tools can be approved.
	if res := d.get("/queue?proxy=billing", cookie); res.StatusCode != http.StatusOK {
		t.Fatalf("queue: %d", res.StatusCode)
	}
	// A second proxy of the same name is refused.
	if page, _ := d.edit(cookie, csrf, url.Values{"kind": {"proxy"}, "new": {"1"}, "proxy": {"billing"}, "upstream": {"https://other.example"}}, ""); !strings.Contains(page, "already has a proxy") {
		t.Fatalf("duplicate proxy not refused: %s", page)
	}
}

func TestDriftSettingsKeepRejections(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	fp := d.queue("change", changedChange)
	d.post("/decide", cookie, url.Values{"csrf": {csrf}, "proxy": {"governed"}, "tool": {"change"}, "fingerprint": {fp}, "base": {active(t, d.cfg.store)}, "action": {"reject"}})
	_, res := d.edit(cookie, csrf, url.Values{"kind": {"proxy"}, "proxy": {"governed"}, "upstream": {upstream}, "drift": {"1"}, "changed_tools": {"serve-approved"}}, "show approved definitions")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("publish: %d %s", res.StatusCode, body(t, res))
	}
	snapshot, _, _ := policy.LoadSet(d.cfg.store, active(t, d.cfg.store))
	view, _ := snapshot.Drift("governed")
	if !view.Rejected("change", fp) {
		t.Fatal("changing drift settings dropped a rejection")
	}
}

func TestToolFactsChangeWithoutTouchingTheApprovedDefinition(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	before := approvedFingerprint(t, d.cfg.store, "change")
	_, res := d.edit(cookie, csrf, url.Values{"kind": {"tool"}, "proxy": {"governed"}, "tool": {"change"},
		"facts": {`{"readOnly": false}`}, "tags": {"[\"billing\",\r\n \"writes\"]"}, "arguments": {"{\"count\": \"long\", \"customer:id\": \"string\"}"}}, "describe change")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("publish: %d %s", res.StatusCode, body(t, res))
	}
	if approvedFingerprint(t, d.cfg.store, "change") != before {
		t.Fatal("editing facts changed the approved definition")
	}
	var inventory map[string]proxyEntry
	json.Unmarshal(activeFiles(t, d.cfg.store)["approved_tools.json"], &inventory)
	tool := inventory["governed"].Tools["change"]
	if string(tool.Facts["readOnly"]) != "false" || strings.Join(tool.Tags, ",") != "billing,writes" || tool.Arguments["count"] != "long" || tool.Arguments["customer:id"] != "string" {
		t.Fatalf("tool %+v", tool)
	}
	if entry := lastEntry(t, d.cfg.store); entry.Action != "edit-tool" || entry.Proxy != "governed" || entry.Tool != "change" {
		t.Fatalf("log entry %+v", entry)
	}
	// The page shows them for the next edit.
	page := html.UnescapeString(body(t, d.get("/policy/proxy?proxy=governed", cookie)))
	if !strings.Contains(page, `"readOnly": false`) || !strings.Contains(page, `"count": "long"`) {
		t.Fatalf("proxy page: %s", page)
	}
}

func TestDriftReviewAloneAddsAndRemovesTools(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	// An entry without a definition on a proxy without drift review would
	// be callable; under drift review only approval adds one.
	if page, _ := d.edit(cookie, csrf, url.Values{"kind": {"tool"}, "new": {"1"}, "proxy": {"governed"}, "tool": {"delete"}}, ""); !strings.Contains(page, "added by approving its definition") {
		t.Fatalf("new tool on a drift proxy not refused: %s", page)
	}
	if page, _ := d.edit(cookie, csrf, url.Values{"kind": {"remove-tool"}, "proxy": {"governed"}, "tool": {"change"}}, ""); !strings.Contains(page, "withdraw the tool") {
		t.Fatalf("tool removal on a drift proxy not refused: %s", page)
	}
	// Without drift review, the editors add and remove tools.
	d.edit(cookie, csrf, url.Values{"kind": {"proxy"}, "new": {"1"}, "proxy": {"open"}, "upstream": {"https://open.example"}}, "unreviewed upstream")
	if _, res := d.edit(cookie, csrf, url.Values{"kind": {"tool"}, "new": {"1"}, "proxy": {"open"}, "tool": {"lookup"}, "tags": {`["read"]`}}, "add lookup"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("add tool: %d %s", res.StatusCode, body(t, res))
	}
	if _, res := d.edit(cookie, csrf, url.Values{"kind": {"remove-tool"}, "proxy": {"open"}, "tool": {"lookup"}}, "drop lookup"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("remove tool: %d %s", res.StatusCode, body(t, res))
	}
	if _, res := d.edit(cookie, csrf, url.Values{"kind": {"remove-proxy"}, "proxy": {"open"}}, "drop open"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("remove proxy: %d %s", res.StatusCode, body(t, res))
	}
	var inventory map[string]proxyEntry
	json.Unmarshal(activeFiles(t, d.cfg.store)["approved_tools.json"], &inventory)
	if _, ok := inventory["open"]; ok || len(inventory) != 1 {
		t.Fatalf("inventory %+v", inventory)
	}
}

func TestEditsNeedAReviewerAndAReason(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(viewer)
	form := url.Values{"csrf": {csrf}, "base": {active(t, d.cfg.store)}, "kind": {"rules"}, "rules": {""}, "reason": {"x"}}
	for _, path := range []string{"/policy/preview", "/policy/publish"} {
		if res := d.post(path, cookie, form); res.StatusCode != http.StatusForbidden {
			t.Fatalf("viewer %s: %d", path, res.StatusCode)
		}
	}
	if page := body(t, d.get("/policy/rules", cookie)); !strings.Contains(page, "readonly") || strings.Contains(page, "Preview") {
		t.Fatalf("viewer rules page is editable: %s", page)
	}
	cookie, csrf = d.signIn(reviewer)
	form.Set("csrf", csrf)
	form.Set("reason", "  ")
	if res := d.post("/policy/publish", cookie, form); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("publish without a reason: %d", res.StatusCode)
	}
	form.Set("reason", strings.Repeat("x", maxReason+1))
	if res := d.post("/policy/publish", cookie, form); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("publish with a long reason: %d", res.StatusCode)
	}
}

func TestDiffsShowOnlyWhatChanged(t *testing.T) {
	before := map[string][]byte{"approved_tools.json": []byte(`{"a":{"upstream":"u","tools":{"x":{"tags":["one"]},"y":{}}},"b":{"upstream":"v","tools":{}}}`)}
	after := map[string][]byte{"approved_tools.json": []byte(`{"a":{"upstream":"u","tools":{"x":{"tags":["two"]},"y":{}}},"b":{"upstream":"v","tools":{}}}`)}
	diffs := changes(before, after)
	if len(diffs) != 1 || diffs[0].Title != "proxy a, tool x" {
		t.Fatalf("diffs %+v", diffs)
	}
	var lines []string
	for i := range 20 {
		lines = append(lines, "line "+string(rune('a'+i)))
	}
	old := strings.Join(lines, "\n")
	lines[10] = "changed"
	rows := textChange("rules.cedar", old, strings.Join(lines, "\n")).Rows
	if len(rows) != 2*diffContext+2+2 {
		t.Fatalf("%d rows: %+v", len(rows), rows)
	}
}

func TestChangingTheUpstreamStartsItsReviewAgain(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	fp := d.queueInstructions("Use with care.")
	d.post("/decide", cookie, url.Values{"csrf": {csrf}, "proxy": {"governed"}, "instructions": {"1"}, "fingerprint": {fp}, "base": {active(t, d.cfg.store)}, "action": {"approve"}})
	d.edit(cookie, csrf, url.Values{"kind": {"tool"}, "proxy": {"governed"}, "tool": {"change"}, "tags": {`["writes"]`}}, "tag change")
	_, res := d.edit(cookie, csrf, url.Values{"kind": {"proxy"}, "proxy": {"governed"}, "upstream": {"https://replacement.example/mcp"}, "drift": {"1"}}, "move upstream")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("publish: %d %s", res.StatusCode, body(t, res))
	}
	files := activeFiles(t, d.cfg.store)
	var inventory map[string]proxyEntry
	json.Unmarshal(files["approved_tools.json"], &inventory)
	if tools := inventory["governed"].Tools; len(tools) != 0 {
		t.Fatalf("after the move, tools %+v", tools)
	}
	if strings.Contains(string(files["approved_instructions.json"]), "Use with care.") {
		t.Fatalf("instructions kept: %s", files["approved_instructions.json"])
	}
}

func TestOnlyThePreviewedSetIsPublished(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	before := active(t, d.cfg.store)
	page, _ := d.edit(cookie, csrf, url.Values{"kind": {"rules"}, "rules": {"forbid (principal, action, resource);"}}, "")
	form := url.Values{}
	for _, m := range hiddenField.FindAllStringSubmatch(page, -1) {
		form.Set(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
	}
	form.Set("rules", "")
	form.Set("reason", "swapped")
	res := d.post("/policy/publish", cookie, form)
	if !strings.Contains(res.Header.Get("Location"), "done=stale") || active(t, d.cfg.store) != before {
		t.Fatalf("an edit that was not previewed: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestANullDriftMemberLeavesDriftReviewOff(t *testing.T) {
	inventory := map[string]map[string]jsontext.Value{"open": {"upstream": jsontext.Value(`"u"`), "tools": jsontext.Value(`{}`), "drift": jsontext.Value(`null`)}}
	e := edit{form: url.Values{"kind": {"tool"}, "new": {"1"}, "proxy": {"open"}, "tool": {"lookup"}}}
	if err := e.editTool(inventory); err != nil {
		t.Fatalf("adding a tool where drift is null: %v", err)
	}
}

// writeBrokenSet makes the active set an intact set this build refuses: a
// tool entry still holds the removed undeclaredArguments setting.
func writeBrokenSet(t *testing.T, store string) string {
	t.Helper()
	files := activeFiles(t, store)
	files["approved_tools.json"] = []byte(`{"governed":{"upstream":"` + upstream + `","drift":{},"tools":{"change":{"definition":` + approvedChange + `,"undeclaredArguments":"refuse"}}}}`)
	return writeActiveSet(t, store, files)
}

// writeActiveSet stores files as an intact set, whether or not it compiles,
// and makes it active.
func writeActiveSet(t *testing.T, store string, files map[string][]byte) string {
	t.Helper()
	set := setFingerprint(files)
	hashes := map[string]string{}
	for _, name := range policy.Files {
		sum := sha256.Sum256(files[name])
		hashes[name] = hex.EncodeToString(sum[:])
	}
	dir := filepath.Join(store, "sets", set)
	os.MkdirAll(dir, 0o755)
	for name, data := range files {
		os.WriteFile(filepath.Join(dir, name), data, 0o644)
	}
	manifest, _ := json.Marshal(policy.Manifest{Format: policy.FormatVersion, Files: hashes})
	os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o644)
	pointer, _ := json.Marshal(policy.Pointer{Set: set, PromotedAt: "2026-01-01T00:00:00Z"})
	os.WriteFile(filepath.Join(store, "active"), pointer, 0o644)
	return set
}

func TestTheEditorsFixASetThatNoLongerCompiles(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	broken := writeBrokenSet(t, d.cfg.store)
	if page := body(t, d.get("/", cookie)); !strings.Contains(page, "Policy page") {
		t.Fatalf("overview does not point to the Policy page: %s", page)
	}
	if page := body(t, d.get("/policy", cookie)); !strings.Contains(page, "undeclaredArguments") || !strings.Contains(page, "Fix it with the editors") {
		t.Fatalf("policy page does not explain the problem: %s", page)
	}
	// Saving the tool keeps its approved definition and drops the setting.
	_, res := d.edit(cookie, csrf, url.Values{"kind": {"tool"}, "proxy": {"governed"}, "tool": {"change"}}, "drop removed setting")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("publish: %d %s", res.StatusCode, body(t, res))
	}
	if _, _, err := policy.LoadSet(d.cfg.store, active(t, d.cfg.store)); err != nil {
		t.Fatalf("the fixed set does not load: %v", err)
	}
	if approvedFingerprint(t, d.cfg.store, "change") != fingerprint(t, approvedChange) {
		t.Fatal("fixing the tool changed its approved definition")
	}
	if entry := lastEntry(t, d.cfg.store); entry.Action != "edit-tool" || entry.Base != broken {
		t.Fatalf("log entry %+v", entry)
	}
}

func TestTheToolEditorWithdrawsButNeverAddsADefinition(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	_, res := d.edit(cookie, csrf, url.Values{"kind": {"tool"}, "proxy": {"governed"}, "tool": {"change"}, "withdraw": {"1"}}, "withdraw change")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("publish: %d %s", res.StatusCode, body(t, res))
	}
	var inventory map[string]proxyEntry
	json.Unmarshal(activeFiles(t, d.cfg.store)["approved_tools.json"], &inventory)
	if def := inventory["governed"].Tools["change"].Definition; def != nil {
		t.Fatalf("definition kept: %s", def)
	}
	if entry := lastEntry(t, d.cfg.store); entry.Action != "withdraw-definition" || entry.Fingerprint != fingerprint(t, approvedChange) {
		t.Fatalf("withdrawal logged as %+v", entry)
	}
	// Once withdrawn, the entry can be removed.
	if _, res := d.edit(cookie, csrf, url.Values{"kind": {"remove-tool"}, "proxy": {"governed"}, "tool": {"change"}}, "remove change"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("remove: %d %s", res.StatusCode, body(t, res))
	}
	if !slices.Contains(editFields, "withdraw") || slices.Contains(editFields, "definition") {
		t.Fatalf("edit fields %v", editFields)
	}
}

func TestAReviewerEditsTheChecks(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	checks := `[{"caller":{"issuer":"i","subject":"s"},"proxy":"governed","upstream":"` + upstream + `","tool":"change","expect":"permitted"}]`
	page, res := d.edit(cookie, csrf, url.Values{"kind": {"checks"}, "checks": {checks}}, "pin the open rule")
	if !strings.Contains(page, "passes all 1 activation check") || res.StatusCode != http.StatusSeeOther {
		t.Fatalf("publish: %d %s", res.StatusCode, page)
	}
	if entry := lastEntry(t, d.cfg.store); entry.Action != "edit-checks" {
		t.Fatalf("log entry %+v", entry)
	}
}

func TestAPreviewForAnEarlierActivationPublishesNothing(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	page, _ := d.edit(cookie, csrf, url.Values{"kind": {"rules"}, "rules": {"forbid (principal, action, resource);"}}, "")
	form := url.Values{}
	for _, m := range hiddenField.FindAllStringSubmatch(page, -1) {
		form.Set(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
	}
	form.Set("reason", "late")
	// Another change, then a roll back: the same set is active again, but
	// as a later activation, so the preview no longer describes it.
	d.edit(cookie, csrf, url.Values{"kind": {"rules"}, "rules": {"// other\npermit (principal, action, resource);"}}, "other")
	pointer, _ := policy.ReadPointer(d.cfg.store)
	if _, err := policy.Rollback(d.cfg.store, pointer.Set, pointer.Previous, pointer.PromotedAt, policy.Actor{Issuer: "i", Subject: "s"}, time.Now); err != nil {
		t.Fatal(err)
	}
	if active(t, d.cfg.store) != form.Get("base") {
		t.Fatal("the roll back did not restore the previewed set")
	}
	res := d.post("/policy/publish", cookie, form)
	if !strings.Contains(res.Header.Get("Location"), "done=stale") || active(t, d.cfg.store) != form.Get("base") {
		t.Fatalf("stale publish: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestFixEditsSeveralFilesButNotApprovals(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	if res := d.get("/policy/fix", cookie); res.StatusCode != http.StatusConflict {
		t.Fatalf("fix of a working set: %d", res.StatusCode)
	}
	writeBrokenSet(t, d.cfg.store)
	files := activeFiles(t, d.cfg.store)
	// A check's hypothetical tool holds the removed setting too, so no
	// single editor save can fix the set.
	files["checks.json"] = []byte(`[{"caller":{"issuer":"i","subject":"s"},"proxy":"governed","upstream":"` + upstream + `","tool":"x","hypotheticalTool":{"undeclaredArguments":"refuse"},"expect":"permitted"}]`)
	writeActiveSet(t, d.cfg.store, files)
	page := html.UnescapeString(body(t, d.get("/policy/fix", cookie)))
	if strings.Contains(page, "Change a record") || !strings.Contains(page, placeholderPrefix) {
		t.Fatalf("the fix page sent a definition to the browser: %s", page)
	}
	if page, _ := d.edit(cookie, csrf, url.Values{"kind": {"tool"}, "proxy": {"governed"}, "tool": {"change"}}, ""); !strings.Contains(page, "would be refused") {
		t.Fatalf("a single save fixed a set broken in two places: %s", page)
	}
	// The page shows each approved definition as its placeholder.
	kept := `"definition":"` + placeholder(jsontext.Value(approvedChange)) + `"`
	fixed := `{"governed":{"upstream":"` + upstream + `","drift":{},"tools":{"change":{` + kept + `}}}}`
	goodCheck := `[{"caller":{"issuer":"i","subject":"s"},"proxy":"governed","upstream":"` + upstream + `","tool":"x","hypotheticalTool":{},"expect":"permitted"}]`
	fix := func(tools, checks string) url.Values {
		return url.Values{"kind": {"fix"}, "rules": {string(files["rules.cedar"])}, "tools_json": {tools}, "checks": {checks}}
	}
	for name, c := range map[string]struct{ tools, refusal string }{
		"a definition written out": {`{"governed":{"upstream":"` + upstream + `","drift":{},"tools":{"change":{"definition":` + changedChange + `}}}}`, "cannot add or change the approved definition"},
		"a changed upstream":       {`{"governed":{"upstream":"https://other.example","drift":{},"tools":{"change":{` + kept + `}}}}`, "cannot change the upstream or drift settings"},
		"a new tool":               {`{"governed":{"upstream":"` + upstream + `","drift":{},"tools":{"change":{` + kept + `},"x":{}}}}`, "cannot add tool"},
		"changed drift settings":   {`{"governed":{"upstream":"` + upstream + `","drift":{"rejectedTools":{"change":["f"]}},"tools":{"change":{` + kept + `}}}}`, "cannot change the upstream or drift settings"},
	} {
		if page, _ := d.edit(cookie, csrf, fix(c.tools, goodCheck), ""); !strings.Contains(page, c.refusal) {
			t.Fatalf("%s: want %q: %s", name, c.refusal, page)
		}
	}
	if _, res := d.edit(cookie, csrf, fix(fixed, goodCheck), "drop removed setting everywhere"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("fix: %d %s", res.StatusCode, body(t, res))
	}
	if _, _, err := policy.LoadSet(d.cfg.store, active(t, d.cfg.store)); err != nil {
		t.Fatalf("the fixed set does not load: %v", err)
	}
	if entry := lastEntry(t, d.cfg.store); entry.Action != "fix" {
		t.Fatalf("log entry %+v", entry)
	}
}

func TestWithdrawingIsOnlyForDriftReview(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	d.edit(cookie, csrf, url.Values{"kind": {"proxy"}, "proxy": {"governed"}, "upstream": {upstream}}, "drift off")
	page, _ := d.edit(cookie, csrf, url.Values{"kind": {"tool"}, "proxy": {"governed"}, "tool": {"change"}, "withdraw": {"1"}}, "")
	if !strings.Contains(page, "remove the tool instead") {
		t.Fatalf("withdrawal without drift review: %s", page)
	}
}

func TestANewUpstreamOrProxyStartsWithoutOldDecisions(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	fp := d.queue("change", changedChange)
	d.post("/decide", cookie, url.Values{"csrf": {csrf}, "proxy": {"governed"}, "tool": {"change"}, "fingerprint": {fp}, "base": {active(t, d.cfg.store)}, "action": {"reject"}})
	d.edit(cookie, csrf, url.Values{"kind": {"proxy"}, "proxy": {"governed"}, "upstream": {"https://replacement.example/mcp"}, "drift": {"1"}}, "move")
	snapshot, _, _ := policy.LoadSet(d.cfg.store, active(t, d.cfg.store))
	if view, _ := snapshot.Drift("governed"); view.Rejected("change", fp) {
		t.Fatal("a rejection made for the previous upstream was kept")
	}
	// Instructions left under a name no proxy has do not apply to a new
	// proxy given that name.
	files := map[string][]byte{"approved_tools.json": []byte(`{}`), "approved_instructions.json": []byte(`{"billing":"Old text."}`)}
	e := edit{form: url.Values{"kind": {"proxy"}, "new": {"1"}, "proxy": {"billing"}, "upstream": {"https://billing.example"}, "drift": {"1"}}}
	if _, err := e.apply(files); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(files["approved_instructions.json"]), "Old text.") {
		t.Fatalf("stale instructions kept: %s", files["approved_instructions.json"])
	}
}

func TestToolMembersRoundTripExactly(t *testing.T) {
	// Values the old line-per-entry form could not hold: line breaks,
	// spaces at either end, and colons.
	tags := []string{"two\r\nlines", "billing ", " read"}
	arguments := map[string]string{"region ": "string", "customer:id": "long"}
	tool := map[string]jsontext.Value{}
	if err := setToolMembers(tool, factsText(map[string]jsontext.Value{"cost": jsontext.Value("1")}), tagsText(tags), argumentsText(arguments)); err != nil {
		t.Fatal(err)
	}
	var gotTags []string
	var gotArguments map[string]string
	json.Unmarshal(tool["tags"], &gotTags)
	json.Unmarshal(tool["arguments"], &gotArguments)
	if !slices.Equal(gotTags, tags) || len(gotArguments) != 2 || gotArguments["region "] != "string" || string(tool["facts"]) != `{"cost":1}` {
		t.Fatalf("tool %v", tool)
	}
	// Adding a tag leaves the others exactly as they were.
	if err := setToolMembers(tool, "", tagsText(append(tags, "new")), ""); err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(tool["tags"], &gotTags)
	if !slices.Equal(gotTags, append(tags, "new")) {
		t.Fatalf("tags %v", gotTags)
	}
	if err := setToolMembers(tool, "", "billing", ""); err == nil {
		t.Fatal("tags that are not JSON were accepted")
	}
}

func TestFixComparesValuesAsWritten(t *testing.T) {
	// The gateway fingerprints 1 and 1.0 apart, and sends _meta to clients.
	if canonical(jsontext.Value(`{"cost": 1}`)) == canonical(jsontext.Value(`{"cost":1.0}`)) {
		t.Fatal("1 and 1.0 compare equal")
	}
	if canonical(jsontext.Value(`{"a": 1, "_meta": {}}`)) == canonical(jsontext.Value(`{"a":1}`)) {
		t.Fatal("_meta is ignored")
	}
	if canonical(jsontext.Value(` {"a":  1} `)) != canonical(jsontext.Value(`{"a":1}`)) {
		t.Fatal("whitespace counts")
	}
}

func TestPublishingNeedsThisSessionsPreview(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	before := active(t, d.cfg.store)
	page, _ := d.edit(cookie, csrf, url.Values{"kind": {"rules"}, "rules": {"forbid (principal, action, resource);"}}, "")
	form := url.Values{}
	for _, m := range hiddenField.FindAllStringSubmatch(page, -1) {
		form.Set(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
	}
	form.Set("reason", "no preview")
	// The fingerprint alone is public; without the preview's token nothing
	// is published.
	form.Del("token")
	if res := d.post("/policy/publish", cookie, form); res.StatusCode != http.StatusBadRequest || active(t, d.cfg.store) != before {
		t.Fatalf("publish without a token: %d", res.StatusCode)
	}
	// Another session's preview does not count either.
	other, otherCSRF := d.signIn(reviewer)
	page, _ = d.edit(other, otherCSRF, url.Values{"kind": {"rules"}, "rules": {"forbid (principal, action, resource);"}}, "")
	token := hiddenField.FindAllStringSubmatch(page, -1)
	for _, m := range token {
		if m[1] == "token" {
			form.Set("token", m[2])
		}
	}
	if res := d.post("/policy/publish", cookie, form); res.StatusCode != http.StatusBadRequest || active(t, d.cfg.store) != before {
		t.Fatalf("publish with another session's token: %d", res.StatusCode)
	}
}

func TestTurningDriftReviewOffSaysWhichRejectionsGo(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	fp := d.queue("change", changedChange)
	d.post("/decide", cookie, url.Values{"csrf": {csrf}, "proxy": {"governed"}, "tool": {"change"}, "fingerprint": {fp}, "base": {active(t, d.cfg.store)}, "action": {"reject"}})
	page, _ := d.edit(cookie, csrf, url.Values{"kind": {"proxy"}, "proxy": {"governed"}, "upstream": {upstream}}, "")
	if !strings.Contains(page, "drops this proxy&#39;s 1 rejected") {
		t.Fatalf("no warning about dropped rejections: %s", page)
	}
}

func TestLargeFormsAreRead(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	// Larger than net/http's default 10 MiB form limit.
	big := "// " + strings.Repeat("x", 11<<20) + "\n"
	form := url.Values{"csrf": {csrf}, "base": {active(t, d.cfg.store)}, "kind": {"rules"}, "rules": {big + "permit (principal, action, resource);"}}
	if res := d.post("/policy/preview", cookie, form); res.StatusCode != http.StatusOK {
		t.Fatalf("large preview: %d", res.StatusCode)
	}
}

func TestHistoryShowsWhatAnEditChangedAndWhy(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	d.edit(cookie, csrf, url.Values{"kind": {"proxy"}, "new": {"1"}, "proxy": {"billing"}, "upstream": {"https://billing.example"}, "drift": {"1"}}, "onboard billing")
	page := body(t, d.get("/history", cookie))
	if !strings.Contains(page, "<td>billing</td>") || !strings.Contains(page, "onboard billing") {
		t.Fatalf("history row: %s", page)
	}
}

func TestNoRollBackToASetThisBuildRefuses(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	writeBrokenSet(t, d.cfg.store)
	files := activeFiles(t, d.cfg.store)
	fixed := `{"governed":{"upstream":"` + upstream + `","drift":{},"tools":{"change":{"definition":"` + placeholder(jsontext.Value(approvedChange)) + `"}}}}`
	if _, res := d.edit(cookie, csrf, url.Values{"kind": {"fix"}, "rules": {string(files["rules.cedar"])}, "tools_json": {fixed}, "checks": {"[]"}}, "fix"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("fix: %d %s", res.StatusCode, body(t, res))
	}
	page := body(t, d.get("/history", cookie))
	if !strings.Contains(page, "cannot be rolled back to") || strings.Contains(page, `action="/extensions/admin/rollback"`) {
		t.Fatalf("history offers a roll back to a refused set: %s", page)
	}
	pointer, _ := policy.ReadPointer(d.cfg.store)
	res := d.post("/rollback", cookie, url.Values{"csrf": {csrf}, "base": {pointer.Set}, "target": {pointer.Previous}, "promoted": {pointer.PromotedAt}})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("roll back to a refused set: %d", res.StatusCode)
	}
}

func TestANullDefinitionIsNoApproval(t *testing.T) {
	if canonical(jsontext.Value(" null ")) != "" {
		t.Fatal("null counts as a definition")
	}
	inventory := map[string]map[string]jsontext.Value{"governed": {"upstream": jsontext.Value(`"u"`), "drift": jsontext.Value(`{}`), "tools": jsontext.Value(`{"lookup":{"definition":null}}`)}}
	e := edit{form: url.Values{"kind": {"remove-tool"}, "proxy": {"governed"}, "tool": {"lookup"}}}
	if err := e.editTool(inventory); err != nil {
		t.Fatalf("removing a tool whose definition is null: %v", err)
	}
}

func TestDeepJSONIsWrittenCompact(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 9000) + "1" + strings.Repeat("}", 9000)
	out, err := indented(jsontext.Value(deep))
	if err != nil || len(out) > maxIndented+len(deep)+1 || string(out) != deep+"\n" {
		t.Fatalf("deep value written as %d bytes, %v", len(out), err)
	}
	if out, _ := indented(map[string]int{"a": 1}); string(out) != "{\n  \"a\": 1\n}\n" {
		t.Fatalf("shallow value written as %q", out)
	}
}

func TestLongTextsShowOnlyTheirChange(t *testing.T) {
	var lines []string
	for i := range 5000 {
		lines = append(lines, fmt.Sprintf("// line %d", i))
	}
	before := strings.Join(lines, "\n")
	lines[2500] = "forbid (principal, action, resource);"
	d := textChange("rules.cedar", before, strings.Join(lines, "\n"))
	if d.TooLarge || !strings.Contains(fmt.Sprint(d.Rows), "forbid (principal, action, resource);") || len(d.Rows) > 2*diffContext+4 {
		t.Fatalf("a small edit to a long file: too large %v, %d rows", d.TooLarge, len(d.Rows))
	}
	// A change whose differing part is too long to show is marked, and
	// the preview refuses to publish it.
	var other []string
	for i := range 5000 {
		other = append(other, fmt.Sprintf("// other %d", i))
	}
	if d := textChange("rules.cedar", before, strings.Join(other, "\n")); !d.TooLarge {
		t.Fatal("a change too large to show was not marked")
	}
}

func TestPreviewsShowDefinitionsAsPlaceholders(t *testing.T) {
	huge := `{"name":"change","inputSchema":{"type":"object","enum":[` + strings.Repeat(`"x",`, 5000) + `"x"]}}`
	before := map[string][]byte{"approved_tools.json": []byte(`{"p":{"upstream":"u","drift":{},"tools":{"change":{"definition":` + huge + `}}}}`)}
	after := map[string][]byte{"approved_tools.json": []byte(`{"p":{"upstream":"u","drift":{},"tools":{"change":{}}}}`)}
	diffs := changes(before, after)
	if len(diffs) != 1 || diffs[0].TooLarge || !strings.Contains(fmt.Sprint(diffs[0].Rows), placeholderPrefix) {
		t.Fatalf("removing a large definition: %+v", diffs)
	}
	// A long line of punctuation is bounded by bytes, not only lines.
	if d := textChange("rules.cedar", "", strings.Repeat("(", 2<<20)); !d.TooLarge {
		t.Fatal("a 2 MiB line was compared word by word")
	}
}

func TestChangesFarApartAreShownTogether(t *testing.T) {
	var lines []string
	for i := range 6000 {
		lines = append(lines, fmt.Sprintf(`{"line": %d},`, i))
	}
	before := strings.Join(lines, "\n")
	lines[100], lines[5900] = `{"first": "change"},`, `{"second": "change"},`
	d := textChange("checks.json", before, strings.Join(lines, "\n"))
	shown := fmt.Sprint(d.Rows)
	if d.TooLarge || !strings.Contains(shown, "first") || !strings.Contains(shown, "second") || len(d.Rows) > 4*diffContext+8 {
		t.Fatalf("two changes far apart: too large %v, %d rows", d.TooLarge, len(d.Rows))
	}
}

func TestEditScriptTurnsOldIntoNew(t *testing.T) {
	for _, c := range []struct{ old, new string }{
		{"", "a"}, {"a", ""}, {"a b c", "a c"}, {"a b c", "a x b c y"}, {"x a b", "a b x"}, {"a a a", "a"}, {"a b", "c d"},
	} {
		old, new := strings.Fields(c.old), strings.Fields(c.new)
		edits, ok := editScript(old, new, 100)
		if !ok {
			t.Fatalf("%q -> %q: no script", c.old, c.new)
		}
		var gotOld, gotNew []string
		for _, e := range edits {
			if e.op != '+' {
				gotOld = append(gotOld, e.line)
			}
			if e.op != '-' {
				gotNew = append(gotNew, e.line)
			}
		}
		if !slices.Equal(gotOld, old) || !slices.Equal(gotNew, new) {
			t.Fatalf("%q -> %q: %v", c.old, c.new, edits)
		}
	}
}

const permitRules = "permit (principal, action, resource);"

func TestFixLeavesValuesItDidNotChange(t *testing.T) {
	// An upstream written with escaped slashes comes back from the editor's
	// encoding without them; untouched, it is not a change.
	active := map[string][]byte{"rules.cedar": []byte("not cedar"), "approved_instructions.json": []byte("{}"), "checks.json": []byte("[]"),
		"approved_tools.json": []byte(`{"p":{"upstream":"https:\/\/host\/mcp","drift":{},"tools":{}}}`)}
	shown, err := withPlaceholders(active["approved_tools.json"])
	if err != nil {
		t.Fatal(err)
	}
	e := edit{form: url.Values{"kind": {"fix"}, "rules": {permitRules}, "tools_json": {string(shown)}, "checks": {"[]"}}}
	if _, err := e.apply(active); err != nil {
		t.Fatalf("an untouched upstream counted as changed: %v", err)
	}
}

func TestEveryWithdrawnApprovalIsLogged(t *testing.T) {
	before := []byte(`{"p":{"upstream":"u","drift":{},"tools":{"a":{"definition":` + approvedChange + `},"b":{"definition":` + approvedChange + `},"c":{}}},"q":{"upstream":"v","tools":{"d":{"definition":` + approvedChange + `}}}}`)
	after := []byte(`{"p":{"upstream":"u","drift":{},"tools":{"a":{"definition":` + approvedChange + `},"b":{},"c":{}}}}`)
	got := withdrawals(before, after)
	if len(got) != 2 || got[0].Proxy != "p" || got[0].Tool != "b" || got[1].Proxy != "q" || got[1].Tool != "d" ||
		got[0].Action != "withdraw-definition" || got[0].Fingerprint != fingerprint(t, approvedChange) {
		t.Fatalf("withdrawals %+v", got)
	}
}

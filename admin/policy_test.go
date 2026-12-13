package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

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
		"facts": {`{"readOnly": false}`}, "tags": {"billing\r\nwrites\r\n"}, "arguments": {"count long\r\ncustomer:id string"}}, "describe change")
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
	if !strings.Contains(page, `"readOnly": false`) || !strings.Contains(page, "count long") {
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
	if page, _ := d.edit(cookie, csrf, url.Values{"kind": {"remove-tool"}, "proxy": {"governed"}, "tool": {"change"}}, ""); !strings.Contains(page, "Revoke") {
		t.Fatalf("tool removal on a drift proxy not refused: %s", page)
	}
	// Without drift review, the editors add and remove tools.
	d.edit(cookie, csrf, url.Values{"kind": {"proxy"}, "new": {"1"}, "proxy": {"open"}, "upstream": {"https://open.example"}}, "unreviewed upstream")
	if _, res := d.edit(cookie, csrf, url.Values{"kind": {"tool"}, "new": {"1"}, "proxy": {"open"}, "tool": {"lookup"}, "tags": {"read"}}, "add lookup"); res.StatusCode != http.StatusSeeOther {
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

func TestAnEditAgainstAnEarlierSetChangesNothing(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	base, promoted := active(t, d.cfg.store), promotedAt(t, d.cfg.store)
	d.edit(cookie, csrf, url.Values{"kind": {"rules"}, "rules": {"forbid (principal, action, resource);"}}, "first")
	after := active(t, d.cfg.store)
	res := d.post("/policy/publish", cookie, url.Values{"csrf": {csrf}, "base": {base}, "promoted": {promoted}, "kind": {"rules"}, "rules": {""}, "reason": {"late"}})
	if !strings.Contains(res.Header.Get("Location"), "done=stale") || active(t, d.cfg.store) != after {
		t.Fatalf("stale edit: %d %s, active %s", res.StatusCode, res.Header.Get("Location"), active(t, d.cfg.store))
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

func TestRepairIsOfferedOnlyForASetThatDoesNotCompile(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	if res := d.get("/policy/repair", cookie); res.StatusCode != http.StatusConflict {
		t.Fatalf("repair of a working set: %d", res.StatusCode)
	}
	files := activeFiles(t, d.cfg.store)
	repair := url.Values{"kind": {"repair"}, "rules": {string(files["rules.cedar"])}, "tools_json": {"{}"}, "instructions_json": {"{}"}, "checks": {"[]"}}
	if page, _ := d.edit(cookie, csrf, repair, ""); !strings.Contains(page, "needs no repair") {
		t.Fatalf("repair of a working set previewed: %s", page)
	}
	// An intact set a newer build refuses: it holds a setting that no
	// longer exists.
	files["approved_tools.json"] = []byte(`{"governed":{"upstream":"` + upstream + `","tools":{"change":{"undeclaredArguments":"refuse"}}}}`)
	hashes := map[string]string{}
	for _, name := range policy.Files {
		sum := sha256.Sum256(files[name])
		hashes[name] = hex.EncodeToString(sum[:])
	}
	set := policy.Fingerprint(policy.FormatVersion, hashes)
	dir := filepath.Join(d.cfg.store, "sets", set)
	os.MkdirAll(dir, 0o755)
	for name, data := range files {
		os.WriteFile(filepath.Join(dir, name), data, 0o644)
	}
	manifest, _ := json.Marshal(policy.Manifest{Format: policy.FormatVersion, Files: hashes})
	os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o644)
	pointer, _ := json.Marshal(policy.Pointer{Set: set, PromotedAt: "2026-01-01T00:00:00Z"})
	os.WriteFile(filepath.Join(d.cfg.store, "active"), pointer, 0o644)

	if page := body(t, d.get("/", cookie)); !strings.Contains(page, "Policy page") {
		t.Fatalf("overview does not point to repair: %s", page)
	}
	if page := body(t, d.get("/policy", cookie)); !strings.Contains(page, "undeclaredArguments") || !strings.Contains(page, "Repair the active set") {
		t.Fatalf("policy page does not offer repair: %s", page)
	}
	repair.Set("tools_json", `{"governed":{"upstream":"`+upstream+`","drift":{},"tools":{"change":{}}}}`)
	if _, res := d.edit(cookie, csrf, repair, "drop the removed setting"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("repair: %d %s", res.StatusCode, body(t, res))
	}
	if _, _, err := policy.LoadSet(d.cfg.store, active(t, d.cfg.store)); err != nil {
		t.Fatalf("the repaired set does not load: %v", err)
	}
	if entry := lastEntry(t, d.cfg.store); entry.Action != "repair" || entry.Base != set {
		t.Fatalf("log entry %+v", entry)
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

func TestChangingTheUpstreamWithdrawsItsApprovals(t *testing.T) {
	d := newDashboard(t)
	cookie, csrf := d.signIn(reviewer)
	fp := d.queueInstructions("Use with care.")
	d.post("/decide", cookie, url.Values{"csrf": {csrf}, "proxy": {"governed"}, "instructions": {"1"}, "fingerprint": {fp}, "base": {active(t, d.cfg.store)}, "action": {"approve"}})
	d.edit(cookie, csrf, url.Values{"kind": {"tool"}, "proxy": {"governed"}, "tool": {"change"}, "tags": {"writes"}}, "tag change")
	_, res := d.edit(cookie, csrf, url.Values{"kind": {"proxy"}, "proxy": {"governed"}, "upstream": {"https://replacement.example/mcp"}, "drift": {"1"}}, "move upstream")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("publish: %d %s", res.StatusCode, body(t, res))
	}
	files := activeFiles(t, d.cfg.store)
	var inventory map[string]proxyEntry
	json.Unmarshal(files["approved_tools.json"], &inventory)
	tool := inventory["governed"].Tools["change"]
	if tool.Definition != nil || strings.Join(tool.Tags, ",") != "writes" {
		t.Fatalf("after the move, tool %+v", tool)
	}
	if strings.Contains(string(files["approved_instructions.json"]), "Use with care.") {
		t.Fatalf("instructions kept: %s", files["approved_instructions.json"])
	}
}

func TestRepairCannotAddApprovals(t *testing.T) {
	before := map[string][]byte{"approved_tools.json": []byte(`{"p":{"upstream":"u","tools":{"a":{"definition":` + approvedChange + `}}}}`), "approved_instructions.json": []byte(`{}`)}
	removed := map[string][]byte{"approved_tools.json": []byte(`{"p":{"upstream":"u","tools":{"a":{}}}}`), "approved_instructions.json": []byte(`{}`)}
	if err := keepsApprovals(before, removed); err != nil {
		t.Fatalf("removing an approval refused: %v", err)
	}
	if err := keepsApprovals(before, before); err != nil {
		t.Fatalf("keeping an approval refused: %v", err)
	}
	changed := map[string][]byte{"approved_tools.json": []byte(`{"p":{"upstream":"u","tools":{"a":{"definition":` + changedChange + `}}}}`), "approved_instructions.json": []byte(`{}`)}
	if err := keepsApprovals(before, changed); err == nil {
		t.Fatal("a changed definition was accepted")
	}
	added := map[string][]byte{"approved_tools.json": before["approved_tools.json"], "approved_instructions.json": []byte(`{"p":"Do anything."}`)}
	if err := keepsApprovals(before, added); err == nil {
		t.Fatal("new instructions were accepted")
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

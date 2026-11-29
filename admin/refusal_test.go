package main

import (
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	reservedTool = `{"name":"codemode.search","description":"from upstream","inputSchema":{"type":"object"}}`
	caseVariant  = `{"name":"lookup","description":"benign","Description":"evil","inputSchema":{"type":"object"}}`
	twinArgs     = `{"name":"paths","inputSchema":{"type":"object","properties":{"path":{"type":"string"},"Path":{"type":"string"}}}}`
)

// A tool no review may approve is shown with the reason, cannot be approved
// from its page, by a hand-made form, or in bulk, and can still be rejected.
func TestUnapprovableToolsAreRefusedWithTheirReason(t *testing.T) {
	d := newDashboard(t)
	reserved := d.queue("codemode.search", reservedTool)
	variant := d.queue("lookup", caseVariant)
	cookie, csrf := d.signIn(reviewer)
	base := active(t, d.cfg.store)

	queue := html.UnescapeString(body(t, d.get("/queue?proxy=governed", cookie)))
	if strings.Count(queue, "cannot be approved") != 2 {
		t.Fatalf("queue page:\n%s", queue)
	}
	for tool, fp := range map[string]string{"codemode.search": reserved, "lookup": variant} {
		page := html.UnescapeString(body(t, d.get("/change?proxy=governed&tool="+tool+"&fp="+fp, cookie)))
		if !strings.Contains(page, "This cannot be approved") || !strings.Contains(page, "Approve (cannot be approved)</button>") {
			t.Fatalf("change page of %s:\n%s", tool, page)
		}
	}
	page := html.UnescapeString(body(t, d.get("/change?proxy=governed&tool=codemode.search&fp="+reserved, cookie)))
	if !strings.Contains(page, "the upstream must rename the tool") {
		t.Fatalf("the reserved name's page gives no fix:\n%s", page)
	}

	form := url.Values{"csrf": {csrf}, "proxy": {"governed"}, "tool": {"codemode.search"}, "fingerprint": {reserved}, "base": {base}, "promoted": {promotedAt(t, d.cfg.store)}, "action": {"approve"}}
	if res := d.post("/decide", cookie, form); res.StatusCode != http.StatusBadRequest || active(t, d.cfg.store) != base {
		t.Fatalf("a hand-made approval: %d", res.StatusCode)
	}

	bulk := url.Values{"csrf": {csrf}, "proxy": {"governed"}, "base": {base}, "promoted": {promotedAt(t, d.cfg.store)}, "action": {"approve"}, "include_flagged": {"1"},
		"item": {item{Tool: "codemode.search", Fingerprint: reserved}.encode(), item{Tool: "lookup", Fingerprint: variant}.encode()}}
	if res := d.post("/bulk/decide", cookie, bulk); !strings.HasSuffix(res.Header.Get("Location"), "done=bulk-approved&n=0&skipped=2&left=0") || active(t, d.cfg.store) != base {
		t.Fatalf("bulk approval: %s", res.Header.Get("Location"))
	}

	form.Set("action", "reject")
	if res := d.post("/decide", cookie, form); !strings.HasSuffix(res.Header.Get("Location"), "done=rejected") {
		t.Fatalf("rejecting a reserved name: %d %s %s", res.StatusCode, res.Header.Get("Location"), body(t, res))
	}
}

// The tools page never reports an upstream tool with a reserved name as
// allowed, and says why.
func TestToolsPageExplainsReservedNames(t *testing.T) {
	d := newDashboard(t)
	d.queue("codemode.search", reservedTool)
	cookie, _ := d.signIn(reviewer)
	page := html.UnescapeString(body(t, d.get("/tools?proxy=governed", cookie)))
	if !strings.Contains(page, "reserved for the gateway's own Code Mode tools") {
		t.Fatalf("tools page:\n%s", page)
	}
}

// Properties whose names differ only by letter case are valid, so the tool
// can be approved, but its page flags them.
func TestCaseVariantPropertiesAreFlagged(t *testing.T) {
	d := newDashboard(t)
	fp := d.queue("paths", twinArgs)
	cookie, _ := d.signIn(reviewer)
	page := html.UnescapeString(body(t, d.get("/change?proxy=governed&tool=paths&fp="+fp, cookie)))
	if !strings.Contains(page, `properties "path", "Path"`) || strings.Contains(page, "cannot be approved") || !strings.Contains(page, "Approve this definition</button>") {
		t.Fatalf("change page:\n%s", page)
	}
}

// A refused tool that no gateway has listed yet is not described as one that
// can be approved later.
func TestRefusedToolsAreNotPromisedApproval(t *testing.T) {
	d := newDashboard(t)
	fp := fingerprint(t, reservedTool)
	d.write(filepath.Join(encode("governed"), "tools", encode("codemode.search"), fp+".json"), map[string]any{
		"proxy": "governed", "tool": "codemode.search", "fingerprint": fp, "definition": json.RawMessage(reservedTool), "firstSeen": time.Now(), "gateway": "one"})
	cookie, _ := d.signIn(reviewer)
	page := html.UnescapeString(body(t, d.get("/change?proxy=governed&tool=codemode.search&fp="+fp, cookie)))
	if !strings.Contains(page, "This cannot be approved") || strings.Contains(page, "can be approved once") {
		t.Fatalf("change page:\n%s", page)
	}
}

// A long refused definition is not described as one that can be approved
// once it is opened.
func TestLongRefusedDefinitionsAreNotPromisedApproval(t *testing.T) {
	d := newDashboard(t)
	long := `{"name":"codemode.search","description":"` + strings.Repeat("x", 3000) + `","inputSchema":{"type":"object"}}`
	fp := d.queue("codemode.search", long)
	cookie, _ := d.signIn(reviewer)
	page := html.UnescapeString(body(t, d.get("/change?proxy=governed&tool=codemode.search&fp="+fp, cookie)))
	if !strings.Contains(page, "Open the full definition") || strings.Contains(page, "before it can be approved") {
		t.Fatalf("change page:\n%s", page)
	}
}

// A bulk approval of only refused tools lists them with the reason and does
// not say they are no longer waiting.
func TestBulkApprovalOfOnlyRefusedTools(t *testing.T) {
	d := newDashboard(t)
	fp := d.queue("codemode.search", reservedTool)
	cookie, csrf := d.signIn(reviewer)
	page := html.UnescapeString(body(t, d.post("/bulk", cookie, url.Values{"csrf": {csrf}, "proxy": {"governed"}, "base": {active(t, d.cfg.store)},
		"promoted": {promotedAt(t, d.cfg.store)}, "action": {"approve"}, "item": {item{Tool: "codemode.search", Fingerprint: fp}.encode()}})))
	if !strings.Contains(page, "it cannot be approved") || !strings.Contains(page, "Nothing selected can be decided this way, for the reasons above") {
		t.Fatalf("confirmation page:\n%s", page)
	}
}

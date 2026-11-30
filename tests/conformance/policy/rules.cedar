// The conformance suite's test caller may call every approved tool on the
// proxies of this stack. Tools that are not approved are refused before rules
// run.
@id("conformance-suite")
permit (principal, action == Action::"tools/call", resource)
when {
  principal.issuer == "conformance" && principal.subject == "suite" &&
  ["conformance", "conformance-ts", "conformance-py"].contains(resource.proxy)
};

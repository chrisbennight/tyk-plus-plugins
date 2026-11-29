// The conformance suite's test caller may call every approved tool on the
// conformance proxy. Tools that are not approved are refused before rules run.
@id("conformance-suite")
permit (principal, action == Action::"tools/call", resource)
when { principal.issuer == "conformance" && principal.subject == "suite" && resource.proxy == "conformance" };

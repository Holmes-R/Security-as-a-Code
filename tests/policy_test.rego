package appsec_test
import rego.v1
import data.appsec

e := {"version": 1, "repository": "example/repository", "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "scope": "committed-tree", "scanner": {"name": "gitleaks", "version": "8.24.2", "ruleset_version": "r1"},
      "status": "complete", "findings": []}
t := {"repository": e.repository, "commit": e.commit, "scope": e.scope, "scanner_version": "8.24.2", "ruleset_version": "r1"}
i := {"target": t, "evidence": e, "evidence_ref": "fixture"}

test_clean if { r := appsec.result with input as i; r.decision == "pass" }
test_finding if {
    f := {"path_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "start_line": 1, "end_line": 1}
    r := appsec.result with input as i with input.evidence.findings as [f]; r.decision == "fail"
}
test_interrupted if { r := appsec.result with input as i with input.evidence.status as "interrupted"; r.decision == "unknown" }
test_wrong_commit if { r := appsec.result with input as i with input.evidence.commit as "other"; r.decision == "unknown" }
test_wrong_repository if { r := appsec.result with input as i with input.evidence.repository as "other"; r.decision == "unknown" }
test_wrong_scanner if { r := appsec.result with input as i with input.evidence.scanner.version as "other"; r.decision == "unknown" }
test_wrong_ruleset if { r := appsec.result with input as i with input.evidence.scanner.ruleset_version as "other"; r.decision == "unknown" }
test_missing if { r := appsec.result with input as i with input.evidence as null; r.decision == "unknown" }
test_malformed if { r := appsec.result with input as i with input.evidence.findings as {}; r.decision == "unknown" }
test_bad_location if { r := appsec.result with input as i with input.evidence.findings as [{}]; r.decision == "unknown" }

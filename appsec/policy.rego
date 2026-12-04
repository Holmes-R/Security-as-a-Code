package appsec
import rego.v1

valid if {
    e := input.evidence
    e.version == 1
    is_string(e.repository)
    is_string(e.commit)
    e.scope == "committed-tree"
    e.scanner.name == "gitleaks"
    is_string(e.scanner.version)
    is_string(e.scanner.ruleset_version)
    e.status in {"complete", "interrupted", "error"}
    is_array(e.findings)
    every f in e.findings {
        regex.match("^[0-9a-f]{64}$", f.path_sha256)
        is_number(f.start_line)
        f.start_line >= 1
        f.start_line == floor(f.start_line)
        is_number(f.end_line)
        f.end_line >= f.start_line
        f.end_line == floor(f.end_line)
    }
}

matching if {
    valid
    input.evidence.repository == input.target.repository
    input.evidence.commit == input.target.commit
    input.evidence.scope == input.target.scope
    input.evidence.scanner.version == input.target.scanner_version
    input.evidence.scanner.ruleset_version == input.target.ruleset_version
}

reason := "evidence unavailable or malformed" if { not valid }
else := "evidence does not match repository, commit, scope, scanner or ruleset" if { not matching }
else := "scan failed: scanner unavailable, wrong version, invalid report or execution failure" if { input.evidence.status == "error" }
else := "scan incomplete: complete evidence unavailable" if { input.evidence.status != "complete" }
else := "configured scanner found matches in the files scanned at this commit" if { count(input.evidence.findings) > 0 }
else := "configured scanner found zero matches in the files scanned at this commit"

decision := "pass" if {
    matching
    input.evidence.status == "complete"
    count(input.evidence.findings) == 0
} else := "fail" if {
    matching
    input.evidence.status == "complete"
    count(input.evidence.findings) > 0
} else := "unknown"

result := {"control_id": "secrets.no_findings", "decision": decision,
           "reason": reason, "evidence_ref": input.evidence_ref}

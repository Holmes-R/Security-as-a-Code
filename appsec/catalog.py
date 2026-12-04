"""Stable control contracts. Adapters observe; the evaluator decides."""
CATALOG = {
    'secrets.no_findings': {'parameters': {}, 'evidence_type': 'gitleaks.v1', 'scope': 'committed-tree', 'explanation': 'Configured Gitleaks scanner found zero matches in scanned files.'},
    'semgrep.severity_threshold': {'parameters': {'threshold': ['info', 'warning', 'error']}, 'evidence_type': 'semgrep.v2', 'scope': 'committed-tree', 'explanation': 'No Semgrep findings at or above the configured severity.'},
    'django.hsts': {'parameters': {'min_seconds': 'nonnegative integer', 'settings_path': 'relative POSIX .py path'}, 'evidence_type': 'django-static.v2', 'scope': 'committed-tree', 'explanation': 'The inspected static SECURE_HSTS_SECONDS setting meets the minimum; deployed headers are not verified.'},
}
RANK = {'info': 0, 'warning': 1, 'error': 2}

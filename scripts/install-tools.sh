#!/usr/bin/env bash
# Linux x86_64; fixed versions, release checksum verification.
set -euo pipefail
install_dir="${1:-$PWD/.tools}"
mkdir -p "$install_dir"
install_dir="$(cd "$install_dir" && pwd)"
tool_tmp="$(mktemp -d)"
trap 'rm -rf "$tool_tmp"' EXIT
cd "$tool_tmp"
curl --fail --silent --show-error --location https://github.com/open-policy-agent/opa/releases/download/v1.0.1/opa_linux_amd64_static -o opa_linux_amd64_static
curl --fail --silent --show-error --location https://github.com/open-policy-agent/opa/releases/download/v1.0.1/opa_linux_amd64_static.sha256 -o opa.sha256
# Release checksum files may include a path; compare the digest only.
expected="$(cut -d ' ' -f 1 opa.sha256)"
printf '%s  opa_linux_amd64_static\n' "$expected" | sha256sum --check
curl --fail --silent --show-error --location https://github.com/gitleaks/gitleaks/releases/download/v8.24.2/gitleaks_8.24.2_linux_x64.tar.gz -o gitleaks_8.24.2_linux_x64.tar.gz
curl --fail --silent --show-error --location https://github.com/gitleaks/gitleaks/releases/download/v8.24.2/gitleaks_8.24.2_checksums.txt -o checksums.txt
grep ' gitleaks_8.24.2_linux_x64.tar.gz$' checksums.txt | sha256sum --check
tar -xzf gitleaks_8.24.2_linux_x64.tar.gz gitleaks
install -m 755 opa_linux_amd64_static "$install_dir/opa"
install -m 755 gitleaks "$install_dir/gitleaks"

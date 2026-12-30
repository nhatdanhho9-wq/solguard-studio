#!/usr/bin/env bash
# One-command installer for SolGuard Git Pre-Commit Hook (zero dependencies)
set -euo pipefail

SOLGUARD_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_REPO="${1:-$(pwd)}"

if [ ! -d "${TARGET_REPO}/.git" ]; then
  echo "Error: ${TARGET_REPO} is not a git repository (.git not found)." >&2
  exit 1
fi

HOOK_PATH="${TARGET_REPO}/.git/hooks/pre-commit"
if [ -f "${HOOK_PATH}" ] && ! grep -q "SolGuard Studio" "${HOOK_PATH}"; then
  cp "${HOOK_PATH}" "${HOOK_PATH}.bak"
  echo "Backed up existing pre-commit hook to ${HOOK_PATH}.bak"
fi

cat > "${HOOK_PATH}" <<EOF
#!/usr/bin/env bash
# Installed by SolGuard Studio v2.0
exec bash "${SOLGUARD_DIR}/scripts/solguard-pre-commit.sh" "\$@"
EOF
chmod +x "${HOOK_PATH}" "${SOLGUARD_DIR}/scripts/solguard-pre-commit.sh"
echo "Installed SolGuard pre-commit hook at ${HOOK_PATH}"
echo "Test it on any staged .rs file or run: SOLGUARD_FAIL_ON=high bash ${SOLGUARD_DIR}/scripts/solguard-pre-commit.sh <file.rs>"

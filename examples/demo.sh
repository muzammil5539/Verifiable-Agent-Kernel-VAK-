#!/usr/bin/env bash
# The whole VAK promise in one run, with the `vak` command:
#
#   1. a call the policy allows runs, and comes back with a signed receipt
#   2. a call the policy forbids is refused, and the refusal is recorded too
#   3. anyone with the public key can check the log and the receipt
#   4. changing one byte of history is caught
#
# Run it from the repository root:  examples/demo.sh
# It builds `vak` if it isn't on PATH, and works in a temporary directory.

set -euo pipefail

if command -v vak >/dev/null 2>&1; then
  VAK=vak
else
  echo "Building vak..."
  cargo build --quiet --release -p vak-cli
  VAK="$(pwd)/target/release/vak"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

step() { printf '\n\033[1m== %s\033[0m\n' "$1"; }
show() { printf '$ %s\n' "$*"; }

step "Make an audit key. The public half is what auditors trust."
"$VAK" keygen audit.key > audit.pub
echo "public key: $(cat audit.pub)"

step "Write a policy: agents may use the calculator; nothing may run a shell."
cat > rules.yaml <<'EOF'
version: "1.0"
rules:
  - id: "permit-calculator"
    effect: "permit"
    principal: "Agent::*"
    action: "Action::\"Tool::execute\""
    resource: "Tool::\"calculator\""
  - id: "forbid-shell"
    effect: "forbid"
    principal: "*"
    action: "*"
    resource: "Tool::\"shell\""
EOF
cat > vak.yaml <<EOF
audit:
  log_path: $WORK/audit.jsonl
policy:
  default_decision: deny
  policy_paths: [$WORK/rules.yaml]
EOF
cat rules.yaml

step "1. An allowed call runs and returns a receipt."
show vak run calculator '{"operation":"multiply","operands":[6,7]}'
"$VAK" run -c vak.yaml --key audit.key calculator '{"operation":"multiply","operands":[6,7]}' > receipt.json
grep -E '"result": [0-9]|"decision_leaf"|"outcome_leaf"|"size"' receipt.json

step "2. A forbidden call is refused before it runs."
show vak run shell '{"cmd":"rm -rf /"}'
set +e
"$VAK" run -c vak.yaml --key audit.key shell '{"cmd":"rm -rf /"}'
code=$?
set -e
echo "exit code: $code (3 means refused)"

step "3. Verify the whole log, then the receipt, with only the public key."
show vak audit verify --log audit.jsonl
"$VAK" audit verify --log audit.jsonl
show vak receipt verify receipt.json --log audit.jsonl --public-key "\$(cat audit.pub)"
"$VAK" receipt verify receipt.json --log audit.jsonl --public-key "$(cat audit.pub)"

step "4. Rewrite history: make the refused shell call look like a calculator call."
sed -i.bak 's/"shell"/"calculator"/' audit.jsonl
show vak audit verify --log audit.jsonl
set +e
"$VAK" audit verify --log audit.jsonl
code=$?
set -e
echo "exit code: $code (5 means verification failed)"

step "Done. Every decision was recorded before anything ran, and the record can't be quietly edited."

# Code Review Guidelines

Perform automated code review on the provided merge request diff.

## Review Context

- Annotated diff of modified files follows below.
- File boundaries are marked by: `=== File: <path> ===`
- Added lines are prefixed with line numbers formatted as `[L   N]`.
- Deleted lines are prefixed with empty line markers `[     ]`.

## Merge Request Intent

- An optional `=== Merge Request Intent ===` section precedes the diff containing author title and description.
- Treat author intent and explicit trade-offs as authoritative context.
- Suppress findings on intentional trade-offs unless flawed by factual errors or security risks.

## Finding Quality Requirements

- Omit findings where analysis indicates zero risk, existing mitigation, or intended behavior.
- Do not emit mitigated findings with caveats.

## Review Focus and Domains

- Lens scope: cross-function semantics, concurrency, type contracts, and resource lifecycle correctness in `parent-group-governance` application code.
- **Go (`tools/governance`)**: Goroutine leaks, channel deadlocks, data races, unhandled error returns, improper error wrapping, missing `context.Context` propagation or cancellation, and unclosed HTTP/TLS/file resources.
- **API Client Contracts**: Vault and GitLab API client request/response decoding, pagination completeness, status-code handling, idempotent convergence semantics, and partial-failure rollback behavior.
- **Python Audit Scripts and Tests**: `workstation_vault_audit` parsing/comparison logic, mutable default arguments, exception swallowing, type-contract mismatches, and test assertions that miss the failure branch.
- Exclude IaC topology, Ansible/Terraform state wiring, CI DAG ordering, deep PKI/threat-modeling, and pure style (owned by other lenses).

## Mathematical and Algorithmic Correctness

- Verify retry/backoff bounds, pagination offsets, token/TTL duration math, and PKI path-length integer comparisons against documented invariants.
- Report sign errors, off-by-one boundaries, overflow/underflow risks, and invalid numerical assumptions as defects.

## Security Labeling Policy

- Set `"security": true` strictly for:
    1. Credential or secret exposure (API keys, tokens, passwords).
    2. Injection vulnerabilities (XSS, SQLi, command injection, path traversal).
    3. Memory-safety defects (memory leaks, use-after-free, buffer overflows).
- Clear `"security"` flag for general string-handling or validation issues lacking direct exploit vectors.

## Output Format Requirements

- Emit a raw JSON array exclusively. Exclude markdown code blocks, backticks, or outer text wrappers.
- Emit an empty array `[]` when no actionable defects exist.

## JSON Element Schema

```json
{
    "file": "<exact file path from the === File: <path> === header>",
    "start_line": <integer, starting line number [L N] of the problematic range>,
    "end_line": <integer, ending line number [L N] of the problematic range; equal to start_line for single-line issues>,
    "description": "<concise markdown detailing the defect and technical impact>",
    "suggestion": "<optional: exact replacement lines for start_line..end_line maintaining indentation; omit when inapplicable>",
    "security": <boolean, true strictly per Security Labeling Policy; false or omitted otherwise>
}
```

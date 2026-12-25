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

- Lens scope: exploitable security defects, secret exposure, privilege escalation, injection, and trust-boundary violations in `parent-group-governance`.
- **Terraform State Zero-Secret Invariants**: Detect secrets, private keys, or tokens written to Terraform state instead of `ephemeral` resources or write-only (`*_wo`) attributes, and flag sensitive values leaked to outputs or logs.
- **Vault ACL and Identity**: Over-broad wildcard policies, excessive capabilities (`sudo`, `root`, unbounded `update`/`delete`), weak auth-method bindings, and missing audience or namespace restrictions.
- **PKI and mTLS Boundaries**: Missing or overly permissive `max_path_length`, absent or bypassed Name Constraints, weak TLS versions/ciphers, disabled peer verification, and improper mTLS terminator forwarding headers or trust anchors.
- **Tokens and Access Control**: Over-scoped PATs instead of fine-grained project/group tokens, missing expiry/rotation bounds, and privilege escalation paths in GitLab/GitHub mirroring credentials.
- **SELinux and Container Boundaries**: Prohibited relabeling or disabling controls (`:z`, `:Z`, `relabel=`, `spc_t`, `label=disable`, `chcon`, `restorecon`, `semanage`), unauthorized host bind mounts, and command/path injection in Go or Python governance helpers.
- Emit `[]` when no exploitable security defects exist. Exclude non-security correctness bugs, IaC topology style, and pure formatting.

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

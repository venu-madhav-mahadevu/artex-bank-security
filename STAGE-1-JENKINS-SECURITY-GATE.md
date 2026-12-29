# Stage 1 — Jenkins Security Gate (before production)

**Goal:** stop the weaknesses that AI-driven attack tools look for — *before* a release
reaches production. If every build must pass these checks, then even when an attacker
later scans our systems, there is nothing weak left for them to find.

**How it works, in one line:** the Jenkins pipeline runs a set of security gates on every
release. **No build deploys until all gates pass.** If any gate fails, the build stops
automatically and the alert names the exact item to fix. Nothing weak ships.

---

## The gate list (what DevOps adds to the Jenkins pipeline)

| # | Gate | What it checks | Tool | Build fails when… | Stops ARTEX weakness |
|---|------|----------------|------|-------------------|----------------------|
| 1 | Secrets scan | No passwords, API keys or tokens in code/config | Gitleaks / TruffleHog | any real secret is found (secrets must live only in the vault) | Leaked keys (#7) |
| 2 | Exposed surface inventory | Every URL/endpoint the release exposes vs an approved list | build-time route scan | any unapproved test page, debug route or old API appears | Forgotten/side-door pages (#1, #8) |
| 3 | Default credentials & MFA | No vendor-default passwords; MFA on all admin | config scan | a default credential exists, or admin has no MFA | Weak/default login (#1) |
| 4 | Dependencies & patches | Libraries, containers, OS components | Snyk / Trivy | a Critical/High flaw with an available fix is present | Unpatched flaws |
| 5 | Infrastructure-as-Code | Cloud config: ports, storage, firewall rules | Checkov / tfsec | an open port, public storage or broad rule is found | Cloud misconfig (#5, #8) |
| 6 | Least privilege | Service accounts / keys | IAM scan | any account or key has wildcard / full access | Over-privileged apps (#10) |
| 7 | Production config | Runtime settings | config scan | debug is ON, errors are verbose, or TLS < 1.2 | Exposed debug, weak sessions (#8) |

**Also run in the same pipeline (not a single pass/fail gate, but required):**
SAST (e.g. Semgrep) to catch SQL injection (#2), auth/SAML bypass (#3), IDOR (#4) and
unsafe file upload (#6); and a short manual test checklist for the logic-only items —
payment-API limits (#9), liveness (#11) and machine-speed detection (#12) — because no
scanner can confirm those.

---

## Why these seven (plain English)

- **1 Secrets** — attackers find leaked keys in code and just log in. Keep keys out of code.
- **2 Exposed surface** — breaches come through *forgotten* pages, not the hardened app. List every route; approve it on purpose.
- **3 Default creds & MFA** — a reused/default password with no second step is the #1 way in. Block both.
- **4 Dependencies** — a known, already-patchable flaw is low-hanging fruit. Patch before shipping.
- **5 IaC** — one public bucket or open port exposes everything. Catch it in the config, not after.
- **6 Least privilege** — if a stolen key can do anything, one leak = full compromise. Scope every key down.
- **7 Prod config** — debug pages and weak TLS hand attackers free information. Ship prod-hardened.

---

## How to implement (what DevOps does)

1. Add the provided **`Jenkinsfile`** (7 stages) to the service repo.
2. Install the tools on the Jenkins agent: `gitleaks`, `trivy`, `checkov`, `tfsec`, `semgrep`.
3. Fill in **`security/approved-endpoints.txt`** with the service's real, approved routes.
4. Make the gate job a **required status check**; the **Deploy** stage runs only after all gates pass.
5. Wire the **failure alert** (email/Slack) to include the failing stage name, so the owner knows exactly what to fix.
6. Keep secrets in the vault — never in the repo (Gate 1 enforces this).

## Rollout plan (safe, staged)

1. **Today:** add the gates to **one lower-environment** pipeline in *warn* mode (report findings, don't block yet).
2. **This week:** review the findings with the dev team; fix the real ones, allow-list the intentional ones.
3. **Then:** flip the gates to *enforce* (fail the build) once the baseline is clean.
4. **Next:** roll out to the remaining services, one at a time.

Starting in warn mode means no one is blocked on day one, and the team sees the value before enforcement.

## Proof it works

In a live run, the gates **caught and named** a hardcoded `sk_live` key, a default `admin/admin`
credential, an unapproved `/admin` route, a wildcard IAM policy, `DEBUG=True`, and a weak TLS
setting — and **passed clean code**. A working reference pipeline (GitHub Actions mirror of the
same 7 gates) runs green on every push in the ARTEX reference repo.

---

*Stage 2 (the end-user "shield" — a mobile/browser tool that alerts users before an attacker
scans their device) follows as the second part of the proposal.*

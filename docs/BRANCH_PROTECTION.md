# SENTINEL — Branch Protection & Repository Setup

This document guides repository administrators through configuring branch protection rules and repository settings for the SENTINEL platform.

---

## Prerequisites

- GitHub repository created at `yourorg/sentinel`
- Admin access to the repository
- [GitHub CLI](https://cli.github.com/) installed

---

## Step 1: Push Initial Code

```bash
# Add remote
git remote add origin https://github.com/yourorg/sentinel.git

# Push main branch
git push -u origin main
```

---

## Step 2: Create Supporting Branches

```bash
# Create develop branch
git push origin main:refs/heads/develop

# Create staging branch
git push origin main:refs/heads/staging
```

---

## Step 3: Configure Branch Protection (via gh CLI)

> **Note**: Replace `:owner/:repo` with your GitHub org/repo (e.g., `myorg/sentinel`), or omit it entirely — `gh` automatically infers the repo from the current directory.

Run the following commands to set up branch protection rules:

```bash
REPO="myorg/sentinel"  # ← Change this to your org/repo

# ============================================================
# Branch: main (production)
# ============================================================
gh api repos/$REPO/branches/main/protection \
  --method PUT \
  --field required_status_checks='{
    "strict": true,
    "contexts": [
      "Helm Lint",
      "Terraform Validate",
      "Python Tests",
      "Rust Build",
      "Go Build",
      "React Frontend"
    ]
  }' \
  --field enforce_admins=true \
  --field required_pull_request_reviews='{
    "required_approving_review_count": 2,
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": true
  }' \
  --field restrictions=null \
  --silent

# ============================================================
# Branch: develop (integration)
# ============================================================
gh api repos/:owner/:repo/branches/develop/protection \
  --method PUT \
  --field required_status_checks='{
    "strict": false,
    "contexts": [
      "Python Tests",
      "Rust Build",
      "Go Build"
    ]
  }' \
  --field enforce_admins=false \
  --field required_pull_request_reviews='{
    "required_approving_review_count": 1,
    "dismiss_stale_reviews": true
  }' \
  --silent

# ============================================================
# Branch: staging (pre-release)
# ============================================================
gh api repos/:owner/:repo/branches/staging/protection \
  --method PUT \
  --field required_status_checks='{
    "strict": true,
    "contexts": [
      "Helm Lint",
      "Terraform Validate",
      "Python Tests",
      "Rust Build",
      "Go Build",
      "React Frontend",
      "Docker Build"
    ]
  }' \
  --field enforce_admins=true \
  --field required_pull_request_reviews='{
    "required_approving_review_count": 1,
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": true
  }' \
  --silent
```

---

## Step 4: Repository Settings

### Recommended Settings

| Setting | Value | Purpose |
|---|---|---|
| **Merge button** | Squash merge only | Clean commit history |
| **Allow auto-merge** | Enabled | Faster PR workflow |
| **Delete head branches** | Enabled | Keep repo clean |
| **Issue templates** | bug_report.yml, feature_request.yml | Standardized reporting |
| **Discussions** | Enabled | Community Q&A |
| **Security advisories** | Enabled | Coordinated disclosure |
| **Private vulnerability reporting** | Enabled | CVE-ready process |
| **Dependabot alerts** | Enabled | Automated vulnerability detection |
| **Dependabot security updates** | Enabled | Auto-PRs for vulnerable deps |
| **Code scanning** | Enabled (CodeQL) | Static analysis |
| **Secret scanning** | Enabled | Prevent credential leaks |

### PR Merge Requirements

```
✅ Require pull request reviews before merging
✅ Require review from Code Owners
✅ Require status checks to pass before merging
✅ Require branches to be up to date
✅ Require signed commits
✅ Require linear history
```

---

## Step 5: Verify Configuration

```bash
# Check branch protection
gh api repos/:owner/:repo/branches/main/protection | jq '.required_status_checks.contexts'

# List enabled security features
gh api repos/:owner/:repo | jq '.security_and_analysis'
```

---

## Automation Script

Save the following as `deploy/scripts/setup-repo.sh` and run after pushing the initial commit:

```bash
#!/usr/bin/env bash
# Run this from the repo root after git push
set -euo pipefail

REPO="${1:-$(gh repo view --json nameWithOwner -q '.nameWithOwner')}"

echo "Setting up branch protection for $REPO..."

# Run the gh api commands from Step 3 above
# (shortened for brevity — see full commands above)

echo "✅ Repository setup complete"
```

---

## Troubleshooting

| Problem | Solution |
|---|---|
| `gh api` returns 404 | Ensure you have admin access to the repository |
| Branch protection fails | Check that the branch exists on remote |
| Status checks not appearing | Run the CI pipeline once to register check names |
| Merge blocked by pending reviews | Request reviews from code owners |

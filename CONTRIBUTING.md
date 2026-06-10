# Contributing to SENTINEL

We welcome contributions from security researchers, government auditors, enterprise partners, and open-source contributors.

## Quick Start

```bash
# Fork and clone
git clone https://github.com/yourorg/sentinel.git
cd sentinel

# Set up development environment
make setup

# Run tests
make test

# Run all linters
make lint
```

## Development Workflow

### 1. Branch Strategy

- `main` — Production-ready code (protected)
- `develop` — Integration branch
- `feature/<name>` — New features (branch from `develop`)
- `fix/<name>` — Bug fixes (branch from `develop`)
- `hotfix/<name>` — Critical production fixes (branch from `main`)

### 2. Commit Messages

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <description>

[optional body]

[optional footer]
```

Types:
- `feat` — New feature
- `fix` — Bug fix
- `docs` — Documentation only
- `style` — Formatting, no code change
- `refactor` — Code restructuring
- `test` — Adding/updating tests
- `chore` — Build/config changes

### 3. Pull Request Process

1. Create a feature/fix branch from `develop`
2. Write or update tests (aim for 80%+ coverage)
3. Run `make lint` and `make test` — all must pass
4. Update documentation if needed
5. Create a PR against `develop`
6. Request review from at least 2 maintainers
7. Squash-merge into `develop`

### 4. Code Standards

**Python**: Follow PEP 8, type hints mandatory for all new code.
**Rust**: Follow Rustfmt defaults, no `unwrap()` in production code.
**Go**: Follow `gofmt`, use `go vet` before committing.
**C++**: Follow C++20 standard, use smart pointers over raw.
**C**: Follow C11 standard, valgrind-clean.
**Java**: Follow Google Java Style Guide.
**TypeScript**: Strict mode, no `any` types.

### 5. Testing Requirements

| Language | Framework | Minimum Coverage |
|----------|-----------|-----------------|
| Python   | pytest    | 80%             |
| Rust     | built-in  | 80%             |
| Go       | built-in  | 75%             |
| TypeScript | Vitest  | 70%             |

### 6. Security Requirements

- No hardcoded secrets or credentials
- All inputs must be validated and sanitized
- Use parameterized queries for all database operations
- Sign commits with GPG keys
- Run `trivy` scan before submitting PR

## Code of Conduct

- Be respectful and inclusive
- Focus on constructive feedback
- No harassment or discrimination
- Prioritize security and privacy

## Questions?

- Open a [Discussion](https://github.com/yourorg/sentinel/discussions)
- Email: dev@sentinel-platform.io
- Security: security@sentinel-platform.io

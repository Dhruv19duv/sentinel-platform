# Contributing to SENTINEL

Thank you for your interest in contributing to the SENTINEL cybersecurity platform.

## Getting Started

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/amazing-feature`
3. Make your changes
4. Run tests: `make test`
5. Commit with Conventional Commits: `git commit -m "feat: add amazing feature"`
6. Push and open a Pull Request

## Development Workflow

```bash
# Setup
git clone https://github.com/yourorg/sentinel.git
cd sentinel

# Install dependencies per module
make setup

# Run all tests
make test

# Start development servers
make dev
```

## Commit Convention

We use [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` — New feature
- `fix:` — Bug fix
- `docs:` — Documentation
- `test:` — Tests
- `refactor:` — Code refactoring
- `chore:` — Maintenance

## Code Standards

- **Python**: Follow PEP 8, type hints required
- **Go**: `gofmt` formatting, `go vet` clean
- **Rust**: `cargo clippy` clean, `cargo fmt`
- **TypeScript**: ESLint + Prettier, strict mode
- **Java**: Google Java style

## Pull Request Process

1. All tests must pass
2. TypeScript must compile with 0 errors
3. Code review required from at least one maintainer
4. Squash merge preferred

## Security

See [SECURITY.md](SECURITY.md) for our vulnerability disclosure policy.

# Contributing to Shakti

Thank you for your interest in contributing to Shakti!

## Getting Started

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run the checks below
5. Submit a pull request

## Development

```bash
cyrius deps                                   # stdlib + sakshi into lib/
cyrius build src/main.cyr build/shakti
cyrius test                                   # unit + property-fuzz suites
sh tests/integration/cli.sh build/shakti      # CLI + consumer bundle
cyrius lint src/*.cyr
cyrius distlib                                # dist/ must match src/
```

The toolchain version is the one pinned in `cyrius.cyml`. The format check
runs file by file; the loop is in `CLAUDE.md`, under *Cleanliness check*.

## Security

Shakti is a privilege escalation tool — security is paramount. Please review `SECURITY.md` before contributing security-sensitive changes.

## License

By contributing, you agree that your contributions will be licensed under GPL-3.0-only.

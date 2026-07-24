# Contributing to jenkins-agent-security

Thanks for your interest in improving `jenkins-agent-security`! This project is a
Jenkins shared library that scans AI agents for security weaknesses in CI.
Contributions of all kinds are welcome — bug reports, docs, new scanner
integrations, and tests.

## Getting started

1. Fork the repo and clone your fork.
2. Make sure you have **JDK 17+** installed. The Gradle wrapper is vendored, so
   you do not need a local Gradle.
3. Run the tests:

   ```bash
   ./gradlew test
   ```

## Project layout

```
vars/                   # pipeline steps (thin entrypoints)
src/dev/agentsec/       # logic classes (normalizer, models, gating, exceptions)
test/                   # JUnit tests
resources/dev/agentsec/ # bundled scanner configs
examples/               # runnable demo agents
```

- `vars/*.groovy` are Jenkins pipeline steps and are **not** part of the Gradle
  source set (they reference pipeline steps that only exist at runtime). Keep
  them thin and delegate real logic to `src/dev/agentsec/`.
- Put unit-testable logic in `src/dev/agentsec/` and cover it in `test/`.

## Making a change

1. Create a branch: `git checkout -b feat/short-description`.
2. Keep changes focused and add/adjust tests for any logic change.
3. Run `./gradlew test` and make sure it passes.
4. Use clear commit messages (e.g. `feat: add checkmarx scanner`,
   `fix: correct sarif severity mapping`).
5. Open a pull request against `main` and fill in the PR template.

## Adding a new scanner

Scanner integrations follow a consistent shape:

1. Add a `parse<Scanner>(...)` method to `ReportNormalizer` that returns
   `List<AgentFinding>`.
2. Add a `vars/agent<Scanner>Scan.groovy` step that installs/runs the tool and
   calls the normalizer.
3. Wire it into `vars/agentSecurityScan.groovy` behind a `scanners` entry.
4. Add unit tests for the parser using a captured sample report.

## Code style

- Groovy, 4-space indentation, no tabs.
- Prefer small, pure methods in `src/` so they can be unit tested.
- Avoid adding new runtime dependencies unless necessary.

## Reporting bugs / requesting features

Use the GitHub issue templates. For anything security-sensitive, follow
[SECURITY.md](SECURITY.md) instead of opening a public issue.

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE).

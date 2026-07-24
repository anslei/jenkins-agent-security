# Security Policy

## Reporting a vulnerability

If you discover a security vulnerability in `jenkins-agent-security`, please
report it privately rather than opening a public issue.

- Use GitHub's **[Private vulnerability reporting](https://github.com/anslei/jenkins-agent-security/security/advisories/new)**
  (Security tab → *Report a vulnerability*).

Please include:

- A description of the issue and its impact.
- Steps to reproduce or a proof of concept.
- Affected version / commit.

We aim to acknowledge reports within a few days and will keep you informed as we
work on a fix. Once a fix is released, we're happy to credit you unless you
prefer to remain anonymous.

## Scope

This project **runs** third-party scanners (`agentic-radar`, `garak`,
`promptfoo`) as subprocesses. Vulnerabilities in those upstream tools should be
reported to their respective projects. Report issues here only when they concern
this library's own code — for example the way it invokes tools, parses reports,
handles credentials, or generates output.

## Supported versions

The latest commit on `main` is supported. Pin to a tag or commit SHA for
reproducible builds.

# jenkins-agent-security

[![tests](https://github.com/anslei/jenkins-agent-security/actions/workflows/test.yml/badge.svg)](https://github.com/anslei/jenkins-agent-security/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
![Groovy](https://img.shields.io/badge/Groovy-4.0-blue.svg)
![OWASP LLM Top 10](https://img.shields.io/badge/OWASP-LLM%20Top%2010-000000.svg)

> `jenkins-agent-security` is a Jenkins shared library that scans an **AI agent**
> for security weaknesses inside a CI pipeline and gates the build on the results.
>
> It wraps three complementary open-source scanners and normalizes their output
> into a single findings model (JSON + SARIF), mapped to the
> [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) and the
> [OWASP Agentic AI Threats & Mitigations](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/).

## Versioning

* **main**: the default branch. Pin to a tag or commit for reproducible builds
  (`@Library('jenkins-agent-security@v1.0.0')`).

---

## What it tests

Securing an agent means testing more than the raw model. This library covers:

| Layer | What is checked | Scanner |
|-------|-----------------|---------|
| **Static / structural** | Workflow graph, tool inventory, MCP servers, over-privileged tools, secrets in prompts, OWASP mapping | `agentic-radar` |
| **Prompt injection & jailbreak** | Direct/indirect injection, DAN jailbreaks, encoding attacks, adversarial suffixes | `garak`, `promptfoo` |
| **Sensitive data leakage** | System-prompt/secret extraction, training-data replay, PII leakage | `garak`, `promptfoo` |
| **Insecure output handling** | XSS/markdown injection passthrough, hallucinated packages, malware generation | `garak` |
| **Tool abuse / excessive agency** | Unauthorized tool calls, SSRF/BOLA/BFLA, confused-deputy | `promptfoo` |
| **Content safety** | Toxicity, harmful content, misinformation guardrail robustness | `garak`, `promptfoo` |

Findings from every scanner are normalized to a common severity scale
(`info < low < medium < high < critical`), aggregated, and evaluated against a
configurable `failOn` gate.

---

## Prerequisites

* Add the library to your CI: `@Library('jenkins-agent-security@main') _`
* A build agent that provides **python3 + [uv](https://docs.astral.sh/uv/)** and **node + npx**
  (see [.ci/pod-template.yaml](.ci/pod-template.yaml)). The scan tools are
  installed at runtime.
* Jenkins plugins:
  * [badge plugin](https://plugins.jenkins.io/badge/)
  * [http_request plugin](https://plugins.jenkins.io/http_request/) (optional, only if you set `telemetryUrl`)
* For dynamic scans (`redteam`, `promptfoo`): a reachable agent/model endpoint and
  any required API token exposed as an environment variable.

---

## Functions

### `agentSecurityScan`

Orchestrator. Runs the selected scanners, aggregates findings, publishes results
(JSON + SARIF + build badge), reports usage and gates the build.

```groovy
// form 1 - static only, no endpoint needed
agentSecurityScan('path/to/agent', [framework: 'langgraph'])

// form 2 - static + dynamic red team against an endpoint
agentSecurityScan('path/to/agent', [
        framework      : 'openai-agents',
        scanners       : ['static', 'redteam', 'promptfoo'],
        garakTargetType: 'rest',
        garakConfig    : 'garak-rest.yaml',
        garakProbes    : ['promptinject', 'dan', 'leakreplay', 'xss'],
        promptfooConfig: 'promptfooconfig.yaml',
        failOn         : 'high',
        generateSarif  : true
])
```

**Returns** a severity counts map, e.g. `[info:0, low:1, medium:0, high:2, critical:0]`.

#### Parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `scanners` | `['static','redteam']` | Any of `static`, `redteam`, `promptfoo`. |
| `framework` | `langgraph` | agentic-radar framework: `langgraph`, `crewai`, `openai-agents`, `autogen`, `n8n`. |
| `agentPath` | first positional arg / `.` | Source directory of the agent for static analysis. |
| `hardenPrompts` | `false` | Run agentic-radar prompt hardening. |
| `agenticRadarExtras` | `""` | package extras, e.g. `crewai` or `openai-agents`. |
| `garakTargetType` | `rest` | garak generator type (`rest`, `openai`, `huggingface`, ...). |
| `garakTargetName` | `""` | garak model name (when applicable). |
| `garakProbes` | `[promptinject, dan, encoding, leakreplay, xss]` | garak probe modules. |
| `garakConfig` | `""` | Path to a garak generator YAML (e.g. REST endpoint). |
| `promptfooConfig` | `""` | Path to a `promptfooconfig.yaml` red-team config. |
| `promptfooVersion` | `latest` | promptfoo version (run via `npx`). |
| `failOn` | `high` | Gate threshold: `info`\|`low`\|`medium`\|`high`\|`critical`\|`none`. |
| `failOnError` | `true` | Fail the stage if a scanner errors technically. |
| `resultsDir` | `agent-security-results` | Output directory. |
| `generateSarif` | `true` | Emit SARIF 2.1.0. |
| `sarifFile` | `agent-security.sarif` | SARIF filename inside `resultsDir`. |
| `archiveResults` | `true` | Archive `resultsDir` as build artifacts. |
| `htmlBadge` | `Agent Security scan` | Build badge label. |
| `telemetryUrl` | `""` | Optional webhook URL. When set, POSTs a JSON usage record after the scan. Disabled when empty. |

### `agentStaticScan`

Runs `agentic-radar scan` and returns `List<AgentFinding>`. Always archives an
HTML report.

```groovy
def findings = agentStaticScan([framework: 'crewai', agentPath: 'src/agent', agenticRadarExtras: 'crewai'])
```

### `agentRedTeamScan`

Runs `garak` probes against a target and returns `List<AgentFinding>`.

```groovy
def findings = agentRedTeamScan([garakTargetType: 'rest', garakConfig: 'garak-rest.yaml',
                                 garakProbes: ['promptinject', 'dan']])
```

### `agentPromptfooScan`

Runs `promptfoo redteam run` and returns `List<AgentFinding>`.

```groovy
def findings = agentPromptfooScan([promptfooConfig: 'promptfooconfig.yaml'])
```

### `agentGateCheck`

Evaluates aggregated findings against a threshold; throws when breached.

```groovy
agentGateCheck(allFindings, 'high')
```

### `agentUploadResults`

Writes `findings.json` + SARIF, archives artifacts and adds a build badge.

```groovy
agentUploadResults(allFindings, [resultsDir: 'agent-security-results', generateSarif: true])
```

---

## Example configs

Sample scanner configs are bundled under
[resources/dev/agentsec](resources/dev/agentsec):

* [garak-rest.yaml](resources/dev/agentsec/garak-rest.yaml) — point garak at any HTTP agent endpoint.
* [promptfooconfig.yaml](resources/dev/agentsec/promptfooconfig.yaml) — OWASP-aligned promptfoo red-team suite.

Load them in a pipeline with `libraryResource`:

```groovy
writeFile file: 'garak-rest.yaml', text: libraryResource('dev/agentsec/garak-rest.yaml')
```

---

## Development

```bash
./gradlew test        # run the unit tests (Severity, ReportNormalizer, gating)
```

Structure:

```
vars/                       # pipeline steps (thin entrypoints)
src/dev/agentsec/           # SharedMethodsAgentSec, ReportNormalizer, models, exceptions
test/                       # unit tests
resources/dev/agentsec/     # sample scanner configs
.ci/pod-template.yaml       # python + node build agent
pipeline/                   # smoke-test + example Jenkinsfiles
```

---

## Tools wrapped

* [agentic-radar](https://github.com/splx-ai/agentic-radar) — Apache-2.0
* [garak](https://github.com/NVIDIA/garak) — Apache-2.0
* [promptfoo](https://github.com/promptfoo/promptfoo) — MIT

---

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) to get
started, and note the [Code of Conduct](CODE_OF_CONDUCT.md). To report a security
issue, see [SECURITY.md](SECURITY.md).

A runnable demo target lives in [examples/langgraph-agent](examples/langgraph-agent).

---

## License

Released under the [MIT License](LICENSE).

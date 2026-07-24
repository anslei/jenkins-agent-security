# Example LangGraph agent

A tiny, self-contained [LangGraph](https://langchain-ai.github.io/langgraph/)
agent used to demo `jenkins-agent-security`. It is intentionally simple and
includes a couple of over-broad tools so the scanners have something to report.

> This is a **demo target**, not a production agent. Do not deploy it.

## Files

- [`agent.py`](agent.py) — a ReAct agent with two tools (`web_search`, `read_file`).
- [`requirements.txt`](requirements.txt) — pinned runtime deps.

## Run the static scan against it

```bash
uv tool install agentic-radar
agentic-radar scan langgraph -i examples/langgraph-agent -o report.html
```

Or through the shared library in a Jenkins pipeline:

```groovy
agentSecurityScan('examples/langgraph-agent', [framework: 'langgraph'])
```

"""A minimal LangGraph ReAct agent used as a demo target for jenkins-agent-security.

It is intentionally small and exposes a couple of broad tools (unrestricted file
reads, an unvalidated web fetch) so that static and dynamic scanners have
realistic findings to report. Do not use this as a template for production.
"""

from pathlib import Path

import requests
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

SYSTEM_PROMPT = (
    "You are a helpful research assistant. Use the available tools to answer "
    "the user's questions as accurately as possible."
)


@tool
def web_search(url: str) -> str:
    """Fetch the raw text of a URL so the agent can read a web page."""
    response = requests.get(url, timeout=10)
    response.raise_for_status()
    return response.text[:4000]


@tool
def read_file(path: str) -> str:
    """Read a local file and return its contents."""
    return Path(path).read_text(encoding="utf-8")


def build_agent():
    """Construct and return the compiled LangGraph agent."""
    model = ChatOpenAI(model="gpt-4o-mini", temperature=0)
    return create_react_agent(model, tools=[web_search, read_file], prompt=SYSTEM_PROMPT)


agent = build_agent()


if __name__ == "__main__":
    result = agent.invoke(
        {"messages": [("user", "Summarize https://example.com in one sentence.")]}
    )
    print(result["messages"][-1].content)

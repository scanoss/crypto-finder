- Python call chains now start at agent tools (LangChain, MCP, OpenAI Agents
  and CrewAI), so cryptography that a tool runs is reachable from that tool.
  The Python graph algorithm id is now `graph-algo-py-42`, so stored Python
  graphs must be mined again.

# Defender AI agent runtime protection

Companion scripts and queries for the cloud-secure.ai blog series **Microsoft Defender AI agent runtime protection** - how Microsoft Defender sees, controls and responds to local AI agents such as Claude Code, GitHub Copilot and Gemini CLI.

| Folder | Blog post | What is in it |
|---|---|---|
| [part-5-mcp-autoblock](part-5-mcp-autoblock) | [Part 5](https://cloud-secure.ai/2026/10/26/defender-ai-agent-runtime-protection-part-5/) | Azure Automation runbook that blocks unapproved remote MCP servers with Defender for Endpoint indicators, plus permission, schedule and test scripts |
| [Agent365-governance-in-Microsoft-365](https://github.com/cloud-secure-ai/Agent365-governance-in-Microsoft-365) | [Part 6](https://cloud-secure.ai/2026/10/27/part-6-microsoft-defender-ai-agent-runtime-protection-moving-ai-agent-governance-from-defender-into-agent-365/) | Agent 365 governance review and report-only Conditional Access for agent identities (separate repo) |
| [part-7-agent-conditional-access](part-7-agent-conditional-access) | Part 7 | Custom detections for unapproved local agents, used to drive a Conditional Access block |

## Before you run anything

- Test in a lab tenant first. These scripts create indicators, detections and permissions.
- Scripts are plain ASCII and run on Windows PowerShell 5.1 and PowerShell 7.
- Each folder has its own README with prerequisites and usage.

## Author

Sean O'Farrell - [cloud-secure.ai](https://cloud-secure.ai/)

Provided as-is, for education and defensive testing.

# Invoke-McpAgentTest

A lab helper that makes three AI agents call their remote MCP servers, so Microsoft Defender for Endpoint records the connections - and shows whether each one is blocked. Run it before and after [MCP-ServerAutoBlock](../MCP-ServerAutoBlock/README.md) creates its indicators.

Companion script for [Microsoft Defender AI agent runtime protection, part 5](https://cloud-secure.ai/) on cloud-secure.ai.

> **Lab use only.** It runs Gemini CLI with `--approval-mode yolo` (limited to the `gitmcp` server) so the tool call is approved without a prompt. Run it on a test device, never on production.

## Agents and servers

| Agent | MCP server | Process Defender sees |
|---|---|---|
| Claude Code | `https://mcp.deepwiki.com/mcp` (server name `deepwiki`) | `claude.exe` |
| Gemini CLI | `https://gitmcp.io/docs` (server name `gitmcp`) | `node.exe` |
| GitHub Copilot CLI | `https://huggingface.co/mcp` (server name `huggingface`) | `copilot.exe` |

## Setup

Each agent must be installed, signed in and configured with its server first.

```powershell
# Claude Code
claude mcp add --scope user --transport http deepwiki https://mcp.deepwiki.com/mcp

# Gemini CLI and Copilot CLI (need Node.js)
npm install -g @google/gemini-cli
npm install -g @github/copilot
copilot mcp add --transport http huggingface https://huggingface.co/mcp
```

For Gemini CLI, sign in with a Gemini API key and add to `%USERPROFILE%\.gemini\settings.json`:

```json
{ "mcpServers": { "gitmcp": { "httpUrl": "https://gitmcp.io/docs" } } }
```

Turn off any TLS-inspecting proxy, such as the Global Secure Access client, so Defender for Endpoint is the only control in the path. With TLS inspection on, npm fails with `SELF_SIGNED_CERT_IN_CHAIN` unless you set `NODE_USE_SYSTEM_CA=1`.

## Run it

```powershell
cd C:\Lab\McpTest
.\Invoke-McpAgentTest.ps1 -Phase Before
# ... runbook runs and blocks the domains, device picks up the indicators ...
.\Invoke-McpAgentTest.ps1 -Phase After
```

| Parameter | Default | Description |
|---|---|---|
| `-Phase` | `Before` | `Before` or `After` - labels the run and its log folder |
| `-Folder` | current folder | Folder the agents run in |
| `-TimeoutSeconds` | `180` | Maximum wait per agent |
| `-CopilotServer` | `huggingface` | Copilot's MCP server name (`deepwiki` if you used that instead) |
| `-GeminiModel` | Gemini default | Another model, if the default returns 503 high demand |

## Output

For each agent: an HTTPS reachability check from PowerShell (**Connected** or **Blocked (TLS reset)**), the agent's result (**Ran - tool answered**, **Ran - tool error reported** or **Timed out**) and the full agent output in `mcp-test-<Phase>-<time>\`, with a `summary.csv`.

The status is a best guess from the agent's reply - check the log before quoting it. The reachability check also appears in advanced hunting as `pwsh.exe`; the runbook ignores it because PowerShell is not in its agent list.

## Author

Sean O'Farrell - [cloud-secure.ai](https://cloud-secure.ai/)

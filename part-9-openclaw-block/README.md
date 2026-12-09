# Part 9: can Agent 365 stop an unapproved AI agent?

Companion files for [Microsoft Defender AI agent runtime protection, part 9](https://cloud-secure.ai/2026/12/08/defender-ai-agent-runtime-protection-part-9/) on cloud-secure.ai.

When you block OpenClaw on the Agent 365 **Shadow AI** page, Agent 365 creates an Intune profile, **A365 - Block OpenClaw**, with two outbound Windows Firewall rules for node.exe. These scripts check that block on a test device.

## Scripts

| Script | What it does | Changes anything? |
|---|---|---|
| `Watch-NodeBlockRule.ps1` | Checks the active firewall store every 30 seconds and logs when the node.exe rules arrive, or with `-WaitForRemoval`, when they are gone. | No, read-only |
| `Test-NodeOutbound.ps1` | Makes one HTTPS request with node.exe and one with curl.exe. `ERR EACCES` from node.exe means the block is working. Test a copy of node.exe elsewhere with `-NodePath`. | No |

Both work in Windows PowerShell 5.1 and PowerShell 7. Run them as the user who runs the agent.

```powershell
.\Watch-NodeBlockRule.ps1 -LogPath C:\Contoso\block-timing.log
.\Test-NodeOutbound.ps1 -NodePath 'C:\Contoso\nodetest\node.exe'
```

## What to watch

- The profile is assigned to **All devices** when it is created. Rescope it to a pilot group in Intune before it reaches production devices.
- The block stops every Node.js tool on the device reaching the internet, not just OpenClaw.
- The rules match two paths: `%ProgramFiles%\nodejs\node.exe` and `%LOCALAPPDATA%\Programs\node\node.exe`. The second is expanded for the service account that applies the rule, so per-user installs are not covered. A copy of node.exe in another folder is not blocked. Keep a Defender detection as the second layer (see [Part 7](../part-7-agent-conditional-access)).
- Do not test with `npm view`: npm serves cached data when the request fails, so the block can look broken.
- In the lab the rules took up to an hour to arrive and about 20 minutes to go after the assignment was removed.

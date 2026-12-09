# Part 10: the identities nobody watches

Companion files for [Microsoft Defender AI agent runtime protection, part 10](https://cloud-secure.ai/2026/12/08/defender-ai-agent-runtime-protection-part-10/) on cloud-secure.ai: protecting service principals with Microsoft Entra Workload ID Premium.

## Scripts

| Script | What it does | Changes anything? |
|---|---|---|
| `Get-EnterpriseAppUsage.ps1` | Lists every enterprise app (service principal), joins it to service principal sign-in activity, and reports active, inactive and never-seen apps, by owner (Microsoft, your tenant, third party), plus how many Conditional Access for workload identities can protect. Writes a CSV. | No, read-only |
| `Test-WorkloadIdentityAccess.ps1` | Requests a Microsoft Graph token as a test app with its client secret, and reports whether the token was issued or refused by Conditional Access. Never shows the secret or the token. | No |

Both work in Windows PowerShell 5.1 and PowerShell 7.

### Get-EnterpriseAppUsage.ps1

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Connect-MgGraph -Scopes Application.Read.All, AuditLog.Read.All
.\Get-EnterpriseAppUsage.ps1 -InactiveDays 90 -OutputPath C:\Reports
```

- Needs the Reports Reader, Security Reader or Security Administrator role to read sign-in activity.
- Uses the Microsoft Graph beta report `servicePrincipalSignInActivities`, which Microsoft documents as preview. Last activity can include partial sign-ins, so read "Active" as "seen recently".
- Microsoft first-party apps are left out of the summary counts unless you add `-IncludeMicrosoftApps`. They are always in the CSV.
- `CAEligible` marks apps owned by your tenant with a single-tenant sign-in audience. Conditional Access for workload identities does not cover Microsoft apps, third-party SaaS, multitenant apps or managed identities.

### Test-WorkloadIdentityAccess.ps1

```powershell
.\Test-WorkloadIdentityAccess.ps1 -TenantId contoso.onmicrosoft.com -ClientId <application (client) ID>
```

Use a dedicated single-tenant test app registration with a client secret and no permissions you care about. Run it from inside and outside your named location, and before and after confirming the app compromised in ID Protection. Each attempt also appears in **Entra > Sign-in logs > Service principal sign-ins**.

## Optional: simulate a leaked secret

Microsoft documents this simulation in [Simulate risk detections in ID Protection](https://learn.microsoft.com/entra/id-protection/howto-identity-protection-simulate-risk). It raises a **Leaked Credentials** workload identity detection.

1. Sign in to the Microsoft Entra admin center as at least a Security Administrator.
2. **Entra ID > App registrations > New registration**: create a throwaway app. Do not reuse a real one.
3. **Certificates & secrets > New client secret**. Copy the value: you cannot see it again.
4. Note the tenant ID and application (client) ID from **Overview**.
5. **Enterprise apps > (the app) > Properties**: set **Enabled for users to sign-in** to **No**.
6. Create a **public** GitHub repository and commit a .txt file containing:

   ```
   "AadClientId": "<application ID>",
   "AadSecret": "<secret value>",
   "AadTenantDomain": "<tenant>.onmicrosoft.com",
   "AadTenantId": "<tenant ID>",
   ```

7. After about eight hours, check **ID Protection > Dashboard > Risk detections > Workload identity detections**. The detection includes the URL of your commit.

### Clean up afterwards

Microsoft's steps stop at the detection. Then:

- delete the client secret,
- delete the public repository or the committed file,
- delete the throwaway app registration.

Never run this with a real app, or with a secret that has any permissions.

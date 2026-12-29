# Deployment guidance

> Cost note: these rules are queries. Running them needs a Microsoft
> Sentinel workspace with the relevant data connectors enabled, and log
> ingestion/retention in Log Analytics is billed by Microsoft. Nothing in
> this repository deploys anything or spends money on its own — you choose
> the workspace and review the template before applying it.

## Prerequisites (data connectors)

| Rule | Connector / diagnostic setting | Table |
|---|---|---|
| Impossible travel | Microsoft Entra ID | `SigninLogs` |
| MFA fatigue | Microsoft Entra ID | `SigninLogs` |
| Privilege escalation | Microsoft Entra ID | `AuditLogs` |
| Public storage exposure | Azure Activity | `AzureActivity` |
| Anomalous AKS API | AKS diagnostic settings → Log Analytics (`kube-audit`) | `AzureDiagnostics` (or `AKSControlPlane`) |
| Key Vault anomaly | Key Vault diagnostic settings (`AuditEvent`, resource-specific) | `AZKVAuditLogs` |

Before enabling any rule, run its query manually in the workspace over a
week of data, confirm the column names match your tenant's schema, and
tune the thresholds/allow-lists in the header notes.

## Option A — create rules in the Sentinel portal

1. Sentinel → Analytics → Create → Scheduled query rule.
2. Paste the `.kql` file contents (header comments are fine to keep).
3. Set severity, tactics, and techniques from the header; set the query
   frequency/period from the "Suggested schedule" line.
4. Map entities (Account: `UserPrincipalName`; IP: `IPAddress` /
   `CallerIpAddress`; Azure resource: `ResourceId`) where the rule
   projects those columns.
5. Enable incident creation and grouping to taste, then save.

## Option B — deploy with the Bicep template

[`infra/sentinel-analytic-rules.bicep`](../infra/sentinel-analytic-rules.bicep)
creates the six scheduled analytic rules against an existing Sentinel
workspace, loading each query from `detections/` with `loadTextContent`
so the `.kql` files stay the single source of truth.

```bash
# Review first — this creates live analytic rules in your workspace.
az deployment group create \
  --resource-group <sentinel-resource-group> \
  --template-file infra/sentinel-analytic-rules.bicep \
  --parameters workspaceName=<sentinel-workspace-name>
```

Notes:

- The template has **not** been deployed against a live workspace by the
  author; validate with `az deployment group what-if` and in a test
  workspace first. Sentinel API versions and required properties evolve.
- Rules are created **enabled** with incident creation on. If you prefer
  to observe first, set `enabled: false` in the template, deploy, run the
  queries manually, then enable.
- Entity mappings are intentionally left out of the template because the
  right mapping depends on your workspace; add them per Option A step 4.
- Re-running the deployment updates rules in place (deterministic GUID
  names per rule), so threshold changes in the `.kql` files flow through.

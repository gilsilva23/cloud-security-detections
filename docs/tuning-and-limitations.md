# Tuning and limitations

## Honest scope

- These rules are validated **offline**: static header/table checks plus
  Python re-implementations of each rule's core logic against synthetic
  fixtures (`tests/test_detections.py`). They have **not** been run
  against a live Microsoft Sentinel workspace, so KQL syntax, column
  names, and result codes must be confirmed in your tenant before paging
  anyone. Table and column names follow Microsoft's documented schemas
  for `SigninLogs`, `AuditLogs`, `AzureActivity`, AKS `kube-audit`
  diagnostics, and `AZKVAuditLogs`.
- Detection is a safety net, not a control. Pair every rule with the
  preventive control in its playbook (Conditional Access, PIM, Azure
  Policy, least-privilege RBAC, private endpoints).

## Per-rule tuning

- **Impossible travel:** VPN/proxy egress and mobile NAT are the top
  false-positive sources. Allow-list known egress IPs, exclude service
  accounts, and consider gating on sign-in risk. IP geolocation is
  approximate.
- **Privilege escalation:** allow-list identity-team admins and approved
  automation; correlate with change tickets. Keep the privileged-role
  list aligned with your Tier-0 definition.
- **Public storage:** allow-list approved public-content accounts with a
  named owner. The request body is not present in every `AzureActivity`
  record, so back this with Azure Policy deny + Defender for Storage.
- **AKS API:** allow-list GitOps/CI controller identities by exact
  username; keep human access alerting. `kube-audit` volume can be
  large — watch ingestion cost, or use `kube-audit-admin` and accept the
  narrower coverage. Resource-specific mode uses `AKSControlPlane`
  instead of `AzureDiagnostics` (variant noted in the rule).
- **Key Vault:** baseline distinct-secret counts per identity for a week
  before setting the threshold; deployment pipelines legitimately bulk-
  read at startup. Only secret names are logged, never values.
- **MFA fatigue:** denial result codes/descriptions vary by method and
  tenant. Validate the codes in the rule against your own `SigninLogs`
  and add the exact ones you observe before enabling paging.

## Known gaps

- No entity mappings in the Bicep template (add per workspace).
- No SOAR automation — response steps are manual playbooks by design;
  automate only after the detections are trusted.
- Rules cover Entra ID, Azure control plane, AKS, and Key Vault. They do
  not cover Defender for Endpoint/Office signals, AWS/GCP, or network
  telemetry.

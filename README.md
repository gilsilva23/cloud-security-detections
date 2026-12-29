# Cloud Security Detections

Microsoft Sentinel / Defender detection pack: six KQL analytic rules for
Entra ID, Azure control plane, AKS, and Key Vault — each mapped to MITRE
ATT&CK, shipped with synthetic sample data, offline tests, tuning notes,
and an incident-response playbook.

**Author:** Gil Silva, former Microsoft Cloud Security Engineer (Azure
Government Cloud).

## Why this exists

Prevention fails eventually: a phished password, an over-privileged role
grant, a storage account opened to the internet. This pack is the
detection layer for the environments in my other projects
([aks-secure-baseline](https://github.com/gilsilva23/aks-secure-baseline),
[kubernetes-security-lab](https://github.com/gilsilva23/kubernetes-security-lab),
[secure-cicd-aks](https://github.com/gilsilva23/secure-cicd-aks)) — the
queries a SOC would actually run, with the response steps attached.

## Detections

| Rule | Data source | MITRE ATT&CK | Severity |
|---|---|---|---|
| [Impossible travel / atypical sign-in](detections/impossible-travel-atypical-signin.kql) | `SigninLogs` | Initial Access, Persistence — T1078.004 Valid Accounts: Cloud Accounts | Medium |
| [Entra privilege escalation](detections/entra-privilege-escalation-role-assignment.kql) | `AuditLogs` | Privilege Escalation, Persistence — T1098 Account Manipulation | High |
| [Public storage exposure change](detections/public-storage-exposure-change.kql) | `AzureActivity` | Defense Evasion — T1562.007; Collection — T1530 | High |
| [Anomalous AKS / Kubernetes API activity](detections/anomalous-aks-kubernetes-api.kql) | `AzureDiagnostics` (`kube-audit`) | Credential Access — T1552.007; Execution — T1610 | Medium |
| [Key Vault secret access anomaly](detections/key-vault-secret-access-anomaly.kql) | `AZKVAuditLogs` | Credential Access — T1552; Collection — T1530 | Medium |
| [MFA fatigue / push denials](detections/mfa-fatigue-push-denials.kql) | `SigninLogs` | Credential Access — T1621 MFA Request Generation | High |

Every rule file carries a header with purpose, data sources, ATT&CK
mapping, severity, tuning notes, and a suggested schedule.

## Repository layout

```
detections/   Six KQL analytic rules (one file per rule)
fixtures/     Synthetic sample logs (fake users, documentation IPs, no secrets)
tests/        Offline validation: header/static checks + fixture logic checks
docs/         IR playbooks, deployment guidance, tuning & limitations
infra/        Bicep template to create the rules in a Sentinel workspace
```

## Run the tests

No Azure subscription, no Sentinel workspace, no cost:

```bash
python3 -m unittest discover -s tests -v
```

The tests verify that every rule file exists with a complete header and
ATT&CK mapping, that each query references the table its header claims,
and that Python re-implementations of each rule's core logic fire on the
malicious fixture patterns and stay quiet on the benign ones.

**Honest limits:** the rules are tested against fixtures and static
validation, **not** against a live Sentinel workspace. KQL syntax, column
names, and MFA result codes must be confirmed in your tenant before you
page anyone — see [docs/tuning-and-limitations.md](docs/tuning-and-limitations.md).

## Deploy

Two options, both in [docs/deployment.md](docs/deployment.md): paste each
query into a scheduled analytic rule in the Sentinel portal, or deploy
[`infra/sentinel-analytic-rules.bicep`](infra/sentinel-analytic-rules.bicep)
against an existing workspace. Running Sentinel and ingesting logs is
billed by Microsoft; nothing here deploys or spends anything by itself.

## Respond

[docs/incident-response-playbooks.md](docs/incident-response-playbooks.md)
has a triage path per detection: confirm, contain, scope, fix.

## Related projects

- [aks-secure-baseline](https://github.com/gilsilva23/aks-secure-baseline) — secure-by-default AKS in Bicep
- [kubernetes-security-lab](https://github.com/gilsilva23/kubernetes-security-lab) — hands-on Kubernetes hardening
- [secure-cicd-aks](https://github.com/gilsilva23/secure-cicd-aks) — scanned, signed images deployed to AKS

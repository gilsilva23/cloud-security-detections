// Microsoft Sentinel scheduled analytic rules for this detection pack.
//
// Creates the six rules in ../detections against an EXISTING Sentinel
// workspace. Queries are loaded from the .kql files so they stay the
// single source of truth. Review docs/deployment.md before deploying —
// this template has not been deployed against a live workspace by the
// author; validate with `az deployment group what-if` first.

@description('Name of the existing Log Analytics workspace with Microsoft Sentinel enabled.')
param workspaceName string

@description('Create rules enabled (true) or disabled for observation first (false).')
param rulesEnabled bool = true

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

var rules = [
  {
    name: 'impossible-travel-atypical-signin'
    displayName: 'Impossible travel / atypical sign-in'
    description: 'Successful Entra ID sign-in that is physically implausible after the previous sign-in.'
    severity: 'Medium'
    query: loadTextContent('../detections/impossible-travel-atypical-signin.kql')
    queryFrequency: 'PT1H'
    queryPeriod: 'PT2H'
    tactics: ['InitialAccess', 'Persistence']
    techniques: ['T1078.004']
  }
  {
    name: 'entra-privilege-escalation-role-assignment'
    displayName: 'Entra ID privilege escalation — privileged role assignment'
    description: 'Assignment of a high-privilege Entra ID directory role.'
    severity: 'High'
    query: loadTextContent('../detections/entra-privilege-escalation-role-assignment.kql')
    queryFrequency: 'PT15M'
    queryPeriod: 'PT1H'
    tactics: ['PrivilegeEscalation', 'Persistence']
    techniques: ['T1098']
  }
  {
    name: 'public-storage-exposure-change'
    displayName: 'Public storage exposure change'
    description: 'Storage account write allowing anonymous blob access or opening the firewall to all networks.'
    severity: 'High'
    query: loadTextContent('../detections/public-storage-exposure-change.kql')
    queryFrequency: 'PT15M'
    queryPeriod: 'PT1H'
    tactics: ['DefenseEvasion', 'Collection']
    techniques: ['T1562.007', 'T1530']
  }
  {
    name: 'anomalous-aks-kubernetes-api'
    displayName: 'Anomalous AKS / Kubernetes API activity'
    description: 'High-risk Kubernetes API actions in AKS: secret reads, pod exec, RBAC changes, workload deletion.'
    severity: 'Medium'
    query: loadTextContent('../detections/anomalous-aks-kubernetes-api.kql')
    queryFrequency: 'PT15M'
    queryPeriod: 'PT1H'
    tactics: ['CredentialAccess', 'Execution']
    techniques: ['T1552.007', 'T1610']
  }
  {
    name: 'key-vault-secret-access-anomaly'
    displayName: 'Key Vault secret access anomaly'
    description: 'Caller reading an unusually large number of distinct Key Vault secrets in a short window.'
    severity: 'Medium'
    query: loadTextContent('../detections/key-vault-secret-access-anomaly.kql')
    queryFrequency: 'PT15M'
    queryPeriod: 'PT1H'
    tactics: ['CredentialAccess', 'Collection']
    techniques: ['T1552', 'T1530']
  }
  {
    name: 'mfa-fatigue-push-denials'
    displayName: 'MFA fatigue — repeated push denials'
    description: 'Repeated MFA push denials for one user in a short window (push-bombing signature).'
    severity: 'High'
    query: loadTextContent('../detections/mfa-fatigue-push-denials.kql')
    queryFrequency: 'PT10M'
    queryPeriod: 'PT30M'
    tactics: ['CredentialAccess']
    techniques: ['T1621']
  }
]

resource analyticRules 'Microsoft.SecurityInsights/alertRules@2023-11-01' = [
  for rule in rules: {
    scope: workspace
    name: guid(workspace.id, rule.name)
    kind: 'Scheduled'
    properties: {
      displayName: rule.displayName
      description: rule.description
      severity: rule.severity
      enabled: rulesEnabled
      query: rule.query
      queryFrequency: rule.queryFrequency
      queryPeriod: rule.queryPeriod
      triggerOperator: 'GreaterThan'
      triggerThreshold: 0
      suppressionDuration: 'PT5H'
      suppressionEnabled: false
      tactics: rule.tactics
      techniques: rule.techniques
      incidentConfiguration: {
        createIncident: true
        groupingConfiguration: {
          enabled: false
          reopenClosedIncident: false
          lookbackDuration: 'PT5H'
          matchingMethod: 'AllEntities'
        }
      }
    }
  }
]

output ruleNames array = [for rule in rules: rule.displayName]

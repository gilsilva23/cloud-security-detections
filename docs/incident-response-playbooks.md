# Incident response playbooks

One short triage path per detection. The pattern is the same every time:
confirm it's real, contain the identity or resource, scope what else the
actor touched, then fix the gap that let it happen. Times and owners are
yours to set — these are starting points, not a substitute for your IR plan.

## 1. Impossible travel / atypical sign-in

1. **Confirm.** Pull the user's sign-ins for ±24h (`SigninLogs`): device,
   app, IP, risk level, Conditional Access result. Check for VPN/proxy
   egress that explains the second location.
2. **Ask.** Contact the user out-of-band (not via the possibly compromised
   account): "Did you sign in from \<city\> at \<time\>?"
3. **Contain if unconfirmed.** Revoke refresh tokens / sign-in sessions,
   force password reset + MFA re-registration, and block the source IP in
   Conditional Access if it is clearly hostile.
4. **Scope.** Audit role assignments, inbox rules, app consents, and
   resource changes by that user since the first anomalous sign-in.
5. **Fix.** Require phishing-resistant MFA and risk-based Conditional
   Access for privileged users; review token-protection policies.

## 2. Entra ID privilege escalation (role assignment)

1. **Confirm.** Who assigned what to whom, and is there a matching change
   ticket or PIM activation? An unfamiliar actor is the red flag.
2. **Contain.** Remove the role assignment immediately if unapproved;
   disable the target account if it was newly created or is unfamiliar.
3. **Scope.** Everything the actor and target did since the assignment:
   `AuditLogs`, `AzureActivity`, further role grants, app registrations
   and credentials added, Conditional Access changes.
4. **Fix.** Restrict who can assign privileged roles, require PIM with
   approval for Tier-0 roles, and alert on the actor allow-list drifting.

## 3. Public storage exposure change

1. **Confirm.** Check the storage account's current settings
   (`allowBlobPublicAccess`, network rules, container ACLs) — the log says
   what was requested; verify what is true now.
2. **Contain.** Set `allowBlobPublicAccess` to false and the firewall
   default action to Deny unless the account is an approved public host.
3. **Scope.** Storage analytics / Defender for Storage: was anything read
   anonymously while it was open, and what data classification lives in
   those containers? Involve your privacy/legal process if regulated data
   was exposed.
4. **Fix.** Azure Policy deny for public blob access, private endpoints
   for data accounts, and an allow-list with named owners for exceptions.

## 4. Anomalous AKS / Kubernetes API activity

1. **Confirm.** Identify the username: human, workload identity, or
   controller? Correlate with deployments and change records.
2. **Contain.** For an unapproved human identity, revoke cluster access
   (Entra group / RBAC binding) and rotate any Secrets that were read.
   For a compromised workload, isolate the namespace with network policy
   and scale the workload down.
3. **Scope.** Full kube-audit trail for that identity: other secrets,
   exec sessions, RBAC changes, new pods/daemonsets (persistence).
4. **Fix.** Least-privilege RBAC (no standing `secrets get` for humans),
   just-in-time cluster admin, Pod Security Standards, and Defender for
   Containers runtime alerts alongside this rule.

## 5. Key Vault secret access anomaly

1. **Confirm.** Is the identity a known workload doing a bulk load, or a
   human / unfamiliar app reading broadly? Check the vault's RBAC
   assignments and recent grants.
2. **Contain.** Disable the identity's vault access (remove role
   assignment / access policy) if unapproved; rotate the secrets that
   were read — assume they are compromised.
3. **Scope.** Which secret names were read, from which IPs, and whether
   the same identity touched other vaults or subscriptions.
4. **Fix.** Per-workload vaults or per-secret RBAC scope, managed
   identities instead of shared app secrets, private endpoints, and
   purge protection + soft delete on every vault.

## 6. MFA fatigue (repeated push denials)

1. **Confirm.** Contact the user out-of-band immediately: repeated
   denials usually mean the attacker has the password and is bombing.
2. **Contain.** Force a password reset, revoke sessions, and check
   whether any push was eventually approved (a success after denials is
   a likely compromise — treat as incident #1 above).
3. **Scope.** Sign-ins, mailbox rules, and resource changes for the user;
   check whether other users are being bombed from the same source IP.
4. **Fix.** Number matching / additional context in Microsoft
   Authenticator, block legacy authentication, risk-based Conditional
   Access, and user training: never approve a push you did not initiate.

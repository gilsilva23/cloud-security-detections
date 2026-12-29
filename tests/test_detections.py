"""Offline validation for the detection pack.

Two layers, both honest about their limits:

1. Static checks on every .kql rule: file exists, header is complete
   (purpose, data sources, MITRE ATT&CK tactic/technique, severity,
   tuning notes), and the query body references the table its header
   claims. This catches missing metadata and copy-paste drift; it does
   NOT compile KQL — only a real Log Analytics / Sentinel workspace can
   do that, and this pack has not been run against a live workspace.

2. Fixture logic checks: small Python re-implementations of each rule's
   core condition, run against synthetic sample logs in fixtures/.
   Each fixture contains at least one malicious pattern that must fire
   and at least one benign pattern that must not. This proves the
   thresholds/logic behave as intended on known data; it does not prove
   the KQL text itself returns the same rows in Sentinel.

Run:  python3 -m unittest discover -s tests -v
"""

import json
import math
import re
import unittest
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DETECTIONS = ROOT / "detections"
FIXTURES = ROOT / "fixtures"

# rule file -> table the query body must reference
EXPECTED_RULES = {
    "impossible-travel-atypical-signin.kql": "SigninLogs",
    "entra-privilege-escalation-role-assignment.kql": "AuditLogs",
    "public-storage-exposure-change.kql": "AzureActivity",
    "anomalous-aks-kubernetes-api.kql": "AzureDiagnostics",
    "key-vault-secret-access-anomaly.kql": "AZKVAuditLogs",
    "mfa-fatigue-push-denials.kql": "SigninLogs",
}

REQUIRED_HEADER_FIELDS = [
    "Purpose:",
    "Data sources:",
    "MITRE ATT&CK:",
    "Severity:",
    "Tuning notes:",
]

ATTACK_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def load_fixture(name):
    with open(FIXTURES / name, encoding="utf-8") as fh:
        return json.load(fh)["rows"]


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def haversine_km(lat1, lon1, lat2, lon2):
    radius = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dlambda / 2) ** 2
    return 2 * radius * math.asin(math.sqrt(a))


class TestRuleFiles(unittest.TestCase):
    def test_expected_rules_exist_and_no_extras(self):
        found = {p.name for p in DETECTIONS.glob("*.kql")}
        self.assertEqual(found, set(EXPECTED_RULES))

    def test_headers_complete_with_attack_mapping(self):
        for name in EXPECTED_RULES:
            text = (DETECTIONS / name).read_text(encoding="utf-8")
            header = "\n".join(
                line for line in text.splitlines() if line.strip().startswith("//")
            )
            for field in REQUIRED_HEADER_FIELDS:
                self.assertIn(field, header, f"{name} header missing {field!r}")
            self.assertRegex(header, ATTACK_TECHNIQUE, f"{name} has no ATT&CK technique ID")
            self.assertRegex(
                header, r"Severity:\s*(Low|Medium|High|Informational)\b",
                f"{name} severity not a Sentinel severity",
            )

    def test_query_body_references_claimed_table(self):
        for name, table in EXPECTED_RULES.items():
            text = (DETECTIONS / name).read_text(encoding="utf-8")
            body = "\n".join(
                line for line in text.splitlines() if not line.strip().startswith("//")
            )
            self.assertIn(table, body, f"{name} body does not query {table}")
            # Balanced parentheses is a cheap syntax sanity check, not a compile.
            self.assertEqual(body.count("("), body.count(")"), f"{name} unbalanced parens")


class TestFixtureLogic(unittest.TestCase):
    def test_impossible_travel_fires_only_for_implausible_pair(self):
        rows = [r for r in load_fixture("signin-logs.json") if r["ResultType"] == 0]
        by_user = defaultdict(list)
        for row in rows:
            by_user[row["UserPrincipalName"]].append(row)
        flagged = set()
        for user, signins in by_user.items():
            signins.sort(key=lambda r: parse_time(r["TimeGenerated"]))
            for prev, cur in zip(signins, signins[1:]):
                a = prev["LocationDetails"]["geoCoordinates"]
                b = cur["LocationDetails"]["geoCoordinates"]
                distance = haversine_km(a["latitude"], a["longitude"], b["latitude"], b["longitude"])
                hours = (parse_time(cur["TimeGenerated"]) - parse_time(prev["TimeGenerated"])).total_seconds() / 3600
                if hours > 0 and distance > 500 and distance / hours > 900:
                    flagged.add(user)
        # Alice: Houston -> Frankfurt in 40 minutes. Bob: Austin -> Houston in 2.5h.
        self.assertEqual(flagged, {"alice@example.com"})

    def test_mfa_fatigue_threshold(self):
        rows = load_fixture("signin-logs.json")
        denials = defaultdict(list)
        for row in rows:
            if row["ResultType"] != 0 and "MFA denied" in row["ResultDescription"]:
                denials[row["UserPrincipalName"]].append(parse_time(row["TimeGenerated"]))
        flagged = set()
        for user, times in denials.items():
            times.sort()
            for i, start in enumerate(times):
                in_window = [t for t in times[i:] if (t - start).total_seconds() <= 600]
                if len(in_window) >= 5:
                    flagged.add(user)
        # Carol: 6 denials in 6 minutes. Dave: 1 denial, then success.
        self.assertEqual(flagged, {"carol@example.com"})

    def test_privileged_role_assignment(self):
        privileged = {"Global Administrator", "Privileged Role Administrator",
                      "Security Administrator", "Conditional Access Administrator"}
        flagged = []
        for row in load_fixture("audit-logs.json"):
            if row["Category"] != "RoleManagement" or row["Result"] != "success":
                continue
            if row["OperationName"] not in ("Add member to role", "Add eligible member to role"):
                continue
            for target in row["TargetResources"]:
                if target["displayName"] in privileged:
                    flagged.append(target["userPrincipalName"])
        self.assertEqual(flagged, ["mallory@example.com"])

    def test_public_storage_exposure(self):
        flagged = []
        for row in load_fixture("azure-activity.json"):
            if row["OperationNameValue"] != "Microsoft.Storage/storageAccounts/write":
                continue
            if row["ActivityStatusValue"] != "Success":
                continue
            body = json.loads(row["Properties"]["requestbody"])
            props = body.get("properties", {})
            if props.get("allowBlobPublicAccess") is True or \
                    props.get("networkAcls", {}).get("defaultAction") == "Allow":
                flagged.append(row["Caller"])
        self.assertEqual(flagged, ["mallory@example.com"])

    def test_aks_sensitive_api_activity(self):
        def is_sensitive(event):
            if not (200 <= event["responseStatus"]["code"] <= 299 or event["responseStatus"]["code"] == 101):
                return False
            verb = event["verb"]
            resource = event["objectRef"].get("resource")
            subresource = event["objectRef"].get("subresource")
            if resource == "secrets" and verb in ("get", "list", "watch"):
                return True
            if subresource in ("exec", "attach", "portforward"):
                return True
            if resource in ("clusterrolebindings", "rolebindings", "clusterroles", "roles") \
                    and verb in ("create", "update", "patch", "delete"):
                return True
            if resource in ("namespaces", "deployments", "daemonsets", "statefulsets") \
                    and verb == "delete":
                return True
            return False

        flagged = [r["Properties"]["user"]["username"]
                   for r in load_fixture("aks-audit-logs.json") if is_sensitive(r["Properties"])]
        # Secret read + pod exec (HTTP 101 upgrade) fire; pod list and the
        # 403 secret read do not.
        self.assertEqual(flagged, ["mallory@example.com", "mallory@example.com"])

    def test_key_vault_bulk_secret_read(self):
        by_identity = defaultdict(set)
        for row in load_fixture("key-vault-audit-logs.json"):
            if row["OperationName"] in ("SecretGet", "SecretList") and row["ResultType"] == "Success":
                secret_name = row["Id"].split("/")[4]
                by_identity[row["Identity"]].add(secret_name)
        flagged = {identity for identity, names in by_identity.items() if len(names) >= 10}
        self.assertEqual(flagged, {"mallory@example.com"})


if __name__ == "__main__":
    unittest.main()

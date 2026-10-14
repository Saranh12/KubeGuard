import subprocess
import json


# ==========================================
# Check Kubernetes Cluster
# ==========================================

def check_cluster():

    try:

        result = subprocess.run(
            ["kubectl", "cluster-info"],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:

            return {
                "status": False,
                "message": "Cluster Not Running"
            }

        return {
            "status": True,
            "message": "Cluster Connected"
        }

    except Exception as e:

        return {
            "status": False,
            "message": str(e)
        }


# ==========================================
# Get Namespace Roles
# ==========================================

def get_roles():

    try:

        result = subprocess.run(
            ["kubectl", "get", "roles", "-A", "-o", "json"],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:

            return {
                "error": result.stderr
            }

        data = json.loads(result.stdout)

        return {
            "count": len(data["items"]),
            "roles": data["items"]
        }

    except Exception as e:

        return {
            "error": str(e)
        }


# ==========================================
# Get Cluster Roles
# ==========================================

def get_cluster_roles():

    try:

        result = subprocess.run(
            ["kubectl", "get", "clusterroles", "-o", "json"],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:

            return {
                "error": result.stderr
            }

        data = json.loads(result.stdout)

        return {
            "count": len(data["items"]),
            "cluster_roles": data["items"]
        }

    except Exception as e:

        return {
            "error": str(e)
        }


# ==========================================
# Get Cluster Role Bindings
# ==========================================

def get_cluster_role_bindings():

    try:

        result = subprocess.run(
            ["kubectl", "get", "clusterrolebindings", "-o", "json"],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:

            return {
                "error": result.stderr
            }

        data = json.loads(result.stdout)

        return {
            "count": len(data["items"]),
            "bindings": data["items"]
        }

    except Exception as e:

        return {
            "error": str(e)
        }
# ==========================================
# Analyze Cluster Roles
# ==========================================

def analyze_cluster_roles(cluster_roles):

    findings = []

    for role in cluster_roles:

        role_name = role["metadata"]["name"]
        rules = role.get("rules", [])

        severity = None
        score = 0
        reason = ""
        recommendation = ""

        # ----------------------------------
        # Critical
        # ----------------------------------

        if role_name == "cluster-admin":

            severity = "Critical"
            score = 100
            reason = "Cluster Administrator privileges"
            recommendation = "Avoid assigning cluster-admin. Follow the principle of least privilege."

        # ----------------------------------
        # Analyze Rules
        # ----------------------------------

        else:

            for rule in rules:

                verbs = rule.get("verbs", [])
                resources = rule.get("resources", [])

                # High
                if "*" in verbs or "*" in resources:

                    severity = "High"
                    score = 80
                    reason = "Wildcard permissions detected"
                    recommendation = "Replace wildcard (*) permissions with specific permissions."
                    break

                # Medium
                elif (
                    any(r in resources for r in [
                        "pods",
                        "deployments",
                        "configmaps",
                        "secrets"
                    ])
                    and
                    any(v in verbs for v in [
                        "create",
                        "update",
                        "patch",
                        "delete"
                    ])
                ):

                    severity = "Medium"
                    score = 60
                    reason = "Can modify important Kubernetes resources"
                    recommendation = "Restrict write permissions if not required."
                    break

        # ----------------------------------
        # Store only Critical, High, Medium
        # ----------------------------------

        if severity is not None:

            findings.append({

                "role": role_name,
                "severity": severity,
                "score": score,
                "reason": reason,
                "recommendation": recommendation

            })

    return findings
# ==========================================
# Save Text Report
# ==========================================

def save_report(findings):

    with open("reports/rbac_report.txt", "w") as file:

        file.write("========== KubeGuard RBAC Audit Report ==========\n\n")

        if len(findings) == 0:

            file.write("No dangerous RBAC roles found.\n")

        else:

            for i, item in enumerate(findings, start=1):

                file.write(f"Finding {i}\n")
                file.write(f"Role            : {item['role']}\n")
                file.write(f"Severity        : {item['severity']}\n")
                file.write(f"Risk Score      : {item['score']}/100\n")
                file.write(f"Reason          : {item['reason']}\n")
                file.write(f"Recommendation  : {item['recommendation']}\n")
                file.write("--------------------------------------------\n")


# ==========================================
# Save JSON Report
# ==========================================

def save_json_report(findings):

    with open("reports/rbac_report.json", "w") as file:

        json.dump(findings, file, indent=4)


# ==========================================
# Analyze Cluster Role Bindings
# ==========================================

def analyze_cluster_role_bindings(bindings):

    findings = []

    for binding in bindings:

        role = binding.get("roleRef", {}).get("name", "")

        if role == "cluster-admin":

            subjects = binding.get("subjects", [])

            for subject in subjects:

                findings.append({

                    "role": role,
                    "subject": subject.get("name", "Unknown"),
                    "type": subject.get("kind", "Unknown"),
                    "namespace": subject.get("namespace", "-"),
                    "severity": "Critical",
                    "score": 100,
                    "reason": "Cluster Administrator role assigned",
                    "recommendation": "Assign cluster-admin only to trusted administrators."

                })

    return findings
import sys
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

from vuln_scan import scan_image
from monitoring import get_pod_metrics

import threading
import time
import subprocess
import json
import os
from datetime import datetime

# MODULE 4 - Threat Detection
from module4_detection import get_nginx_usage, detect_threat

# MODULE 5 - Container Escape Detection
from module5_escape import get_pods, detect_escape_indicators

# MODULE 9 - Auto-Isolation
from module9_isolation import auto_isolate_pod

# MODULE 7 - Backup
from module7_backup import create_backup

# MODULE 6 - Alerting
from alerting import send_telegram_alert
from email_alerting import send_email_alert
from alert_logger import log_alert
from module11_forensics import generate_forensic_report

from rbac_audit import (
    check_cluster,
    get_roles,
    get_cluster_roles,
    analyze_cluster_roles,
    save_report,
    get_cluster_role_bindings,
    analyze_cluster_role_bindings
)


# ==================================================
# M12 DASHBOARD STATE
# ==================================================

DASHBOARD_STATE = "reports/dashboard_state.json"


def recompute_overview(data):
    modules = data.get("modules", {})
    
    # M1 vuln counts
    m1_details = modules.get("M1", {}).get("details", {})
    counts = m1_details.get("severity_counts", {})
    crit_vuln = counts.get("CRITICAL", 0)
    high_vuln = counts.get("HIGH", 0)
    med_vuln = counts.get("MEDIUM", 0)
    low_vuln = counts.get("LOW", 0)
    tot_vuln = crit_vuln + high_vuln + med_vuln + low_vuln
    
    # M5 escape details
    m5_details = modules.get("M5", {}).get("details", {})
    pods_monitored = m5_details.get("pods_checked", 0)
    if pods_monitored == 0 and modules.get("M2", {}).get("status") in ["RUNNING", "COMPLETED", "SUCCESS"]:
        pods_monitored = 1
    
    suspicious_pods = 0
    for itm in m5_details.get("escape_items", []):
        if itm.get("status") == "SUSPICIOUS ACTIVITY DETECTED":
            suspicious_pods += 1
    if modules.get("M4", {}).get("severity") in ["High", "HIGH", "Critical", "CRITICAL"]:
        suspicious_pods = max(suspicious_pods, 1)

    # M10 integrity status
    m10_mod = modules.get("M10", {})
    m10_status = m10_mod.get("status", "NOT RUN")
    m10_details = m10_mod.get("details", {})
    if m10_status == "SKIPPED":
        ev_integrity = "SKIPPED"
    elif m10_status == "NOT RUN":
        ev_integrity = "NOT RUN"
    else:
        ev_integrity = m10_details.get("overall_integrity", m10_status)

    # Highest overall risk
    severities = [
        modules.get("M1", {}).get("severity", "None"),
        modules.get("M3", {}).get("severity", "None"),
        modules.get("M4", {}).get("severity", "None"),
        modules.get("M5", {}).get("severity", "None")
    ]
    if any(s in ["Critical", "CRITICAL"] for s in severities) or ev_integrity in ["FAILED", "TAMPERED"]:
        overall_risk = "CRITICAL"
    elif any(s in ["High", "HIGH"] for s in severities):
        overall_risk = "HIGH"
    elif any(s in ["Medium", "MEDIUM"] for s in severities):
        overall_risk = "MEDIUM"
    elif all(modules.get(m, {}).get("status") == "NOT RUN" for m in ["M1", "M2", "M3", "M4", "M5"]):
        overall_risk = "NOT RUN"
    else:
        overall_risk = "NORMAL"

    # Forensic reports count in current execution
    report_count = 1 if modules.get("M11", {}).get("status") in ["COMPLETED", "SUCCESS"] else 0

    # Findings distribution
    m3_details = modules.get("M3", {}).get("details", {})
    m3_dang_roles = len(m3_details.get("dangerous_roles", []))
    m3_dang_binds = len(m3_details.get("dangerous_bindings", []))
    
    tot_findings = tot_vuln + m3_dang_roles + m3_dang_binds + suspicious_pods
    crit_m3 = sum(1 for b in m3_details.get("dangerous_bindings", []) if b.get("severity") == "Critical")
    crit_escape = 1 if any(s == "Critical" for s in severities) else 0
    crit_findings = crit_vuln + crit_m3 + crit_escape
    
    data["overview"] = {
        "overall_risk": overall_risk,
        "pods_monitored": pods_monitored,
        "suspicious_pods": suspicious_pods,
        "vulnerabilities": tot_vuln,
        "vuln_breakdown": {
            "critical": crit_vuln,
            "high": high_vuln,
            "medium": med_vuln,
            "low": low_vuln
        },
        "evidence_integrity": ev_integrity,
        "forensic_reports_count": report_count,
        "findings_distribution": {
            "total": tot_findings,
            "critical": crit_findings,
            "high": high_vuln,
            "medium": med_vuln,
            "low": low_vuln
        }
    }


def update_dashboard(module, status, severity="None", message="", details=None):

    os.makedirs("reports", exist_ok=True)

    try:
        with open(DASHBOARD_STATE, "r") as file:
            data = json.load(file)
    except (FileNotFoundError, json.JSONDecodeError):
        data = {}

    if "modules" not in data:
        data["modules"] = {}

    current_module = data["modules"].get(module, {})
    if status in ["SKIPPED", "NOT RUN"]:
        existing_details = dict(details) if details else {}
    else:
        existing_details = current_module.get("details", {})
        if details:
            existing_details.update(details)

    module_entry = {
        "status": status,
        "severity": severity,
        "message": message,
        "details": existing_details
    }

    data["modules"][module] = module_entry
    data["modules"][module.lower()] = module_entry
    data[module] = module_entry
    data[module.lower()] = module_entry

    data["execution_time"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    recompute_overview(data)

    with open(DASHBOARD_STATE, "w") as file:
        json.dump(data, file, indent=4)


def reset_dashboard_state():

    os.makedirs("reports", exist_ok=True)

    modules_list = [f"M{i}" for i in range(1, 12)]

    modules = {}
    for mod in modules_list:
        modules[mod] = {
            "status": "NOT RUN",
            "severity": "None",
            "message": "",
            "details": {}
        }
        modules[mod.lower()] = modules[mod]

    state = {
        "execution_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "modules": modules,
        "overview": {
            "overall_risk": "NOT RUN",
            "pods_monitored": 0,
            "suspicious_pods": 0,
            "vulnerabilities": 0,
            "vuln_breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "evidence_integrity": "NOT RUN",
            "forensic_reports_count": 0,
            "findings_distribution": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
        }
    }

    for mod in modules_list:
        state[mod] = modules[mod]
        state[mod.lower()] = modules[mod]

    with open(DASHBOARD_STATE, "w") as file:
        json.dump(state, file, indent=4)


reset_dashboard_state()


# -----------------------------
# MODULE 2 - CONTINUOUS MONITORING
# -----------------------------

latest_monitor_result = {}


def continuous_monitoring():

    global latest_monitor_result

    while True:

        result = get_pod_metrics()

        if "error" not in result:

            latest_monitor_result = result

            update_dashboard(
                "M2",
                "RUNNING",
                "None",
                f"Pod={result['pod_name']} | CPU={result['cpu']} | Memory={result['memory']}"
            )

            print(
                f"[M2] Pod: {result['pod_name']} | "
                f"CPU: {result['cpu']} | "
                f"Memory: {result['memory']}"
            )

        else:

            print(
                "[M2] Error:",
                result["error"]
            )

        time.sleep(5)


# -----------------------------
# MODULE 1 - IMAGE SCAN
# -----------------------------

scan_result = scan_image("nginx:latest")

if "error" in scan_result:
    update_dashboard("M1", "FAILED", "None", scan_result["error"], {"error": scan_result["error"], "image": "nginx:latest"})
    print(scan_result["error"])
    exit()

update_dashboard(
    "M1",
    "COMPLETED",
    "Critical" if scan_result["severity_counts"].get("CRITICAL", 0) > 0 else (
        "High" if scan_result["severity_counts"].get("HIGH", 0) > 0 else "None"
    ),
    f"Critical={scan_result['severity_counts'].get('CRITICAL', 0)} | "
    f"High={scan_result['severity_counts'].get('HIGH', 0)} | "
    f"Medium={scan_result['severity_counts'].get('MEDIUM', 0)} | "
    f"Low={scan_result['severity_counts'].get('LOW', 0)}",
    {
        "image": scan_result.get("image", "nginx:latest"),
        "tool": "Trivy",
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "severity_counts": scan_result.get("severity_counts", {}),
        "deployment_blocked": scan_result.get("deployment_blocked", False),
        "critical_cve_ids": scan_result.get("critical_cve_ids", [])
    }
)


# -----------------------------
# MODULE 2 - MONITORING
# -----------------------------

monitor_result = get_pod_metrics()
retry_count = 0
while "error" in monitor_result and "metrics not available" in str(monitor_result.get("error", "")).lower() and retry_count < 10:
    time.sleep(3)
    retry_count += 1
    monitor_result = get_pod_metrics()

if "error" in monitor_result:
    update_dashboard("M2", "FAILED", "None", monitor_result["error"], {"error": monitor_result["error"]})
    print(monitor_result["error"])
    exit()

update_dashboard(
    "M2",
    "RUNNING",
    "None",
    f"Pod={monitor_result['pod_name']} | CPU={monitor_result['cpu']} | Memory={monitor_result['memory']}",
    {
        "pod_name": monitor_result.get("pod_name", ""),
        "cpu": monitor_result.get("cpu", ""),
        "memory": monitor_result.get("memory", ""),
        "monitoring_status": "CONTINUOUS",
        "monitoring_interval": "5 seconds"
    }
)


# Start continuous monitoring in background

monitor_thread = threading.Thread(
    target=continuous_monitoring,
    daemon=True
)

monitor_thread.start()


# -----------------------------
# MODULE 3 - RBAC
# -----------------------------

cluster = check_cluster()

if not cluster["status"]:
    print(cluster["message"])
    exit()

roles = get_roles()
cluster_roles = get_cluster_roles()

findings = analyze_cluster_roles(
    cluster_roles["cluster_roles"]
)

save_report(findings)

bindings = get_cluster_role_bindings()

binding_findings = analyze_cluster_role_bindings(
    bindings["bindings"]
)


def highest_severity(findings_list):
    levels = {"None": 0, "Medium": 1, "High": 2, "Critical": 3}
    highest = "None"
    for item in findings_list:
        severity = item.get("severity", "None")
        if levels.get(severity, 0) > levels.get(highest, 0):
            highest = severity
    return highest


m3_severity = highest_severity(findings + binding_findings)
update_dashboard(
    "M3",
    "COMPLETED",
    m3_severity,
    f"Dangerous roles={len(findings)} | Dangerous bindings={len(binding_findings)}",
    {
        "cluster_status": cluster.get("message", "Cluster Connected"),
        "cluster_connected": cluster.get("status", True),
        "roles_count": roles.get("count", 0),
        "cluster_roles_count": cluster_roles.get("count", 0),
        "bindings_count": bindings.get("count", 0),
        "dangerous_roles": findings,
        "dangerous_bindings": binding_findings,
        "report_path": "reports/rbac_report.txt"
    }
)


# -----------------------------
# MODULE 4 - THREAT DETECTION
# -----------------------------

threat_data = get_nginx_usage()

if "error" in threat_data:
    update_dashboard("M4", "FAILED", "None", threat_data["error"], {"error": threat_data["error"]})
    print(threat_data["error"])
    exit()

threat_result = detect_threat(threat_data)

update_dashboard(
    "M4",
    "COMPLETED",
    threat_result.get("severity", "None"),
    threat_result.get("reason", ""),
    {
        "pod": threat_data.get("pod", ""),
        "cpu": threat_data.get("cpu", ""),
        "memory": threat_data.get("memory", ""),
        "status": threat_result.get("status", "NORMAL"),
        "severity": threat_result.get("severity", "None"),
        "reason": threat_result.get("reason", "")
    }
)


# -----------------------------
# MODULE 6 - M4 TELEGRAM + EMAIL
# ALWAYS SEND MESSAGE
# -----------------------------

if threat_result["severity"] in ["HIGH", "CRITICAL"]:

    alert_message = (
        "🚨 MODULE 4 - THREAT DETECTION\n"
        "------------------------------\n\n"
        "KubeGuard SECURITY ALERT\n\n"
        f"Status: {threat_result['status']}\n"
        f"Severity: {threat_result['severity']}\n\n"
        f"Pod: {threat_data['pod']}\n"
        f"CPU: {threat_data['cpu']}\n"
        f"Memory: {threat_data['memory']}\n\n"
        f"Reason: {threat_result['reason']}"
    )

else:

    alert_message = (
        "🟢 MODULE 4 - THREAT DETECTION\n"
        "------------------------------\n\n"
        "KubeGuard STATUS UPDATE\n\n"
        f"Status: {threat_result['status']}\n"
        f"Severity: {threat_result['severity']}\n\n"
        f"Pod: {threat_data['pod']}\n"
        f"CPU: {threat_data['cpu']}\n"
        f"Memory: {threat_data['memory']}\n\n"
        f"Reason: {threat_result['reason']}"
    )


# Send M4 Telegram

m4_telegram_result = send_telegram_alert(
    alert_message
)


# Send M4 Email

m4_email_result = send_email_alert(
    alert_message
)


# M6.3 - Log M4 Alert

log_alert(
    "M4",
    threat_result["severity"],
    threat_result["status"],
    f"Pod={threat_data['pod']} | "
    f"CPU={threat_data['cpu']} | "
    f"Memory={threat_data['memory']} | "
    f"Reason={threat_result['reason']}"
)


m4_telegram_status = "SENT" if m4_telegram_result.get("success") else "FAILED"
m4_email_status = "SENT" if m4_email_result.get("success") else "FAILED"
m4_alert_status = "SENT" if (
    m4_telegram_result.get("success") or m4_email_result.get("success")
) else "FAILED"

update_dashboard(
    "M4",
    "COMPLETED",
    threat_result.get("severity", "None"),
    threat_result.get("reason", ""),
    {
        "pod": threat_data.get("pod", ""),
        "cpu": threat_data.get("cpu", ""),
        "memory": threat_data.get("memory", ""),
        "status": threat_result.get("status", "NORMAL"),
        "severity": threat_result.get("severity", "None"),
        "reason": threat_result.get("reason", ""),
        "telegram_status": m4_telegram_status,
        "email_status": m4_email_status
    }
)

update_dashboard(
    "M6",
    "COMPLETED",
    threat_result.get("severity", "None"),
    f"M4 Telegram={m4_telegram_result.get('success', False)} | "
    f"M4 Email={m4_email_result.get('success', False)}",
    {
        "m4_telegram": m4_telegram_result.get("success", False),
        "m4_email": m4_email_result.get("success", False),
        "telegram_status": m4_telegram_status,
        "email_status": m4_email_status,
        "log_file": "logs/alerts.log"
    }
)


# -----------------------------
# MODULE 5 - CONTAINER ESCAPE
# -----------------------------

pods = get_pods()

if isinstance(pods, dict) and "error" in pods:
    update_dashboard("M5", "FAILED", "None", pods["error"], {"error": pods["error"]})
    print(pods["error"])
    exit()

escape_results = detect_escape_indicators(pods)

if isinstance(escape_results, dict) and "error" in escape_results:
    update_dashboard("M5", "FAILED", "None", escape_results["error"], {"error": escape_results["error"]})
else:
    m5_severity = highest_severity(escape_results)
    m5_findings_count = sum(
        len(result.get("findings", []))
        for result in escape_results
    )
    m5_items = []
    for r in escape_results:
        f_list = r.get("findings", [])
        m5_items.append({
            "pod": r.get("pod", ""),
            "status": "SUSPICIOUS ACTIVITY DETECTED" if f_list else "NORMAL",
            "severity": r.get("severity", "None") if f_list else "None",
            "reason": ", ".join(f_list) if f_list else "No container escape indicators detected."
        })
    m5_status = "SUSPICIOUS ACTIVITY DETECTED" if any(len(r.get("findings", [])) > 0 for r in escape_results) else "NORMAL"
    m5_reason = m5_items[0]["reason"] if m5_items else "No container escape indicators detected."
    m5_pod = m5_items[0]["pod"] if m5_items else ""
    update_dashboard(
        "M5",
        "COMPLETED",
        m5_severity,
        f"Pods checked={len(escape_results)} | Escape indicators={m5_findings_count}",
        {
            "pod": m5_pod,
            "status": m5_status,
            "severity": m5_severity,
            "reason": m5_reason,
            "pods_checked": len(escape_results),
            "escape_detected": any(len(r.get("findings", [])) > 0 for r in escape_results),
            "escape_items": m5_items
        }
    )


# ===================================================
# OUTPUT
# ===================================================

print("\n==================================================")
print("                KubeGuard")
print("==================================================")


# ---------------- MODULE 1 ----------------

print("\n========== MODULE 1 : IMAGE VULNERABILITY SCAN ==========\n")

print("Image Name :", scan_result["image"])

print("\nSeverity Counts")
print("-------------------------")
print("Critical :", scan_result["severity_counts"]["CRITICAL"])
print("High     :", scan_result["severity_counts"]["HIGH"])
print("Medium   :", scan_result["severity_counts"]["MEDIUM"])
print("Low      :", scan_result["severity_counts"]["LOW"])


print(
    "\nDeployment Blocked :",
    "Yes" if scan_result["deployment_blocked"] else "No"
)


print("\nCritical CVEs")
print("-------------------------")

if len(scan_result["critical_cve_ids"]) == 0:

    print("No Critical CVEs Found")

else:

    for i, cve in enumerate(
        scan_result["critical_cve_ids"],
        start=1
    ):

        print(f"{i}. {cve}")


# ---------------- MODULE 2 ----------------

print("\n========== MODULE 2 : CONTAINER MONITORING ==========\n")

print("Pod Name :", monitor_result["pod_name"])
print("CPU      :", monitor_result["cpu"])
print("Memory   :", monitor_result["memory"])

print("\nMonitoring Status : CONTINUOUS")
print("Monitoring Interval : 5 seconds")


# ---------------- MODULE 3 ----------------

print("\n========== MODULE 3 : RBAC AUDIT ==========\n")

print("Cluster Status :", cluster["message"])
print("Roles          :", roles["count"])
print("Cluster Roles  :", cluster_roles["count"])
print("Bindings       :", bindings["count"])


print("\nDangerous Roles")
print("-------------------------")

if len(findings) == 0:

    print("None")

else:

    for item in findings:

        print("Role :", item["role"])
        print("Severity :", item["severity"])
        print("Risk Score :", item["score"])
        print("Reason :", item["reason"])
        print()


print("\nDangerous Bindings")
print("-------------------------")

if len(binding_findings) == 0:

    print("None")

else:

    for item in binding_findings:

        print("Role :", item["role"])
        print("Assigned :", item["subject"])
        print("Type :", item["type"])
        print("Namespace :", item["namespace"])
        print()


print("RBAC Report Saved : reports/rbac_report.txt")


# ---------------- MODULE 4 ----------------

print("\n========== MODULE 4 : THREAT DETECTION ==========\n")

print("Pod      :", threat_data["pod"])
print("CPU      :", threat_data["cpu"])
print("Memory   :", threat_data["memory"])

print("\nStatus   :", threat_result["status"])
print("Severity :", threat_result["severity"])
print("Reason   :", threat_result["reason"])


if m4_telegram_result["success"]:

    print("M4 Telegram Alert : SENT")

else:

    print("M4 Telegram Alert : FAILED")

    print(
        "Telegram Error :",
        m4_telegram_result.get("error", "Unknown error")
    )


if m4_email_result["success"]:

    print("M4 Email Alert    : SENT")

else:

    print("M4 Email Alert    : FAILED")

    print(
        "Email Error :",
        m4_email_result.get("error", "Unknown error")
    )


# ---------------- MODULE 5 ----------------

print("\n========== MODULE 5 : CONTAINER ESCAPE DETECTION ==========\n")

escape_detected = False

for result in escape_results:

    print("Pod      :", result["pod"])

    if len(result["findings"]) == 0:

        print("Status   : NORMAL")
        print("Severity : None")

        print(
            "Reason   : No container escape indicators detected."
        )

    else:

        escape_detected = True

        print(
            "Status   : SUSPICIOUS ACTIVITY DETECTED"
        )

        print(
            "Severity :",
            result.get("severity", "High")
        )

        print("Reason   :")

        for finding in result["findings"]:

            print("-", finding)

    print(
        "\n--------------------------------------------------"
    )


# ==================================================
# INCIDENT RESPONSE FLOW
# M5 CRITICAL -> M7 BACKUP -> M8 EVIDENCE
# -> M9 AUTO-ISOLATION -> M10 EVIDENCE INTEGRITY
# ==================================================

critical_results = [
    result
    for result in escape_results
    if result.get("severity") == "Critical"
]

m8_results = []
m9_results = []
m10_results = []


if critical_results:

    # --------------------------------------------------
    # MODULE 7 - BACKUP
    # --------------------------------------------------

    print(
        "\n========== MODULE 7 : BACKUP ==========\n"
    )

    print("[M7] Critical finding detected.")
    print("[M7] Creating immediate backup before isolation...")

    m7_backup_result = create_backup()

    if m7_backup_result:
        print("[M7] Backup completed successfully.")
        backup_files = []
        try:
            if os.path.exists(m7_backup_result):
                for f in sorted(os.listdir(m7_backup_result)):
                    f_path = os.path.join(m7_backup_result, f)
                    if os.path.isfile(f_path):
                        backup_files.append({
                            "name": f,
                            "path": f_path.replace("\\", "/"),
                            "size": f"{os.path.getsize(f_path)} bytes"
                        })
        except Exception:
            pass
        m7_details = {
            "backup_location": m7_backup_result.replace("\\", "/"),
            "backup_folder": os.path.basename(m7_backup_result),
            "resources_backed_up": len(backup_files),
            "files": backup_files,
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        update_dashboard("M7", "COMPLETED", "None", f"Backup created: {m7_backup_result}", details=m7_details)
    else:
        print("[M7] Backup failed.")
        m7_details = {
            "backup_location": "Failed",
            "backup_folder": "None",
            "resources_backed_up": 0,
            "files": [],
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        update_dashboard("M7", "FAILED", "High", "Backup creation failed", details=m7_details)


    # --------------------------------------------------
    # MODULE 8 - EVIDENCE COLLECTION
    # --------------------------------------------------

    print(
        "\n========== MODULE 8 : EVIDENCE COLLECTION ==========\n"
    )

    for result in critical_results:

        pod_name = result["pod"]

        print(
            "[M8] Collecting evidence from affected Pod:",
            pod_name
        )

        try:

            m8_process = subprocess.run(
                [
                    "python",
                    "module8_evidence.py"
                ],
                input=f"{pod_name}\n",
                capture_output=True,
                text=True
            )

            if m8_process.stdout:
                print(m8_process.stdout.rstrip())

            # M8 prints the exact directory it created.
            evidence_dir = None

            for line in m8_process.stdout.splitlines():

                if "[M8] EVIDENCE_DIRECTORY:" in line:

                    evidence_dir = line.split(
                        "[M8] EVIDENCE_DIRECTORY:",
                        1
                    )[1].strip()
                    break

            if m8_process.returncode == 0 and evidence_dir:

                m8_results.append({
                    "pod": pod_name,
                    "success": True,
                    "evidence_dir": evidence_dir
                })

                evidence_files = []
                try:
                    if os.path.exists(evidence_dir):
                        for f in sorted(os.listdir(evidence_dir)):
                            f_path = os.path.join(evidence_dir, f)
                            if os.path.isfile(f_path):
                                evidence_files.append({
                                    "name": f,
                                    "path": f_path.replace("\\", "/"),
                                    "size": f"{os.path.getsize(f_path)} bytes"
                                })
                except Exception:
                    pass

                m8_details = {
                    "pod": pod_name,
                    "evidence_dir": evidence_dir.replace("\\", "/"),
                    "incident_folder": os.path.basename(evidence_dir),
                    "files": evidence_files,
                    "files_collected_count": len(evidence_files),
                    "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                }

                update_dashboard(
                    "M8",
                    "COMPLETED",
                    "None",
                    f"Evidence collected for Pod={pod_name}",
                    details=m8_details
                )

                print(
                    f"[M8] Evidence directory captured: {evidence_dir}"
                )

            else:

                err_msg = (
                    m8_process.stderr.strip()
                    or "M8 evidence collection failed."
                )

                m8_results.append({
                    "pod": pod_name,
                    "success": False,
                    "error": err_msg
                })

                m8_details = {
                    "pod": pod_name,
                    "error": err_msg,
                    "files_collected_count": 0,
                    "files": [],
                    "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                }

                update_dashboard(
                    "M8",
                    "FAILED",
                    "High",
                    f"Evidence collection failed for Pod={pod_name}",
                    details=m8_details
                )

                if m8_process.stderr:
                    print(
                        "[M8] Error:",
                        m8_process.stderr.strip()
                    )

        except Exception as e:

            m8_results.append({
                "pod": pod_name,
                "success": False,
                "error": str(e)
            })

            update_dashboard("M8", "FAILED", "High", str(e), details={"pod": pod_name, "error": str(e), "files_collected_count": 0, "files": []})
            print("[M8] Error:", str(e))


    # --------------------------------------------------
    # MODULE 9 - AUTO-ISOLATION
    # --------------------------------------------------

    print(
        "\n========== MODULE 9 : AUTO-ISOLATION ==========\n"
    )

    for result in critical_results:

        pod_name = result["pod"]

        print(
            "[M9] CRITICAL finding detected in Pod:",
            pod_name
        )

        m9_result = auto_isolate_pod(pod_name)

        m9_results.append(m9_result)

        if m9_result.get("success"):
            replacement = m9_result.get("replacement", {})
            policy = m9_result.get("policy", {})

            m9_details = {
                "affected_pod": pod_name,
                "isolated_pod": pod_name,
                "isolation_action": "Pod deleted and NetworkPolicy generated",
                "replacement_pod": replacement.get("pod", "None"),
                "replacement_status": replacement.get("status", "Unknown"),
                "replacement_verified": replacement.get("found", False),
                "network_policy_file": policy.get("file", "None").replace("\\", "/") if policy.get("file") else "None",
                "network_policy_created": policy.get("success", False),
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }

            update_dashboard(
                "M9",
                "COMPLETED",
                "None",
                f"Pod={pod_name} isolated successfully",
                details=m9_details
            )

            if replacement.get("found"):

                print(
                    "[M9] Replacement Pod:",
                    replacement["pod"]
                )

                print(
                    "[M9] Replacement Status:",
                    replacement["status"]
                )

                print(
                    "[M9] Replacement Pod verified successfully."
                )

            else:

                print("[M9] Replacement Pod not found yet.")

        elif m9_result.get("ignored"):

            m9_details = {
                "affected_pod": pod_name,
                "error": m9_result.get("error", "Action skipped"),
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }

            update_dashboard(
                "M9",
                "SKIPPED",
                "None",
                m9_result.get("error", "Action skipped"),
                details=m9_details
            )

            print(
                "[M9] Action skipped:",
                m9_result.get("error")
            )

        else:

            m9_details = {
                "affected_pod": pod_name,
                "error": m9_result.get("error", "Unknown error"),
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }

            update_dashboard(
                "M9",
                "FAILED",
                "Critical",
                m9_result.get("error", "Unknown error"),
                details=m9_details
            )

            print(
                "[M9] Action failed:",
                m9_result.get("error", "Unknown error")
            )


    # --------------------------------------------------
    # MODULE 10 - EVIDENCE INTEGRITY
    # --------------------------------------------------

    print(
        "\n========== MODULE 10 : EVIDENCE INTEGRITY ==========\n"
    )

    for result in m8_results:

        if not result.get("success"):

            print(
                "[M10] Skipping because M8 evidence collection failed."
            )
            continue

        evidence_dir = result["evidence_dir"]

        print("[M10] Verifying evidence for Pod:", result["pod"])
        print("[M10] Evidence directory:", evidence_dir)

        try:

            m10_process = subprocess.run(
                [
                    "python",
                    "module10_integrity.py"
                ],
                input=f"{evidence_dir}\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace"
            )

            if m10_process.stdout:
                print(m10_process.stdout.rstrip())

            incident_name = os.path.basename(evidence_dir)
            integrity_dir = os.path.join("integrity", incident_name)
            hash_file = os.path.join(integrity_dir, "hashes.txt")

            file_checks = []
            verified_count = 0
            tampered_count = 0
            missing_count = 0

            if os.path.exists(hash_file):
                import hashlib
                try:
                    with open(hash_file, "r") as hf:
                        for line in hf:
                            line = line.strip()
                            if not line or " : " not in line:
                                continue
                            fname, orig_h = line.split(" : ", 1)
                            target_file = os.path.join(evidence_dir, fname)
                            if not os.path.exists(target_file):
                                status_txt = "MISSING"
                                missing_count += 1
                                curr_h = "None"
                            else:
                                sha = hashlib.sha256()
                                with open(target_file, "rb") as tf:
                                    while chk := tf.read(4096):
                                        sha.update(chk)
                                curr_h = sha.hexdigest()
                                if curr_h == orig_h:
                                    status_txt = "VERIFIED"
                                    verified_count += 1
                                else:
                                    status_txt = "TAMPERED"
                                    tampered_count += 1
                            file_checks.append({
                                "filename": fname,
                                "original_hash": orig_h,
                                "current_hash": curr_h,
                                "status": status_txt
                            })
                except Exception:
                    pass

            overall_status = "VERIFIED" if (m10_process.returncode == 0 and tampered_count == 0 and missing_count == 0) else ("TAMPERED" if tampered_count > 0 else "FAILED")

            m10_details = {
                "pod": result["pod"],
                "evidence_dir": evidence_dir.replace("\\", "/"),
                "integrity_dir": integrity_dir.replace("\\", "/"),
                "hash_file": hash_file.replace("\\", "/"),
                "overall_integrity": overall_status,
                "verified_count": verified_count,
                "tampered_count": tampered_count,
                "missing_count": missing_count,
                "file_checks": file_checks,
                "checks": file_checks,
                "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }

            if m10_process.returncode == 0 and overall_status == "VERIFIED":

                m10_results.append({
                    "pod": result["pod"],
                    "success": True,
                    "evidence_dir": evidence_dir
                })

                update_dashboard(
                    "M10",
                    "COMPLETED",
                    "None",
                    f"Evidence integrity verified for Pod={result['pod']}",
                    details=m10_details
                )

            else:

                m10_results.append({
                    "pod": result["pod"],
                    "success": False,
                    "evidence_dir": evidence_dir,
                    "error": (
                        m10_process.stderr.strip()
                        or "M10 integrity verification failed."
                    )
                })

                update_dashboard(
                    "M10",
                    "FAILED",
                    "Critical",
                    f"Evidence integrity verification failed for Pod={result['pod']}",
                    details=m10_details
                )

                if m10_process.stderr:
                    print(
                        "[M10] Error:",
                        m10_process.stderr.strip()
                    )

        except Exception as e:

            m10_results.append({
                "pod": result["pod"],
                "success": False,
                "evidence_dir": evidence_dir,
                "error": str(e)
            })

            update_dashboard("M10", "FAILED", "Critical", str(e), details={"pod": result["pod"], "error": str(e), "overall_integrity": "FAILED", "file_checks": []})
            print("[M10] Error:", str(e))


else:

    print(
        "\n========== MODULE 7 : BACKUP ==========\n"
    )
    print("[M7] No Critical container escape finding.")
    print("[M7] Backup skipped.")
    update_dashboard(
        "M7",
        "SKIPPED",
        "None",
        "No Critical container escape finding.",
        details={
            "reason": "No Critical container escape finding.",
            "files": [],
            "backup_location": "Skipped",
            "backup_folder": "None",
            "resources_backed_up": 0,
            "status": "SKIPPED"
        }
    )

    print(
        "\n========== MODULE 8 : EVIDENCE COLLECTION ==========\n"
    )
    print("[M8] No affected Critical Pod.")
    print("[M8] Evidence collection skipped.")
    update_dashboard(
        "M8",
        "SKIPPED",
        "None",
        "No affected Critical Pod.",
        details={
            "reason": "No affected Critical Pod.",
            "files": [],
            "files_collected_count": 0,
            "evidence_dir": "None",
            "pod": "None",
            "status": "SKIPPED"
        }
    )

    print(
        "\n========== MODULE 9 : AUTO-ISOLATION ==========\n"
    )
    print("[M9] No Critical finding.")
    print("[M9] Automatic isolation skipped.")
    update_dashboard(
        "M9",
        "SKIPPED",
        "None",
        "No Critical finding.",
        details={
            "reason": "No Critical finding.",
            "affected_pod": "None",
            "replacement_pod": "None",
            "replacement_status": "Skipped",
            "status": "SKIPPED"
        }
    )

    print(
        "\n========== MODULE 10 : EVIDENCE INTEGRITY ==========\n"
    )
    print("[M10] No evidence available.")
    print("[M10] Evidence integrity verification skipped.")
    update_dashboard(
        "M10",
        "SKIPPED",
        "None",
        "No evidence available.",
        details={
            "reason": "No evidence available.",
            "file_checks": [],
            "overall_integrity": "SKIPPED",
            "verified_count": 0,
            "tampered_count": 0,
            "missing_count": 0,
            "status": "SKIPPED"
        }
    )


print(
    "\n==================================================\n"
)

# ---------------- MODULE 6 - M5 TELEGRAM + EMAIL ----------------
# ALWAYS SEND MESSAGE

if escape_detected:

    critical_pods = [
        result["pod"]
        for result in escape_results
        if result.get("severity") == "Critical"
    ]

    high_pods = [
        result["pod"]
        for result in escape_results
        if result.get("severity") == "High"
    ]

    print(
        "\nContainer escape risk detected in one or more Pods."
    )

    alert_message = (
        "🚨 MODULE 5 - CONTAINER ESCAPE DETECTION\n"
        "----------------------------------------\n\n"
        "KubeGuard SECURITY ALERT\n\n"
        "Status: SUSPICIOUS ACTIVITY DETECTED\n"
        f"Critical Pods: {', '.join(critical_pods) if critical_pods else 'None'}\n"
        f"High Risk Pods: {', '.join(high_pods) if high_pods else 'None'}\n\n"
        "Action: Critical Pods are eligible for M9 automatic isolation."
    )

else:

    print(
        "\nNo container escape indicators detected."
    )

    alert_message = (
        "🟢 MODULE 5 - CONTAINER ESCAPE DETECTION\n"
        "----------------------------------------\n\n"
        "KubeGuard STATUS UPDATE\n\n"
        "Status: NORMAL\n"
        "Severity: None\n\n"
        "Result: No container escape indicators detected."
    )


# Send M5 Telegram

m5_telegram_result = send_telegram_alert(
    alert_message
)


# Send M5 Email

m5_email_result = send_email_alert(
    alert_message
)


# M6.3 - Log M5 Alert

if escape_detected:

    critical_pods = [
        result["pod"]
        for result in escape_results
        if result.get("severity") == "Critical"
    ]

    high_pods = [
        result["pod"]
        for result in escape_results
        if result.get("severity") == "High"
    ]

    if critical_pods:

        log_alert(
            "M5",
            "CRITICAL",
            "SUSPICIOUS ACTIVITY DETECTED",
            f"Critical Pods={', '.join(critical_pods)}"
        )

    if high_pods:

        log_alert(
            "M5",
            "HIGH",
            "SUSPICIOUS ACTIVITY DETECTED",
            f"High Risk Pods={', '.join(high_pods)}"
        )

else:

    log_alert(
        "M5",
        "None",
        "NORMAL",
        "No container escape indicators detected"
    )


if m5_telegram_result["success"]:

    print("M5 Telegram Alert : SENT")

else:

    print("M5 Telegram Alert : FAILED")

    print(
        "Telegram Error :",
        m5_telegram_result.get("error", "Unknown error")
    )


if m5_email_result["success"]:

    print("M5 Email Alert    : SENT")

else:

    print("M5 Email Alert    : FAILED")

    print(
        "Email Error :",
        m5_email_result.get("error", "Unknown error")
    )


m6_status = "SENT" if (
    m5_telegram_result.get("success") or m5_email_result.get("success")
) else "FAILED"

m6_details = {
    "telegram_status": "SENT" if (m5_telegram_result.get("success") or m4_telegram_result.get("success")) else "FAILED",
    "email_status": "SENT" if (m5_email_result.get("success") or m4_email_result.get("success")) else "FAILED",
    "m4_alert": {
        "status": m4_alert_status,
        "pod": threat_data.get("pod", "") if isinstance(threat_data, dict) else "",
        "threat_pod": threat_data.get("pod", "") if isinstance(threat_data, dict) else "",
        "threat_status": threat_result.get("status", "NORMAL") if isinstance(threat_result, dict) else "NORMAL",
        "severity": threat_result.get("severity", "None") if isinstance(threat_result, dict) else "None",
        "reason": threat_result.get("reason", "") if isinstance(threat_result, dict) else "",
        "telegram_status": "SENT" if m4_telegram_result.get("success") else "FAILED",
        "email_status": "SENT" if m4_email_result.get("success") else "FAILED",
        "telegram_error": m4_telegram_result.get("error"),
        "email_error": m4_email_result.get("error"),
        "cpu": threat_data.get("cpu", "") if isinstance(threat_data, dict) else "",
        "memory": threat_data.get("memory", "") if isinstance(threat_data, dict) else "",
        "threat_action": threat_result.get("action", "None") if isinstance(threat_result, dict) else "None"
    },
    "m5_alert": {
        "escape_detected": escape_detected,
        "critical_pods": critical_pods if escape_detected else [],
        "high_pods": high_pods if escape_detected else [],
        "telegram_status": "SENT" if m5_telegram_result.get("success") else "FAILED",
        "email_status": "SENT" if m5_email_result.get("success") else "FAILED",
        "telegram_error": m5_telegram_result.get("error"),
        "email_error": m5_email_result.get("error")
    },
    "channels": [
        {"name": "Telegram", "status": "Connected" if (m5_telegram_result.get("success") or m4_telegram_result.get("success")) else ("Failed" if (m5_telegram_result.get("error") or m4_telegram_result.get("error")) else "Not configured")},
        {"name": "Email", "status": "Connected" if (m5_email_result.get("success") or m4_email_result.get("success")) else ("Failed" if (m5_email_result.get("error") or m4_email_result.get("error")) else "Not configured")}
    ]
}

update_dashboard(
    "M6",
    "COMPLETED",
    highest_severity(escape_results),
    f"M4 alerts={m4_alert_status} | M5 Telegram={m5_telegram_result.get('success', False)} | M5 Email={m5_email_result.get('success', False)}",
    details=m6_details
)


print("\n==================================================")
# ==================================================
# MODULE 11 - FORENSIC ANALYSIS + FORENSIC REPORT
# ==================================================

print(
    "\n========== MODULE 11 : FORENSIC ANALYSIS ==========\n"
)

try:

    report_path = generate_forensic_report(
        scan_result=scan_result,
        monitor_result=monitor_result,
        cluster=cluster,
        roles=roles,
        cluster_roles=cluster_roles,
        bindings=bindings,
        findings=findings,
        binding_findings=binding_findings,
        threat_data=threat_data,
        threat_result=threat_result,
        escape_results=escape_results,
        m7_backup_result=locals().get(
            "m7_backup_result",
            None
        ),
        m8_results=m8_results,
        m9_results=m9_results,
        m10_results=m10_results
    )

    print("\n==================================================")
    print("FORENSIC REPORT READY")
    print("==================================================")
    print("Open/download the PDF:")
    print(report_path)
    print("==================================================")

    fsize = "0 KB"
    if os.path.exists(report_path):
        fsize = f"{round(os.path.getsize(report_path) / 1024, 1)} KB"

    m11_details = {
        "report_path": report_path.replace("\\", "/"),
        "report_filename": os.path.basename(report_path),
        "file_size": fsize,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

    update_dashboard(
        "M11",
        "COMPLETED",
        "None",
        f"Forensic report generated: {report_path}",
        details=m11_details
    )

except Exception as e:

    update_dashboard(
        "M11",
        "FAILED",
        "High",
        str(e),
        details={"error": str(e), "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    )

    print("\n[M11] Forensic report generation failed [FAIL]")
    print("[M11] Error:", str(e))

print("All Modules Executed Successfully")
print("==================================================")

# ==================================================
# SERVE KUBEGUARD DASHBOARD
# ==================================================
print("\n" + "=" * 50)
print("             KUBEGUARD DASHBOARD")
print("=" * 50)
print("Dashboard URL: http://127.0.0.1:5000")
print("=" * 50 + "\n")

from dashboard.app import start_server
start_server(host="0.0.0.0", port=5000)



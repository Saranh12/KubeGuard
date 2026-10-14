from vuln_scan import scan_image
from monitoring import get_pod_metrics

import threading
import time
import subprocess
import json
import os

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


def update_dashboard(module, status, severity="None", message=""):

    os.makedirs("reports", exist_ok=True)

    try:
        with open(DASHBOARD_STATE, "r") as file:
            data = json.load(file)
    except (FileNotFoundError, json.JSONDecodeError):
        data = {}

    data[module] = {
        "status": status,
        "severity": severity,
        "message": message
    }

    with open(DASHBOARD_STATE, "w") as file:
        json.dump(data, file, indent=4)


def reset_dashboard_state():

    modules = {
        "M1": "NOT RUN",
        "M2": "NOT RUN",
        "M3": "NOT RUN",
        "M4": "NOT RUN",
        "M5": "NOT RUN",
        "M6": "NOT RUN",
        "M7": "NOT RUN",
        "M8": "NOT RUN",
        "M9": "NOT RUN",
        "M10": "NOT RUN",
        "M11": "NOT RUN"
    }

    os.makedirs("reports", exist_ok=True)

    state = {
        module: {
            "status": status,
            "severity": "None",
            "message": ""
        }
        for module, status in modules.items()
    }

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
    update_dashboard("M1", "FAILED", "None", scan_result["error"])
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
    f"Low={scan_result['severity_counts'].get('LOW', 0)}"
)


# -----------------------------
# MODULE 2 - MONITORING
# -----------------------------

monitor_result = get_pod_metrics()

if "error" in monitor_result:
    update_dashboard("M2", "FAILED", "None", monitor_result["error"])
    print(monitor_result["error"])
    exit()

update_dashboard(
    "M2",
    "RUNNING",
    "None",
    f"Pod={monitor_result['pod_name']} | CPU={monitor_result['cpu']} | Memory={monitor_result['memory']}"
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
    f"Dangerous roles={len(findings)} | Dangerous bindings={len(binding_findings)}"
)


# -----------------------------
# MODULE 4 - THREAT DETECTION
# -----------------------------

threat_data = get_nginx_usage()

if "error" in threat_data:
    print(threat_data["error"])
    exit()

threat_result = detect_threat(threat_data)

update_dashboard(
    "M4",
    "COMPLETED",
    threat_result.get("severity", "None"),
    threat_result.get("reason", "")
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


m4_alert_status = "SENT" if (
    m4_telegram_result.get("success") or m4_email_result.get("success")
) else "FAILED"

update_dashboard(
    "M6",
    "COMPLETED",
    threat_result.get("severity", "None"),
    f"M4 Telegram={m4_telegram_result.get('success', False)} | "
    f"M4 Email={m4_email_result.get('success', False)}"
)


# -----------------------------
# MODULE 5 - CONTAINER ESCAPE
# -----------------------------

pods = get_pods()

if isinstance(pods, dict) and "error" in pods:
    print(pods["error"])
    exit()

escape_results = detect_escape_indicators(pods)

if isinstance(escape_results, dict) and "error" in escape_results:
    update_dashboard("M5", "FAILED", "None", escape_results["error"])
else:
    m5_severity = highest_severity(escape_results)
    m5_findings_count = sum(
        len(result.get("findings", []))
        for result in escape_results
    )
    update_dashboard(
        "M5",
        "COMPLETED",
        m5_severity,
        f"Pods checked={len(escape_results)} | Escape indicators={m5_findings_count}"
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
        update_dashboard("M7", "COMPLETED", "None", f"Backup created: {m7_backup_result}")
    else:
        print("[M7] Backup failed.")
        update_dashboard("M7", "FAILED", "High", "Backup creation failed")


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

                update_dashboard(
                    "M8",
                    "COMPLETED",
                    "None",
                    f"Evidence collected for Pod={pod_name}"
                )

                print(
                    f"[M8] Evidence directory captured: {evidence_dir}"
                )

            else:

                m8_results.append({
                    "pod": pod_name,
                    "success": False,
                    "error": (
                        m8_process.stderr.strip()
                        or "M8 evidence collection failed."
                    )
                })

                update_dashboard(
                    "M8",
                    "FAILED",
                    "High",
                    f"Evidence collection failed for Pod={pod_name}"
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

            update_dashboard("M8", "FAILED", "High", str(e))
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
            update_dashboard(
                "M9",
                "COMPLETED",
                "None",
                f"Pod={pod_name} isolated successfully"
            )

            replacement = m9_result.get("replacement", {})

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

            update_dashboard(
                "M9",
                "SKIPPED",
                "None",
                m9_result.get("error", "Action skipped")
            )

            print(
                "[M9] Action skipped:",
                m9_result.get("error")
            )

        else:

            update_dashboard(
                "M9",
                "FAILED",
                "Critical",
                m9_result.get("error", "Unknown error")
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
                text=True
            )

            if m10_process.stdout:
                print(m10_process.stdout.rstrip())

            if m10_process.returncode == 0:

                m10_results.append({
                    "pod": result["pod"],
                    "success": True,
                    "evidence_dir": evidence_dir
                })

                update_dashboard(
                    "M10",
                    "COMPLETED",
                    "None",
                    f"Evidence integrity verified for Pod={result['pod']}"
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
                    f"Evidence integrity verification failed for Pod={result['pod']}"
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

            update_dashboard("M10", "FAILED", "Critical", str(e))
            print("[M10] Error:", str(e))


else:

    print(
        "\n========== MODULE 7 : BACKUP ==========\n"
    )
    print("[M7] No Critical container escape finding.")
    print("[M7] Backup skipped.")
    update_dashboard("M7", "SKIPPED", "None", "No Critical container escape finding")

    print(
        "\n========== MODULE 8 : EVIDENCE COLLECTION ==========\n"
    )
    print("[M8] No affected Critical Pod.")
    print("[M8] Evidence collection skipped.")
    update_dashboard("M8", "SKIPPED", "None", "No affected Critical Pod")

    print(
        "\n========== MODULE 9 : AUTO-ISOLATION ==========\n"
    )
    print("[M9] No Critical finding.")
    print("[M9] Automatic isolation skipped.")
    update_dashboard("M9", "SKIPPED", "None", "No Critical finding")

    print(
        "\n========== MODULE 10 : EVIDENCE INTEGRITY ==========\n"
    )
    print("[M10] No evidence available.")
    print("[M10] Evidence integrity verification skipped.")
    update_dashboard("M10", "SKIPPED", "None", "No evidence available")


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

update_dashboard(
    "M6",
    "COMPLETED",
    highest_severity(escape_results),
    f"M4 alerts={m4_alert_status} | M5 Telegram={m5_telegram_result.get('success', False)} | M5 Email={m5_email_result.get('success', False)}"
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

    update_dashboard(
        "M11",
        "COMPLETED",
        "None",
        f"Forensic report generated: {report_path}"
    )

except Exception as e:

    update_dashboard(
        "M11",
        "FAILED",
        "High",
        str(e)
    )

    print("\n[M11] Forensic report generation failed ❌")
    print("[M11] Error:", str(e))

print("All Modules Executed Successfully")
print("==================================================")


from vuln_scan import scan_image
from monitoring import get_pod_metrics

import threading
import time
import subprocess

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
    print(scan_result["error"])
    exit()


# -----------------------------
# MODULE 2 - MONITORING
# -----------------------------

monitor_result = get_pod_metrics()

if "error" in monitor_result:
    print(monitor_result["error"])
    exit()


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


# -----------------------------
# MODULE 4 - THREAT DETECTION
# -----------------------------

threat_data = get_nginx_usage()

if "error" in threat_data:
    print(threat_data["error"])
    exit()

threat_result = detect_threat(threat_data)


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


# -----------------------------
# MODULE 5 - CONTAINER ESCAPE
# -----------------------------

pods = get_pods()

if isinstance(pods, dict) and "error" in pods:
    print(pods["error"])
    exit()

escape_results = detect_escape_indicators(pods)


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
    else:
        print("[M7] Backup failed.")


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

            print(
                "[M9] Action skipped:",
                m9_result.get("error")
            )

        else:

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

            print("[M10] Error:", str(e))


else:

    print(
        "\n========== MODULE 7 : BACKUP ==========\n"
    )
    print("[M7] No Critical container escape finding.")
    print("[M7] Backup skipped.")

    print(
        "\n========== MODULE 8 : EVIDENCE COLLECTION ==========\n"
    )
    print("[M8] No affected Critical Pod.")
    print("[M8] Evidence collection skipped.")

    print(
        "\n========== MODULE 9 : AUTO-ISOLATION ==========\n"
    )
    print("[M9] No Critical finding.")
    print("[M9] Automatic isolation skipped.")

    print(
        "\n========== MODULE 10 : EVIDENCE INTEGRITY ==========\n"
    )
    print("[M10] No evidence available.")
    print("[M10] Evidence integrity verification skipped.")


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

except Exception as e:

    print("\n[M11] Forensic report generation failed ❌")
    print("[M11] Error:", str(e))

print("All Modules Executed Successfully")
print("==================================================")


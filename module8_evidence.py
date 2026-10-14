import subprocess
import os
from datetime import datetime


EVIDENCE_DIR = "evidence"


def run_kubectl(args):
    try:
        result = subprocess.run(
            ["kubectl"] + args,
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            return None, result.stderr.strip()

        return result.stdout, None

    except Exception as e:
        return None, str(e)


def collect_evidence(pod_name, namespace="default"):

    print("\n========== MODULE 8 : EVIDENCE COLLECTION ==========\n")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    incident_dir = os.path.join(
        EVIDENCE_DIR,
        f"incident_{timestamp}_{pod_name}"
    )

    os.makedirs(incident_dir, exist_ok=True)

    print(f"[M8] Affected Pod : {pod_name}")
    print(f"[M8] Namespace    : {namespace}")
    print(f"[M8] Evidence Directory : {incident_dir}")

    evidence = [
        (
            "pod.yaml",
            ["get", "pod", pod_name, "-n", namespace, "-o", "yaml"]
        ),
        (
            "pod_status.txt",
            ["get", "pod", pod_name, "-n", namespace]
        ),
        (
            "pod_describe.txt",
            ["describe", "pod", pod_name, "-n", namespace]
        ),
        (
            "pod_logs.txt",
            ["logs", pod_name, "-n", namespace]
        )
    ]

    successful = 0

    for filename, command in evidence:

        print(f"[M8] Collecting {filename}...")

        output, error = run_kubectl(command)

        if error:
            print(f"[M8] Warning: {error}")

            output = (
                "Evidence collection failed.\n\n"
                + error
            )

        file_path = os.path.join(
            incident_dir,
            filename
        )

        with open(file_path, "w") as file:
            file.write(output or "")

        print(f"[M8] Saved: {file_path}")

        if output:
            successful += 1

    print("\n[M8] Evidence Summary")
    print("-------------------------")
    print(f"[M8] Evidence files collected : {successful}")
    print(f"[M8] Evidence location        : {incident_dir}")

    if successful > 0:
        print("[M8] Evidence Collection : SUCCESS")
        print(f"[M8] EVIDENCE_DIRECTORY: {incident_dir}")
        return incident_dir

    print("[M8] Evidence Collection : FAILED")
    return None


def main():

    pod_name = input("Enter Pod name: ").strip()

    if not pod_name:
        print("[M8] Error: Pod name is required.")
        return

    collect_evidence(pod_name)


if __name__ == "__main__":
    main()
import subprocess
import os
from datetime import datetime


BACKUP_DIR = "backups"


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


def create_backup():
    print("\n========== MODULE 7 : BACKUP ==========\n")

    os.makedirs(BACKUP_DIR, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_path = os.path.join(
        BACKUP_DIR,
        f"backup_{timestamp}"
    )

    os.makedirs(backup_path, exist_ok=True)

    print(f"[M7] Backup directory: {backup_path}")

    resources = [
        ("pods.yaml", ["get", "pods", "-o", "yaml"]),
        ("deployments.yaml", ["get", "deployments", "-o", "yaml"]),
        ("services.yaml", ["get", "services", "-o", "yaml"]),
        ("configmaps.yaml", ["get", "configmaps", "-o", "yaml"]),
        ("secrets.yaml", ["get", "secrets", "-o", "yaml"]),
        ("networkpolicies.yaml", ["get", "networkpolicies", "-o", "yaml"])
    ]

    successful = 0

    for filename, command in resources:

        print(f"[M7] Backing up {command[1]}...")

        output, error = run_kubectl(command)

        if error:
            print(f"[M7] Warning: {error}")
            continue

        file_path = os.path.join(
            backup_path,
            filename
        )

        with open(file_path, "w") as file:
            file.write(output)

        print(f"[M7] Saved: {file_path}")

        successful += 1

    print("\n[M7] Backup Summary")
    print("-------------------------")
    print(f"[M7] Resources backed up : {successful}")
    print(f"[M7] Backup location     : {backup_path}")

    if successful > 0:
        print("[M7] Backup Status      : SUCCESS")
        return backup_path

    print("[M7] Backup Status      : FAILED")
    return None


def main():
    create_backup()


if __name__ == "__main__":
    main()
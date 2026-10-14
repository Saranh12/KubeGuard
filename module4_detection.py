import subprocess

CPU_THRESHOLD = 200
MEMORY_THRESHOLD = 100


def get_nginx_usage():

    try:

        result = subprocess.run(
            ["kubectl", "top", "pod", "-l", "app=nginx", "--no-headers"],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            return {
                "error": result.stderr.strip()
            }

        output = result.stdout.strip()

        if not output:
            return {
                "error": "NGINX Pod not found or metrics not available"
            }

        parts = output.split()

        return {
            "pod": parts[0],
            "cpu": parts[1],
            "memory": parts[2]
        }

    except Exception as e:

        return {
            "error": str(e)
        }


def cpu_to_millicores(cpu):

    try:

        if cpu.endswith("m"):
            return float(cpu[:-1])

        if cpu.endswith("n"):
            return float(cpu[:-1]) / 1000000

        return float(cpu) * 1000

    except:

        return 0


def memory_to_mebibytes(memory):

    try:

        if memory.endswith("Mi"):
            return float(memory[:-2])

        if memory.endswith("Gi"):
            return float(memory[:-2]) * 1024

        if memory.endswith("Ki"):
            return float(memory[:-2]) / 1024

        return 0

    except:

        return 0


def detect_threat(data):

    if "error" in data:

        return {
            "status": "ERROR",
            "severity": "None",
            "reason": data["error"]
        }

    cpu = cpu_to_millicores(data["cpu"])
    memory = memory_to_mebibytes(data["memory"])

    # CPU suspicious
    if cpu > CPU_THRESHOLD:

        return {
            "status": "SUSPICIOUS ACTIVITY DETECTED",
            "severity": "High",
            "reason": "Abnormally high CPU usage detected."
        }

    # Memory suspicious
    if memory > MEMORY_THRESHOLD:

        return {
            "status": "SUSPICIOUS ACTIVITY DETECTED",
            "severity": "High",
            "reason": "Abnormally high memory usage detected."
        }

    # Normal
    return {
        "status": "NORMAL",
        "severity": "None",
        "reason": "No suspicious activity detected."
    }


def main():

    data = get_nginx_usage()

    if "error" in data:

        print("\n========== MODULE 4 : THREAT DETECTION ==========\n")

        print("Error :", data["error"])

        return

    result = detect_threat(data)

    print("\n========== MODULE 4 : THREAT DETECTION ==========\n")

    print("Pod      :", data["pod"])
    print("CPU      :", data["cpu"])
    print("Memory   :", data["memory"])
    print()
    print("Status   :", result["status"])
    print("Severity :", result["severity"])
    print("Reason   :", result["reason"])

    print("\n==================================================\n")


if __name__ == "__main__":
    main()
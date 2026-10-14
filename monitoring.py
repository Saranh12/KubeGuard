import subprocess
import time


def get_pod_metrics():

    # Run kubectl top pods
    result = subprocess.run(
        ["kubectl", "top", "pods"],
        capture_output=True,
        text=True
    )

    # Check for errors
    if result.returncode != 0:
        return {
            "error": result.stderr.strip()
        }

    # Split output into lines
    lines = result.stdout.strip().split("\n")

    # If no pods exist
    if len(lines) < 2:
        return {
            "error": "No pods found"
        }

    # Find the Nginx pod
    for line in lines[1:]:

        pod = line.split()

        if len(pod) >= 3 and pod[0].startswith("nginx-"):

            return {
                "pod_name": pod[0],
                "cpu": pod[1],
                "memory": pod[2]
            }

    return {
        "error": "Running Nginx pod metrics not found"
    }


# ==========================================
# CONTINUOUS MONITORING
# ==========================================

def continuous_monitoring():

    print(
        "\n========== MODULE 2 : CONTINUOUS MONITORING ==========\n"
    )

    while True:

        metrics = get_pod_metrics()

        if "error" in metrics:

            print(
                "Error :",
                metrics["error"]
            )

        else:

            print(
                "Pod      :",
                metrics["pod_name"]
            )

            print(
                "CPU      :",
                metrics["cpu"]
            )

            print(
                "Memory   :",
                metrics["memory"]
            )

            print(
                "------------------------------------------"
            )

        # Check every 5 seconds
        time.sleep(5)


# ==========================================
# TEST MODULE 2 DIRECTLY
# ==========================================

if __name__ == "__main__":

    continuous_monitoring()
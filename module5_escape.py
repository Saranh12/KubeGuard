import subprocess
import json


def get_pods():

    try:
        result = subprocess.run(
            [
                "kubectl",
                "get",
                "pods",
                "-o",
                "json"
            ],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            return {
                "error": result.stderr.strip()
            }

        data = json.loads(result.stdout)

        if not data["items"]:
            return {
                "error": "No Pods found"
            }

        return data["items"]

    except Exception as e:

        return {
            "error": str(e)
        }


def detect_escape_indicators(pods):

    if "error" in pods:
        return pods

    results = []

    dangerous_caps = [
        "SYS_ADMIN",
        "SYS_PTRACE",
        "NET_ADMIN"
    ]

    for pod in pods:

        findings = []
        severity = "None"

        spec = pod.get(
            "spec",
            {}
        )

        pod_name = pod[
            "metadata"
        ]["name"]

        # ---------------------------------
        # Check containers
        # ---------------------------------

        for container in spec.get(
            "containers",
            []
        ):

            security = container.get(
                "securityContext",
                {}
            )

            # Privileged container
            if security.get(
                "privileged"
            ) is True:

                findings.append(
                    "Privileged container detected."
                )

                severity = "Critical"

            # Dangerous capabilities
            capabilities = security.get(
                "capabilities",
                {}
            )

            add_caps = capabilities.get(
                "add",
                []
            )

            for cap in add_caps:

                if cap in dangerous_caps:

                    findings.append(
                        f"Dangerous capability detected: {cap}"
                    )

                    if severity != "Critical":

                        severity = "High"

        # ---------------------------------
        # Host PID
        # ---------------------------------

        if spec.get(
            "hostPID"
        ) is True:

            findings.append(
                "Host PID namespace enabled."
            )

            if severity == "None":

                severity = "High"

        # ---------------------------------
        # Host Network
        # ---------------------------------

        if spec.get(
            "hostNetwork"
        ) is True:

            findings.append(
                "Host network namespace enabled."
            )

            if severity == "None":

                severity = "High"

        # ---------------------------------
        # Host IPC
        # ---------------------------------

        if spec.get(
            "hostIPC"
        ) is True:

            findings.append(
                "Host IPC namespace enabled."
            )

            if severity == "None":

                severity = "High"

        # ---------------------------------
        # Host filesystem
        # ---------------------------------

        for volume in spec.get(
            "volumes",
            []
        ):

            if "hostPath" in volume:

                path = volume[
                    "hostPath"
                ].get(
                    "path",
                    ""
                )

                findings.append(
                    f"Host filesystem mount detected: {path}"
                )

                if severity == "None":

                    severity = "High"

        # ---------------------------------
        # Final status
        # ---------------------------------

        if len(findings) == 0:

            status = "NORMAL"

        else:

            status = "SUSPICIOUS ACTIVITY DETECTED"

        results.append({
            "pod": pod_name,
            "findings": findings,
            "severity": severity,
            "status": status
        })

    return results


def main():

    pods = get_pods()

    results = detect_escape_indicators(
        pods
    )

    print(
        "\n========== MODULE 5 : CONTAINER ESCAPE DETECTION ==========\n"
    )

    if isinstance(
        results,
        dict
    ) and "error" in results:

        print(
            "Error :",
            results["error"]
        )

        return

    suspicious_found = False

    for result in results:

        print(
            "Pod      :",
            result["pod"]
        )

        print(
            "Status   :",
            result["status"]
        )

        print(
            "Severity :",
            result["severity"]
        )

        if len(
            result["findings"]
        ) == 0:

            print(
                "Reason   : No container escape indicators detected."
            )

        else:

            suspicious_found = True

            print(
                "Reason   :"
            )

            for finding in result[
                "findings"
            ]:

                print(
                    "-",
                    finding
                )

        print(
            "\n------------------------------------------------------------\n"
        )

    if suspicious_found:

        print(
            "Container escape risk detected in one or more Pods."
        )

    else:

        print(
            "No container escape indicators detected in the cluster."
        )

    print(
        "\n============================================================\n"
    )


if __name__ == "__main__":
    main()
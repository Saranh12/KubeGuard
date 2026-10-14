import subprocess
import json


def scan_image(image_name):
    # Run Trivy and get JSON output
    result = subprocess.run(
        [
            "trivy",
            "image",
            "--format",
            "json",
            "--scanners",
            "vuln",
            image_name
        ],
        capture_output=True,
        text=True
    )

    # Check if Trivy failed
    if result.returncode != 0:
        return {
            "error": result.stderr
        }

    # Convert JSON text to Python dictionary
    data = json.loads(result.stdout)

    # Store vulnerability counts
    counts = {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0
    }

    # Store Critical CVE IDs
    critical_cves = []

    # Loop through every scan result
    for res in data.get("Results", []):

        # Get all vulnerabilities
        vulnerabilities = res.get("Vulnerabilities", [])

        # Loop through each vulnerability
        for vuln in vulnerabilities:

            severity = vuln.get("Severity")

            if severity in counts:
                counts[severity] += 1

            if severity == "CRITICAL":
                critical_cves.append(
                    vuln.get("VulnerabilityID")
                )

    # Decide deployment status
    deployment_blocked = counts["CRITICAL"] > 0

    # Return final result
    return {
        "image": image_name,
        "severity_counts": counts,
        "critical_cve_ids": critical_cves,
        "deployment_blocked": deployment_blocked
    }


# Test
if __name__ == "__main__":
    result = scan_image("nginx:latest")
    print(json.dumps(result, indent=4))
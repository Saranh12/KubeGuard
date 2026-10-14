from flask import Flask, render_template, jsonify
from pathlib import Path
from datetime import datetime
import json
import subprocess

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent

STATE_FILE = BASE_DIR / "reports" / "dashboard_state.json"
REPORTS_DIR = BASE_DIR / "reports"
BACKUPS_DIR = BASE_DIR / "backups"
EVIDENCE_DIR = BASE_DIR / "evidence"
INTEGRITY_DIR = BASE_DIR / "integrity"
LOGS_DIR = BASE_DIR / "logs"


def read_json_file(path):
    try:
        if path.exists():
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception as e:
        return {"error": str(e)}

    return {}


def get_project_state():
    state = read_json_file(STATE_FILE)

    return {
        "state": state,
        "last_updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }


def list_files(directory):
    result = []

    if not directory.exists():
        return result

    for item in sorted(directory.iterdir()):
        try:
            result.append({
                "name": item.name,
                "type": "directory" if item.is_dir() else "file",
                "size": item.stat().st_size if item.is_file() else 0,
                "modified": datetime.fromtimestamp(
                    item.stat().st_mtime
                ).strftime("%Y-%m-%d %H:%M:%S")
            })
        except Exception:
            pass

    return result


def get_directory_data():
    return {
        "reports": list_files(REPORTS_DIR),
        "backups": list_files(BACKUPS_DIR),
        "evidence": list_files(EVIDENCE_DIR),
        "integrity": list_files(INTEGRITY_DIR),
        "logs": list_files(LOGS_DIR)
    }


def get_kubernetes_data():
    data = {
        "connected": False,
        "nodes": [],
        "pods": [],
        "namespaces": []
    }

    try:
        result = subprocess.run(
            [
                "kubectl",
                "get",
                "nodes",
                "-o",
                "json"
            ],
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode == 0:
            raw = json.loads(result.stdout)

            for item in raw.get("items", []):
                metadata = item.get("metadata", {})
                status = item.get("status", {})

                conditions = status.get("conditions", [])

                ready = "Unknown"

                for condition in conditions:
                    if condition.get("type") == "Ready":
                        ready = condition.get("status")

                data["nodes"].append({
                    "name": metadata.get("name", "Unknown"),
                    "ready": ready,
                    "version": status.get(
                        "nodeInfo", {}
                    ).get("kubeletVersion", "Unknown")
                })

            data["connected"] = True

    except Exception:
        pass

    try:
        result = subprocess.run(
            [
                "kubectl",
                "get",
                "pods",
                "-A",
                "-o",
                "json"
            ],
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode == 0:
            raw = json.loads(result.stdout)

            for item in raw.get("items", []):
                metadata = item.get("metadata", {})
                status = item.get("status", {})

                data["pods"].append({
                    "name": metadata.get("name", "Unknown"),
                    "namespace": metadata.get(
                        "namespace", "Unknown"
                    ),
                    "status": status.get(
                        "phase", "Unknown"
                    ),
                    "restarts": sum(
                        container.get("restartCount", 0)
                        for container in status.get(
                            "containerStatuses", []
                        )
                    )
                })

    except Exception:
        pass

    try:
        result = subprocess.run(
            [
                "kubectl",
                "get",
                "namespaces",
                "-o",
                "json"
            ],
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode == 0:
            raw = json.loads(result.stdout)

            for item in raw.get("items", []):
                data["namespaces"].append(
                    item.get("metadata", {}).get(
                        "name", "Unknown"
                    )
                )

    except Exception:
        pass

    return data


@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/state")
def api_state():
    return jsonify(get_project_state())


@app.route("/api/files")
def api_files():
    return jsonify(get_directory_data())


@app.route("/api/kubernetes")
def api_kubernetes():
    return jsonify(get_kubernetes_data())


@app.route("/api/all")
def api_all():
    return jsonify({
        "project": get_project_state(),
        "files": get_directory_data(),
        "kubernetes": get_kubernetes_data()
    })


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )

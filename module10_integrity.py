import os
import hashlib
import json
import sys

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

INTEGRITY_DIR = "integrity"


def calculate_hash(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        while chunk := file.read(4096):
            sha256.update(chunk)

    return sha256.hexdigest()


def create_hashes(evidence_dir):

    incident_name = os.path.basename(evidence_dir)

    integrity_path = os.path.join(
        INTEGRITY_DIR,
        incident_name
    )

    os.makedirs(integrity_path, exist_ok=True)

    hash_file = os.path.join(
        integrity_path,
        "hashes.txt"
    )

    # IMPORTANT:
    # Never overwrite the original hashes.
    if os.path.exists(hash_file):
        print("[M10] Original hashes already exist.")
        print("[M10] Skipping hash creation.")
        return hash_file

    print("\n========== MODULE 10 : EVIDENCE INTEGRITY ==========\n")
    print(f"[M10] Evidence directory : {evidence_dir}")
    print(f"[M10] Integrity directory: {integrity_path}")

    with open(hash_file, "w") as output:

        for filename in sorted(os.listdir(evidence_dir)):

            file_path = os.path.join(
                evidence_dir,
                filename
            )

            if not os.path.isfile(file_path):
                continue

            file_hash = calculate_hash(file_path)

            output.write(
                f"{filename} : {file_hash}\n"
            )

            print(f"[M10] {filename} : HASH CREATED")

    print(f"\n[M10] Original hashes saved: {hash_file}")

    return hash_file


def update_dashboard_state(evidence_dir, hash_file, all_verified, verified_count, tampered_count, missing_count, file_checks):
    state_file = os.path.join("reports", "dashboard_state.json")
    if not os.path.exists(state_file):
        return
    try:
        from datetime import datetime
        with open(state_file, "r") as f:
            data = json.load(f)
        
        overall = "VERIFIED" if all_verified else ("TAMPERED" if tampered_count > 0 else "FAILED")
        status = "COMPLETED" if all_verified else "FAILED"
        sev = "None" if all_verified else "Critical"
        
        m10_details = {
            "evidence_dir": evidence_dir.replace("\\", "/"),
            "integrity_dir": os.path.dirname(hash_file).replace("\\", "/"),
            "hash_file": hash_file.replace("\\", "/"),
            "overall_integrity": overall,
            "verified_count": verified_count,
            "tampered_count": tampered_count,
            "missing_count": missing_count,
            "file_checks": file_checks,
            "checks": file_checks,
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        
        entry = {
            "status": status,
            "severity": sev,
            "message": f"Evidence integrity: {overall}",
            "details": m10_details
        }
        
        data.setdefault("modules", {})
        data["modules"]["M10"] = entry
        data["modules"]["m10"] = entry
        data["M10"] = entry
        data["m10"] = entry
        
        if "overview" in data:
            data["overview"]["evidence_integrity"] = overall
            if not all_verified:
                data["overview"]["overall_risk"] = "CRITICAL"
        
        with open(state_file, "w") as f:
            json.dump(data, f, indent=4)
    except Exception as e:
        print(f"[M10] Dashboard state update warning: {e}")



def verify_hashes(evidence_dir, hash_file):

    print("\n[M10] Verifying evidence...")

    if not os.path.exists(hash_file):
        print("[M10] Original hash file not found.")
        return False

    all_verified = True
    verified_count = 0
    tampered_count = 0
    missing_count = 0
    file_checks = []

    with open(hash_file, "r") as file:
        saved_hashes = file.readlines()

    for line in saved_hashes:

        line = line.strip()

        if not line:
            continue

        filename, original_hash = line.split(" : ")

        file_path = os.path.join(
            evidence_dir,
            filename
        )

        if not os.path.exists(file_path):

            print(f"[M10] {filename} : MISSING [FAIL]")
            all_verified = False
            missing_count += 1
            file_checks.append({
                "filename": filename,
                "original_hash": original_hash,
                "current_hash": "None",
                "status": "MISSING"
            })
            continue

        current_hash = calculate_hash(file_path)

        if current_hash == original_hash:

            print(f"[M10] {filename} : VERIFIED [OK]")
            verified_count += 1
            file_checks.append({
                "filename": filename,
                "original_hash": original_hash,
                "current_hash": current_hash,
                "status": "VERIFIED"
            })

        else:

            print(f"[M10] {filename} : TAMPERED [FAIL]")
            print(f"[M10] Original : {original_hash}")
            print(f"[M10] Current  : {current_hash}")

            all_verified = False
            tampered_count += 1
            file_checks.append({
                "filename": filename,
                "original_hash": original_hash,
                "current_hash": current_hash,
                "status": "TAMPERED"
            })

    print()

    if all_verified:
        print("[M10] Evidence Integrity : VERIFIED")
    else:
        print("[M10] Evidence Integrity : FAILED")

    update_dashboard_state(
        evidence_dir,
        hash_file,
        all_verified,
        verified_count,
        tampered_count,
        missing_count,
        file_checks
    )

    return all_verified


def main():

    import sys
    if len(sys.argv) > 1:
        evidence_dir = sys.argv[1].strip()
    else:
        evidence_dir = input(
            "Enter evidence directory: "
        ).strip()

    if not evidence_dir:
        if os.path.exists("evidence"):
            subdirs = [os.path.join("evidence", d) for d in os.listdir("evidence") if os.path.isdir(os.path.join("evidence", d))]
            if subdirs:
                subdirs.sort(key=os.path.getmtime, reverse=True)
                evidence_dir = subdirs[0]
                print(f"[M10] Using latest evidence directory: {evidence_dir}")

    if not evidence_dir:
        print("[M10] Evidence directory is required.")
        return

    hash_file = create_hashes(evidence_dir)

    if hash_file:
        verify_hashes(
            evidence_dir,
            hash_file
        )


if __name__ == "__main__":
    main()

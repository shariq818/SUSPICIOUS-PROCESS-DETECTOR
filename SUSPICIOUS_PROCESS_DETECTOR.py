# Suspicious Process Detector v1.0
# Author: Paradox (shariq818)

import subprocess
import datetime
import os

# Get script directory
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))

# List of suspicious process names
SUSPICIOUS = [
    "keylogger", "rat", "hacktool", "minerd", "cryptominer",
    "svch0st.exe", "malware.exe", "trojan.exe"
]

def get_running_processes():
    """Return running processes on Windows."""
    result = subprocess.run(["tasklist"], stdout=subprocess.PIPE, text=True)
    return result.stdout.splitlines()

def detect_suspicious_processes():
    processes = get_running_processes()
    found = []

    for line in processes:
        for bad in SUSPICIOUS:
            if bad.lower() in line.lower():
                found.append(line.strip())

    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    output_file = os.path.join(CURRENT_DIR, f"suspicious_process_report_{timestamp}.txt")

    with open(output_file, "w") as f:
        if found:
            f.write("Suspicious Processes Found:\n\n")
            for p in found:
                f.write(p + "\n")
        else:
            f.write("No suspicious processes detected.\n")

    print(f"Scan complete. Report saved as: {output_file}")


if __name__ == "__main__":
    print("Scanning for suspicious processes...")
    detect_suspicious_processes()
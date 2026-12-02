import subprocess
import os

import sys
target = sys.argv[1] if len(sys.argv) > 1 else "192.168.1.131"

xml_out = "results/scan_result.xml"
txt_out = "results/scan_result.txt"

print(f"Scanning {target} ...")

try:
    # -oX: lưu XML cho analyst.py | -oN: lưu văn bản dễ đọc
    result = subprocess.run(
        ["nmap", "-sV", "-T3", "-oX", xml_out, "-oN", txt_out, target],
        capture_output=True, text=True, timeout=120
    )
    print(result.stdout)

    if result.returncode == 0:
        print(f"Scan completed. XML: {xml_out} ({os.path.getsize(xml_out)} byte)")
    else:
        print("Scan failed with return code:", result.returncode)
        print(result.stderr)

except FileNotFoundError:
    print("Error: nmap command not found")
except subprocess.TimeoutExpired:
    print("Error: nmap command timed out")
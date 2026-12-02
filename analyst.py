import xml.etree.ElementTree as ET
import json
import sys

def parse_nmap(xml_file):
    """Đọc file XML của nmap, trả về danh sách các port đang mở."""
    root = ET.parse(xml_file).getroot()
    findings = []

    for host in root.findall("host"):
        addr = host.find("address")
        ip = addr.get("addr") if addr is not None else "unknown"

        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue

            svc = port.find("service")
            get = (lambda k: svc.get(k, "") if svc is not None else "")

            findings.append({
                "host": ip,
                "port": int(port.get("portid")),
                "protocol": port.get("protocol"),
                "service": get("name") or "unknown",
                "product": get("product"),
                "version": get("version"),
            })
    return findings

def print_report(findings):
    print("\n===== NMAP SCAN REPORT =====")
    for f in sorted(findings, key=lambda x: (x["host"], x["port"])):
        software = f"{f['product']} {f['version']}".strip() or "unknown"
        print(f"[OPEN] {f['host']}:{f['port']}/{f['protocol']}  "
              f"{f['service']}  ({software})")
    print("=" * 30)
    print(f"Total open ports: {len(findings)}")

if __name__ == "__main__":
    xml_file = sys.argv[1] if len(sys.argv) > 1 else "results/scan_result.xml"
    try:
        data = parse_nmap(xml_file)
    except ET.ParseError as e:
        sys.exit(f"Error: Failed to parse XML file {xml_file}: {e}")

    print_report(data)

    with open("results/report.json", "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print("Đã lưu results/report.json")
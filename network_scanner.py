import subprocess
import sys
import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime

RESULTS_DIR = "results"
os.makedirs(RESULTS_DIR, exist_ok=True)

# IP được coi là router/gateway -> chỉ quét nhẹ, không chạy script vuln
# (thiết bị mạng lõi dễ bị ảnh hưởng/treo khi bị dồn nhiều script cùng lúc)
ROUTER_IPS = {"192.168.1.1"}

# IP muốn bỏ qua hoàn toàn (ví dụ máy không muốn động vào)
SKIP_IPS = set()

RISK_RULES = {
    21:   ("CAO", "FTP không mã hóa"),
    23:   ("CAO", "Telnet không mã hóa"),
    445:  ("CAO", "SMB - mục tiêu phổ biến của ransomware"),
    3389: ("CAO", "RDP - hay bị dò mật khẩu"),
    135:  ("TRUNG BÌNH", "MSRPC không nên lộ ra ngoài"),
    139:  ("TRUNG BÌNH", "NetBIOS lộ thông tin máy"),
    3306: ("TRUNG BÌNH", "MySQL nên giới hạn truy cập"),
    5432: ("TRUNG BÌNH", "PostgreSQL nên giới hạn truy cập"),
    1433: ("TRUNG BÌNH", "MS SQL nên giới hạn truy cập"),
}

# Gợi ý loại thiết bị dựa trên cổng đặc trưng
PORT_DEVICE_HINTS = {
    62078: "Apple (lockdownd - đồng bộ iOS)",
    5353:  "mDNS - thường là Apple/IoT",
    1900:  "UPnP - thường là router/smart TV/IoT",
    9100:  "Máy in mạng (RAW/JetDirect)",
    515:   "Máy in mạng (LPD)",
    631:   "Máy in mạng (IPP)",
    554:   "Camera IP / RTSP streaming",
    8008:  "Chromecast/Google Cast",
    8009:  "Chromecast/Google Cast",
    53:    "Có thể là router/gateway (DNS)",
}

# Gợi ý loại thiết bị dựa trên tên hãng trong MAC vendor (không phân biệt hoa thường)
VENDOR_DEVICE_HINTS = [
    ("apple", "Thiết bị Apple (iPhone/iPad/Mac)"),
    ("samsung", "Thiết bị Samsung (điện thoại/TV)"),
    ("xiaomi", "Thiết bị Xiaomi"),
    ("huawei", "Thiết bị Huawei"),
    ("tp-link", "Router/thiết bị mạng TP-Link"),
    ("tplink", "Router/thiết bị mạng TP-Link"),
    ("vietnam post", "Modem/router do ISP (VNPT) cấp"),
    ("viettel", "Modem/router do ISP (Viettel) cấp"),
    ("fpt", "Modem/router do ISP (FPT) cấp"),
    ("intel", "Card mạng PC/laptop (Intel)"),
    ("realtek", "Card mạng PC (Realtek)"),
    ("raspberry pi", "Raspberry Pi"),
]


def discover_hosts(subnet):
    """Quét cả dải mạng, trả về danh sách (ip, mac, vendor) đang hoạt động."""
    print(f"[*] Đang dò thiết bị trong {subnet} ...")
    xml_out = f"{RESULTS_DIR}/discovery.xml"
    try:
        subprocess.run(
            ["nmap", "-sn", "-oX", xml_out, subnet],
            capture_output=True, text=True, timeout=180, check=True
        )
    except FileNotFoundError:
        sys.exit("Lỗi: chưa cài nmap")
    except subprocess.TimeoutExpired:
        sys.exit(f"Lỗi: dò mạng '{subnet}' quá thời gian cho phép. "
                  f"Kiểm tra lại dải mạng bằng lệnh 'ipconfig'.")
    except subprocess.CalledProcessError as e:
        sys.exit(f"Lỗi khi dò mạng: {e.stderr}")

    root = ET.parse(xml_out).getroot()
    hosts = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue

        ip, mac, vendor = None, None, ""
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr")
            elif addr.get("addrtype") == "mac":
                mac = addr.get("addr")
                vendor = addr.get("vendor", "")

        if ip:
            hosts.append({"ip": ip, "mac": mac, "vendor": vendor})
    return hosts


def scan_host(host_info):
    """Quét cổng/dịch vụ cho một IP. Router chỉ quét nhẹ, máy khác quét sâu + vuln."""
    ip = host_info["ip"]
    is_router = ip in ROUTER_IPS
    xml_out = f"{RESULTS_DIR}/scan_{ip.replace('.', '_')}.xml"

    if is_router:
        print(f"[*] {ip} là router -> chỉ quét nhẹ (không chạy script vuln)")
        cmd = ["nmap", "-sV", "-T3", "--top-ports", "50", "-oX", xml_out, ip]
        timeout = 60
    else:
        print(f"[*] Đang quét sâu {ip} ...")
        cmd = ["nmap", "-sV", "-T3", "--top-ports", "200",
               "--script", "vuln", "-oX", xml_out, ip]
        timeout = 300

    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        print(f"    [!] Quét {ip} quá thời gian, bỏ qua")
        return None
    return xml_out


def guess_device_type(vendor, open_ports):
    """Đoán loại thiết bị dựa trên MAC vendor và các cổng mở."""
    vendor_lower = (vendor or "").lower()
    for keyword, label in VENDOR_DEVICE_HINTS:
        if keyword in vendor_lower:
            return label

    for p in open_ports:
        hint = PORT_DEVICE_HINTS.get(p)
        if hint:
            return hint

    # MAC ngẫu nhiên hóa (locally administered) -> thường là điện thoại/tablet hiện đại
    return None


def is_locally_administered_mac(mac):
    """Bit thứ 2 của byte đầu MAC = 1 nghĩa là địa chỉ được gán cục bộ (ngẫu nhiên hóa),
    thường gặp ở smartphone/tablet đời mới để chống theo dõi."""
    if not mac:
        return False
    first_byte = mac.split(":")[0]
    try:
        return bool(int(first_byte, 16) & 0b10)
    except ValueError:
        return False


def parse_host_xml(xml_file, host_info):
    """Đọc 1 file XML, trả về danh sách port mở + kết quả script + loại thiết bị."""
    try:
        root = ET.parse(xml_file).getroot()
    except (FileNotFoundError, ET.ParseError):
        return [], [], "Không đọc được kết quả"

    open_ports, vuln_findings, port_ids = [], [], []

    for host in root.findall("host"):
        addr = host.find("address")
        ip = addr.get("addr") if addr is not None else "unknown"

        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue

            port_id = int(port.get("portid"))
            port_ids.append(port_id)
            svc = port.find("service")
            name = svc.get("name", "unknown") if svc is not None else "unknown"
            product = svc.get("product", "") if svc is not None else ""
            version = svc.get("version", "") if svc is not None else ""

            level, reason = RISK_RULES.get(port_id, ("THẤP", ""))
            open_ports.append({
                "host": ip, "port": port_id, "service": name,
                "software": f"{product} {version}".strip() or "unknown",
                "level": level, "reason": reason
            })

            for script in port.findall("script"):
                vuln_findings.append({
                    "host": ip, "port": port_id,
                    "script": script.get("id"),
                    "output": script.get("output", "").strip()
                })

    device_type = guess_device_type(host_info.get("vendor", ""), port_ids)
    if not device_type:
        if is_locally_administered_mac(host_info.get("mac")):
            device_type = "Có thể là điện thoại/tablet (MAC ngẫu nhiên hóa)"
        elif host_info["ip"] in ROUTER_IPS:
            device_type = "Router/Gateway"
        else:
            device_type = "Chưa xác định"

    return open_ports, vuln_findings, device_type


def print_report(results):
    order = {"CAO": 0, "TRUNG BÌNH": 1, "THẤP": 2}

    print("\n===== BÁO CÁO QUÉT MẠNG =====")
    print(f"Thời gian: {datetime.now():%Y-%m-%d %H:%M}")
    print(f"Tổng số máy quét: {len(results)}\n")

    all_vulns = []
    for r in results:
        print(f"\n--- {r['ip']} "
              f"({r['device_type']}"
              f"{', vendor: ' + r['vendor'] if r['vendor'] else ''}) ---")

        if not r["ports"]:
            print("  Không có cổng mở / không quét được")
            continue

        ports_sorted = sorted(r["ports"], key=lambda p: (order[p["level"]], p["port"]))
        for p in ports_sorted:
            print(f"  [{p['level']}] {p['port']}/tcp {p['service']} "
                  f"({p['software']})")
            if p["reason"]:
                print(f"           -> {p['reason']}")

        all_vulns.extend(r["vulns"])

    if all_vulns:
        print("\n===== PHÁT HIỆN TỪ SCRIPT (vuln/service) =====")
        for v in all_vulns:
            print(f"\n{v['host']}:{v['port']} [{v['script']}]")
            print(f"  {v['output'][:300]}")

    total_ports = sum(len(r["ports"]) for r in results)
    print(f"\nTổng số cổng mở toàn mạng: {total_ports}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("Cách dùng: python network_scanner.py 192.168.1.0/24")

    subnet = sys.argv[1]
    hosts = discover_hosts(subnet)
    hosts = [h for h in hosts if h["ip"] not in SKIP_IPS]

    if not hosts:
        sys.exit("Không tìm thấy máy nào đang hoạt động")

    print(f"[+] Tìm thấy {len(hosts)} máy:")
    for h in hosts:
        print(f"    {h['ip']}  {h['mac'] or ''}  {h['vendor']}")
    print()

    results = []
    for h in hosts:
        xml_file = scan_host(h)
        ports, vulns, device_type = ([], [], "Không quét được") if not xml_file \
            else parse_host_xml(xml_file, h)
        results.append({
            "ip": h["ip"], "mac": h["mac"], "vendor": h["vendor"],
            "device_type": device_type, "ports": ports, "vulns": vulns
        })

    print_report(results)
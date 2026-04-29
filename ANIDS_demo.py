from scapy.all import sniff, IP, TCP, get_if_list
import time
import datetime
import os
import requests

# -----------------------------
# CONFIGURATION
# -----------------------------
TIME_WINDOW = 5
PORT_THRESHOLD = 10

SLOW_SCAN_THRESHOLD = 5
SLOW_TIME_WINDOW = 20

BLOCK_DURATION = 60
WHITELIST = ["127.0.0.1"]

BOT_TOKEN = "8798655521:AAFu_8yCe7EWZVaVkzhhHbrSZRCtp-XuNaI" #telegram ANIDS bot token
CHAT_ID = "example"   #use your telegram chat id 


USER = "dhin"  # 🔥 your username

scan_data = {}
blocked_ips = {}

MY_IPS = os.popen("hostname -I").read().strip().split()
INTERFACES = [i for i in get_if_list() if not i.startswith("docker")]

# -----------------------------
# LOG
# -----------------------------
def log_attack(message):
    with open("alerts.log", "a") as f:
        f.write(f"{datetime.datetime.now()} - {message}\n")

# -----------------------------
# ALERT SYSTEM
# -----------------------------
def send_sound():
    os.system("paplay /usr/share/sounds/freedesktop/stereo/alert.oga")

def send_telegram(message):
    try:
        url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
        requests.post(url, data={"chat_id": CHAT_ID, "text": message}, timeout=5)
    except:
        pass

# 🔥 FINAL POPUP (FIXED)
def send_popup(message):
    cmd = f'''
    sudo -u {USER} DISPLAY=:0.0 \
    DBUS_SESSION_BUS_ADDRESS=$(grep -z DBUS_SESSION_BUS_ADDRESS /proc/$(pgrep -u {USER} xfce4-session)/environ | tr "\\0" "\\n" | grep DBUS_SESSION_BUS_ADDRESS | cut -d= -f2-) \
    /usr/bin/notify-send "{message}"
    '''
    os.system(cmd)

def alert(ip, attack_type):
    time_now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    message = f"🚨 ANIDS ALERT 🚨\nIP: {ip}\nTime: {time_now}\nType: {attack_type}"

    print(message)

    log_attack(message)
    send_sound()
    send_telegram(message)
    send_popup(message)

# -----------------------------
# FIREWALL
# -----------------------------
def block_ip(ip):
    if ip in WHITELIST:
        print(f"⚠️ Skipping whitelist IP: {ip}")
        return

    if ip not in blocked_ips:
        print(f"⛔ Blocking IP: {ip}")
        os.system(f"iptables -C INPUT -s {ip} -j DROP 2>/dev/null || iptables -A INPUT -s {ip} -j DROP")
        blocked_ips[ip] = time.time()

def unblock_ips():
    current_time = time.time()
    to_remove = []

    for ip, block_time in blocked_ips.items():
        if current_time - block_time > BLOCK_DURATION:
            print(f"✅ Unblocking IP: {ip}")
            os.system(f"iptables -D INPUT -s {ip} -j DROP")
            to_remove.append(ip)

    for ip in to_remove:
        del blocked_ips[ip]

# -----------------------------
# PACKET ANALYSIS
# -----------------------------
def analyze_packet(packet):
    try:
        unblock_ips()

        if packet.haslayer(IP) and packet.haslayer(TCP):

            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            dst_port = packet[TCP].dport
            current_time = time.time()

            if src_ip in MY_IPS:
                return

            if src_ip not in scan_data:
                scan_data[src_ip] = []

            scan_data[src_ip].append((current_time, dst_port))

            scan_data[src_ip] = [
                (t, p) for (t, p) in scan_data[src_ip]
                if current_time - t <= max(TIME_WINDOW, SLOW_TIME_WINDOW)
            ]

            unique_ports = set(p for (t, p) in scan_data[src_ip])
            time_span = current_time - scan_data[src_ip][0][0]

            print(f"{src_ip} → {dst_ip}:{dst_port} | Ports:{len(unique_ports)} Time:{round(time_span,2)}s")

            # 🚨 FAST SCAN
            if len(unique_ports) > PORT_THRESHOLD and time_span <= TIME_WINDOW:
                alert(src_ip, "Fast Port Scan")
                block_ip(src_ip)
                scan_data[src_ip] = []

            # 🕵️ SLOW SCAN
            elif len(unique_ports) > SLOW_SCAN_THRESHOLD and time_span > SLOW_TIME_WINDOW:
                alert(src_ip, "Slow Port Scan")
                block_ip(src_ip)
                scan_data[src_ip] = []

    except Exception as e:
        print("Error:", e)

# -----------------------------
# START
# -----------------------------
print("🔥 UNIVERSAL ANIDS STARTED")
print("Monitoring interfaces:", INTERFACES)
print("Your IPs:", MY_IPS)

sniff(prn=analyze_packet, iface=INTERFACES, store=0)
#!/usr/bin/env python3
# zombie_ttl_simple_perfect.py
# எளிமை + துல்லியம் + Zombie Flag Control = இந்த ஸ்கிரிப்ட்!
# sudo python3 zombie_ttl_simple_perfect.py

from scapy.all import *
import time

print("""
╔══════════════════════════════════════════╗
║   ZOMBIE TTL HOP SCANNER – PERFECT v2    ║
║       Flag Control + TTL Range           ║   
╚══════════════════════════════════════════╝
""")

# ===================== USER INPUT (இப்போது எல்லாம் உள்ளது) =====================
zombie_ip   = input("Zombie IP           : ").strip()
z_port      = int(input("Zombie Port (80/443/9100) : ") or "80")
flag = input("Zombie Probe Flag → SA (best) / S / A [SA] : ").strip().upper() or "SA"

target_ip   = input("Target IP           : ").strip()
t_port      = int(input("Target Port (80/443) : "))

start_ttl   = int(input("Start TTL (ex: 1)   : ") or "1")
end_ttl     = int(input("End TTL   (ex: 64)  : ") or "64")

print(f"\nZombie → {zombie_ip}:{z_port} | Probe Flag = {flag}")
print(f"Target → {target_ip}:{t_port}")
print(f"TTL    → {start_ttl} to {end_ttl}\n")
print("-" * 65)

# ===================== CORE (மிக எளிமை) =====================
def get_ipid():
    sport = random.randint(1, 65535)
    pkt = IP(dst=zombie_ip)/TCP(sport=sport, dport=z_port, flags=flag, seq=1000)
    ans = sr1(pkt, timeout=5, verbose=0)
    if ans and ans.haslayer(IP):
        return ans[IP].id
    return None

open_hops = []

for ttl in range(start_ttl, end_ttl + 1):
    before = get_ipid()
    if not before:
        print(f"TTL {ttl:3d} → Zombie silent")
        time.sleep(1)
        continue

    # Spoofed SYN: zombie → target
    spoofed = IP(src=target_ip, dst=zombie_ip, ttl=ttl, id=0, flags=2) / TCP(
        sport=random.randint(1, 65535),           # Fixed predictable source port
        dport=t_port,
        flags="S",             # SYN only!
        seq=random.randint(100000, 999999)
    )
    send(spoofed, verbose=0)

    time.sleep(0.4)

    after = get_ipid()
    if not after:
        print(f"TTL {ttl:3d} → Zombie lost")
        continue

    delta = after - before

    if delta >= 2:
        print(f"TTL {ttl:3d} → OPEN! ({delta:+})")
        open_hops.append((ttl, delta, before, after))
    else:
        print(f"TTL {ttl:3d} → blocked ({delta:+})")

    time.sleep(0.5)  # clean gap

# ===================== FINAL RESULT =====================
print("\n" + "="*65)
print(f"        RESULT → {target_ip}:{t_port}")
print("="*65)

if open_hops:
    print("PORT OPEN TTL:")
    for ttl, d, b, a in open_hops:
        print(f"   TTL = {ttl:3d} → IP-ID {b} → {a} ({d:+}) → USE THIS TTL!")
    print(f"\nRecommended TTL for bypass =", open_hops[-1][0])
else:
    print("All TTL value on port is blocked")

print(f"\nScan finished!\n")

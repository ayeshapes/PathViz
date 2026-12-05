import re, subprocess, platform
IP  = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
RTT = re.compile(r'<?(\d+(?:\.\d+)?)\s*ms')
HOP = re.compile(r'^\s*(\d+)\s')

def run_trace(target, max_hops=30):
    if platform.system() == "Windows":
        cmd = ["tracert", "-d", "-h", str(max_hops), "-w", "1000", target]
    else:
        cmd = ["traceroute", "-n", "-m", str(max_hops), target]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=180).stdout
    return parse(out)

def parse(text):
    hops = []
    for line in text.splitlines():
        m = HOP.match(line)
        if not m:
            continue
        rest = line[m.end():]
        ips  = IP.findall(rest)
        rtts = [float(x) for x in RTT.findall(rest)]
        hops.append({
            "ttl": int(m.group(1)),
            "ip": ips[0] if ips else None,          # None = timeout (* * *)
            "rtt": sum(rtts)/len(rtts) if rtts else None
        })
    return hops


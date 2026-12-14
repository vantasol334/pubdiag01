import socket, struct, time
def walk():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    s.settimeout(65)
    end = time.time() + 60
    n = 0
    while time.time() < end:
        try: pkt = s.recv(65535)
        except socket.timeout: break
        if len(pkt) < 34: continue
        eth_proto = struct.unpack("!H", pkt[12:14])[0]
        off = 14
        if eth_proto == 0x8100:
            eth_proto = struct.unpack("!H", pkt[16:18])[0]; off = 18
        if eth_proto != 0x0800: continue
        ihl = (pkt[off] & 0x0F) * 4
        if pkt[off + 9] != 6: continue
        src = socket.inet_ntoa(pkt[off+12:off+16]); dst = socket.inet_ntoa(pkt[off+16:off+20])
        t = off + ihl
        sport, dport = struct.unpack("!HH", pkt[t:t+4])
        if 49983 not in (sport, dport): continue
        doff = ((pkt[t+12] >> 4) & 0xF) * 4
        payload = pkt[t+doff: t+doff+400]
        if payload:
            print(src, sport, "->", dst, dport, repr(payload[:300]), flush=True)
            n += 1
            if n > 200: break
walk()
print("capture done")

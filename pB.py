import socket, select, errno, ssl, time, hashlib, subprocess
TARGETS = ["169.254.0.22", "10.12.0.44"]
TLS_PORTS = {443, 6443, 8443, 9443, 10250, 2379, 2380, 50051, 49983, 9345, 2376}
def tcp_scan(ip, lo=1, hi=65535, batch=1024, wait=0.30):
    found = []
    for start in range(lo, hi + 1, batch):
        pend = {}
        for p in range(start, min(start + batch, hi + 1)):
            try:
                s = socket.socket(); s.setblocking(False)
                r = s.connect_ex((ip, p))
                if r == 0: found.append(p); s.close()
                elif r in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EAGAIN): pend[s] = p
                else: s.close()
            except OSError: pass
        if pend:
            _, w, _ = select.select([], list(pend), [], wait)
            for s in w:
                if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0: found.append(pend[s])
            for s in list(pend):
                try: s.close()
                except OSError: pass
    return sorted(set(found))
def probe(ip, port):
    out = []
    try:
        s = socket.socket(); s.settimeout(1.5); s.connect((ip, port))
        s.setblocking(True)
        try:
            b = s.recv(256)
            if b: out.append(("BANNER", repr(b[:200])))
        except socket.timeout: pass
        if port in TLS_PORTS:
            try:
                s.close()
                ctx = ssl._create_unverified_context()
                t = socket.create_connection((ip, port), timeout=3)
                ts = ctx.wrap_socket(t, server_hostname=ip)
                der = ts.getpeercert(True)
                out.append(("TLS", "version=%s cipher=%s" % (ts.version(), ts.cipher()[0])))
                if der:
                    out.append(("CERT_SHA256", hashlib.sha256(der).hexdigest()))
                    pem = ssl.DER_cert_to_PEM_cert(der)
                    try:
                        r = subprocess.run(["openssl", "x509", "-noout", "-subject", "-issuer", "-dates", "-ext", "subjectAltName"], input=pem.encode(), capture_output=True, timeout=5)
                        out.append(("CERT_INFO", (r.stdout.decode(errors="replace")[:500] or r.stderr.decode()[:200]).replace("\n", " | ")))
                    except FileNotFoundError:
                        out.append(("CERT_PEM", pem[:400]))
                ts.close()
            except Exception as e:
                out.append(("TLS_ERR", repr(e)[:120]))
            return out
        req = b"GET / HTTP/1.1\r\nHost: probe\r\nUser-Agent: audit\r\nConnection: close\r\n\r\n"
        try:
            s.sendall(req)
            data = b""
            while len(data) < 1200:
                c = s.recv(1200 - len(data))
                if not c: break
                data += c
            if data: out.append(("HTTP", repr(data[:700])))
            else: out.append(("HTTP", "empty response"))
        except Exception as e:
            out.append(("HTTP_ERR", repr(e)[:120]))
        s.close()
    except OSError as e:
        out.append(("CONN_ERR", repr(e)[:120]))
    return out
for ip in TARGETS:
    t0 = time.time()
    ports = tcp_scan(ip)
    print("==", ip, "open:", ports, "elapsed=%.1fs" % (time.time() - t0), flush=True)
    for p in ports:
        print("--", ip, p, flush=True)
        for k, v in probe(ip, p):
            print("   ", k, v, flush=True)

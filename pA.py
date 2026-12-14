import socket, select, errno, fcntl, array, time
VM_SOCKETS_GET_LOCAL_CID = 0x400007a9  # _IO(7,0xa9)
def local_cid():
    s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    try:
        a = array.array('i', [0])
        fcntl.ioctl(s.fileno(), VM_SOCKETS_GET_LOCAL_CID, a, True)
        return a[0]
    finally:
        s.close()
def vsock_scan(cid, lo=1, hi=65535, batch=512, wait=0.30):
    found = []
    for start in range(lo, hi + 1, batch):
        pend = {}
        for p in range(start, min(start + batch, hi + 1)):
            try:
                s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
                s.setblocking(False)
                r = s.connect_ex((cid, p))
                if r == 0:
                    found.append(p); s.close()
                elif r in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EAGAIN):
                    pend[s] = p
                else:
                    s.close()
            except OSError:
                pass
        if pend:
            _, w, _ = select.select([], list(pend.keys()), [], wait)
            for s in w:
                if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                    found.append(pend[s])
            for s in list(pend):
                try: s.close()
                except OSError: pass
    return sorted(set(found))
def banner(cid, port, timeout=1.5):
    data = b""
    try:
        s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((cid, port))
        try:
            data = s.recv(256)
        except socket.timeout:
            pass
        if not data:
            s.sendall(b"GET / HTTP/1.0\r\n\r\n")
            try: data = s.recv(512)
            except socket.timeout: pass
        s.close()
    except OSError as e:
        return b"ERR:" + str(e).encode()
    return data
print("LOCAL_CID =", local_cid())
t0 = time.time()
ports = vsock_scan(2)
print("CID2 open ports:", ports, "elapsed=%.1fs" % (time.time() - t0), flush=True)
for p in ports:
    print("CID2", p, repr(banner(2, p)), flush=True)

import socket, sys, time, threading
mode = sys.argv[1]
if mode == "server":
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("198.51.100.1", 5300)); s.listen(4)
    while True:
        c, _ = s.accept()
        kind = c.recv(1)
        if kind == b"U":
            n = 0; t0 = time.time()
            while True:
                d = c.recv(1 << 20)
                if not d: break
                n += len(d)
            dt = time.time() - t0
            print(f"server received {n/1e6:.1f} MB in {dt:.2f}s = {n*8/dt/1e6:.1f} Mbit/s", flush=True)
        else:
            buf = b"x" * (1 << 20); end = time.time() + float(sys.argv[2]); n = 0
            try:
                while time.time() < end:
                    c.sendall(buf); n += len(buf)
            except OSError as e:
                print("server send error", e, flush=True)
        c.close()
else:
    secs = float(sys.argv[2])
    c = socket.create_connection(("198.51.100.1", 5300), timeout=30)
    t0 = time.time()
    if mode == "up":
        c.sendall(b"U"); buf = b"x" * (1 << 16); n = 0; end = t0 + secs
        try:
            while time.time() < end:
                c.sendall(buf); n += len(buf)
            c.shutdown(socket.SHUT_WR); c.recv(1)
        except OSError as e:
            print("client error", e)
        dt = time.time() - t0
        print(f"UP client sent {n/1e6:.1f} MB, {n*8/dt/1e6:.1f} Mbit/s")
    else:
        c.sendall(b"D"); n = 0
        try:
            while True:
                d = c.recv(1 << 20)
                if not d: break
                n += len(d)
        except OSError as e:
            print("client error", e)
        dt = time.time() - t0
        print(f"DOWN client got {n/1e6:.1f} MB, {n*8/dt/1e6:.1f} Mbit/s")

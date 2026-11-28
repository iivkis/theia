#!/usr/bin/env python3
"""Independent Gate C peer on a separate, isolated fixture host."""
import argparse
import socket
import selectors
import time

PORT = 49003

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--family", choices=["4", "6"], required=True)
    parser.add_argument("--isolated-fixture", action="store_true", required=True)
    args = parser.parse_args()
    family, address = ((socket.AF_INET, "192.0.2.10") if args.family == "4"
                       else (socket.AF_INET6, "2001:db8:7468:6569::10"))
    with selectors.DefaultSelector() as selector, socket.socket(family, socket.SOCK_STREAM) as tcp, socket.socket(family, socket.SOCK_DGRAM) as udp:
        tcp.bind((address, PORT))
        udp.bind((address, PORT))
        tcp.listen(8)
        tcp.setblocking(False)
        udp.setblocking(False)
        selector.register(tcp, selectors.EVENT_READ, "listen")
        selector.register(udp, selectors.EVENT_READ, "udp")
        print("fixture ready; capture on this host independently", flush=True)
        clients = {}
        deadline = time.monotonic() + 600
        try:
            while time.monotonic() < deadline:
                for key, _ in selector.select(0.5):
                    s = key.fileobj
                    if key.data == "listen":
                        client, _ = tcp.accept()
                        if len(clients) >= 8:
                            client.close()
                            continue
                        client.setblocking(False)
                        clients[client] = bytearray()
                        selector.register(client, selectors.EVENT_READ, "tcp")
                    elif key.data == "udp":
                        data, sender = udp.recvfrom(1024)
                        print("UDP observed", len(data), data.hex(), flush=True)
                        udp.sendto(data, sender)
                    else:
                        data = s.recv(1024)
                        if not data:
                            selector.unregister(s)
                            clients.pop(s)
                            s.close()
                            continue
                        pending = clients[s]
                        pending.extend(data)
                        # Probe frames are fixed sixteen bytes. One bounded
                        # reply at a time; partial sends fail the fixture.
                        if len(pending) > 1024:
                            raise RuntimeError("fixture buffer exhausted")
                        while len(pending) >= 16:
                            message = bytes(pending[:16])
                            del pending[:16]
                            print("TCP observed", message.hex(), flush=True)
                            if s.send(message) != len(message):
                                raise RuntimeError("partial fixture reply")
        finally:
            for client in clients:
                client.close()

if __name__ == "__main__":
    main()

# Harmless TCP sockets, not database servers. No data or application protocol.
import socket
import sys
import time

sockets = []
for port in (5432, 6379):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind((sys.argv[1], port))
    listener.listen()
    sockets.append(listener)
while True:
    time.sleep(60)

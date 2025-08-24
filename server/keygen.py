import socket
import os
from Crypto.Util.number import getPrime
import configparser

config = configparser.ConfigParser()
config.read('/app/config.ini')
keygen_port = config.getint('server', 'keygen_port')
HOST = '0.0.0.0'
PORT = keygen_port
DB_PATH = '/app/data/database.txt'

def loaddb():
    try:
        with open(DB_PATH, "r") as f:
            return [line.strip() for line in f if line.strip()]
    except OSError:
        return []

def to_hex(value, size):
    return value.to_bytes(size, 'big').hex()

def RSA():
    while True:
        p = getPrime(1024)
        q = getPrime(1024)
        n = p*q
        if n.bit_length() == 2048:
            break
    if p < q:
        p, q = q, p
    e = 65537
    phi = (p-1)*(q-1)
    d = pow(e, -1, phi)
    dp = d % (p-1)
    dq = d % (q-1)
    qinv = pow(q, -1, p)
    privkey = '-'.join([
        to_hex(n, 256),
        to_hex(d, 256),
        to_hex(p, 128),
        to_hex(q, 128),
        to_hex(dp, 128),
        to_hex(dq, 128),
        to_hex(qinv, 128),
    ])
    return privkey, to_hex(n, 256)

def generate_key():
    database = loaddb()
    privkey, pubkey = RSA()
    with open(DB_PATH, "a") as f:
        f.write(f"{privkey}\n")
        f.flush()
        os.fsync(f.fileno())
    return len(database), pubkey

def send_key(conn):
    id, key = generate_key()
    conn.sendall(f"{id}\n{key}\n".encode())

def start_server(host, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen()
        print(f"Server listening on {host}:{port}")
        while True:
            conn, addr = s.accept()
            with conn:
                print(f"Connected by {addr}")
                try:
                    send_key(conn)
                except Exception as e:
                    print(f"Connection error: {e}")

if __name__ == "__main__":
    start_server(HOST, PORT)

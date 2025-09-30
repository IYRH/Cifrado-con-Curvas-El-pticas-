import socket
import threading
import base64  # <-- añadido

HOST = 'localhost'
PORT = 65432

clients = []  # (conn, addr)
public_keys = {}  # addr -> (username, public_key)
lock = threading.Lock()


def broadcast_message(sender_conn, data):
    with lock:
        for conn, addr in clients:
            if conn != sender_conn:
                try:
                    conn.sendall(data)
                except Exception as e:
                    print(f"¡Error enviando a {addr}: {e} !")

def handle_client(conn, addr):
    try:
        user_data = conn.recv(4096)
        if not user_data.startswith(b"USER|"):
            print(f"x Formato inválido de {addr}")
            return

        _, username, pubkey = user_data.split(b"|", 2)

        with lock:
            clients.append((conn, addr))
            public_keys[addr] = (username, pubkey)

        # Enviar claves existentes al nuevo cliente
        with lock:
            for other_addr, (other_user, other_key) in public_keys.items():
                if other_addr != addr:
                    conn.sendall(b"USER|" + other_user + b"|" + other_key)

        # Anunciar nueva clave a los demás
        for c, a in clients:
            if c != conn:
                c.sendall(b"USER|" + username + b"|" + pubkey)

        while True:
            data = conn.recv(4096)
            if not data:
                break
            try:
                if data.startswith(b"MSG|"):
                    parts = data.split(b'|', 3)
                    if len(parts) == 4:
                        from_user = parts[1].decode(errors='replace')
                        encrypted = parts[3]  # bytes (iv|tag|ciphertext)
                        # Mostrar versión printable (base64) del mensaje encriptado
                        print(f"{from_user}: {base64.b64encode(encrypted).decode()}")
            except Exception as e:
                print(f"x Error al registrar mensaje encriptado de {addr}: {e}")

            broadcast_message(conn, data)

    except Exception as e:
        print(f"x Error con {addr}: {e}")
    finally:
        with lock:
            clients[:] = [c for c in clients if c[0] != conn]
            public_keys.pop(addr, None)
        conn.close()
        print(f"@ Cliente {addr} desconectado.")

def start_server():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, PORT))
        s.listen()
        print(f"--> Servidor escuchando en {HOST}:{PORT}")
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()

start_server()

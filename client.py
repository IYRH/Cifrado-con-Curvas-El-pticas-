import socket
import threading
import tkinter as tk
from tkinter import simpledialog, scrolledtext
from crypto_utils import (
    generate_keypair,
    serialize_public_key,
    deserialize_public_key,
    derive_shared_key,
    encrypt_message,
    decrypt_message
)

HOST = 'localhost'
PORT = 65432

class SecureChatClient:
    def __init__(self, master):
        self.master = master
        self.master.title("🟢 WhatsCrypt (E2EE)")
        self.master.configure(bg="#e5ddd5")

        self.chat_area = scrolledtext.ScrolledText(master, state='disabled', wrap=tk.WORD, bg="#e5ddd5", font=("Helvetica", 10))
        self.chat_area.pack(padx=10, pady=10, fill=tk.BOTH, expand=True)

        self.entry_frame = tk.Frame(master, bg="#f0f0f0")
        self.entry_frame.pack(fill=tk.X, padx=10, pady=(0, 10))

        self.entry = tk.Entry(self.entry_frame, font=("Helvetica", 10))
        self.entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5), pady=5)
        self.entry.bind("<Return>", self.send_message)

        self.send_button = tk.Button(self.entry_frame, text="Enviar", command=self.send_message, bg="#128C7E", fg="white", font=("Helvetica", 10, "bold"))
        self.send_button.pack(side=tk.RIGHT, padx=(5, 0), pady=5)

        self.username = simpledialog.askstring("Nombre de usuario", "Ingresa tu nombre:")
        if not self.username:
            self.username = "Anónimo"

        self.private_key, self.public_key = generate_keypair()
        self.peer_public_keys = {}
        self.shared_keys = {}

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((HOST, PORT))
        self.sock.sendall(b"USER|" + self.username.encode() + b"|" + serialize_public_key(self.public_key))

        threading.Thread(target=self.receive_loop, daemon=True).start()

    def receive_loop(self):
        while True:
            try:
                data = self.sock.recv(4096)
                if not data:
                    break

                if data.startswith(b'USER|'):
                    parts = data.split(b'|', 2)
                    username = parts[1].decode()
                    pubkey_bytes = parts[2]
                    pubkey = deserialize_public_key(pubkey_bytes)
                    if username != self.username and username not in self.peer_public_keys:
                        self.peer_public_keys[username] = pubkey
                        self.shared_keys[username] = derive_shared_key(self.private_key, pubkey)
                        self.display_message(f"*** Clave pública recibida de {username}", sent=False)

                elif data.startswith(b'MSG|'):
                    parts = data.split(b'|', 3)
                    from_user = parts[1].decode()
                    to_user = parts[2].decode()
                    encrypted_msg = parts[3]
                    if to_user == self.username and from_user in self.shared_keys:
                        msg = decrypt_message(self.shared_keys[from_user], encrypted_msg)
                        self.display_message(msg, sent=False)

            except Exception as e:
                self.display_message(f"X Error recibiendo: {e}", sent=False)
                break

    def send_message(self, event=None):
        msg = self.entry.get()
        if not msg:
            return

        for username, shared_key in self.shared_keys.items():
            encrypted = encrypt_message(shared_key, f"{self.username}: {msg}")
            payload = b"MSG|" + self.username.encode() + b"|" + username.encode() + b"|" + encrypted
            self.sock.sendall(payload)

        self.display_message(f"{self.username}: {msg}", sent=True)
        self.entry.delete(0, tk.END)

    def display_message(self, msg, sent=False):
        self.chat_area.config(state='normal')
        tag = "sent" if sent else "received"
        self.chat_area.insert(tk.END, msg + "\n", tag)
        self.chat_area.tag_configure("sent", justify='right', foreground="white", background="#128C7E", lmargin1=80, lmargin2=80, rmargin=10)
        self.chat_area.tag_configure("received", justify='left', background="#ffffff", lmargin1=10, lmargin2=10, rmargin=80)
        self.chat_area.yview(tk.END)
        self.chat_area.config(state='disabled')

if __name__ == "__main__":
    root = tk.Tk()
    root.geometry("400x500")
    app = SecureChatClient(root)
    root.mainloop()
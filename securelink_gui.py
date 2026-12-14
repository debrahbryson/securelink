#!/usr/bin/env python3
"""
SecureLink - modern CustomTkinter GUI for encrypted sender/receiver.
Run the SAME file on both computers.
  Computer A: Receiver -> Start
  Computer B: Sender, enter A's IP -> Start
Install:  pip install cryptography customtkinter
Wireshark filter: tcp.port == 5050
"""
import os
import queue
import socket
import struct
import threading

import customtkinter as ctk
from tkinter import messagebox
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

APP_SALT = b"SecureLink-v1-salt"
FLAG_PLAIN, FLAG_ENC = 0, 1
MAX_FRAME = 10 * 1024 * 1024


# ---------------------------------------------------------------- crypto
def derive_key(passphrase: str) -> bytes:
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                      salt=APP_SALT, iterations=200_000).derive(passphrase.encode())


def encrypt(key, data):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, None)


def decrypt(key, blob):
    return AESGCM(key).decrypt(blob[:12], blob[12:], None)


# --------------------------------------------------------------- network
class Peer:
    def __init__(self, events):
        self.events, self.sock, self.server = events, None, None
        self.key, self.running, self.lock = None, False, threading.Lock()

    def log(self, kind, **kw):
        self.events.put((kind, kw))

    def start(self, mode, host, port, passphrase):
        self.key = derive_key(passphrase)
        self.running = True
        threading.Thread(target=self._run, args=(mode, host, port), daemon=True).start()

    def _run(self, mode, host, port):
        try:
            if mode == "listen":
                self.server = socket.socket()
                self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self.server.bind(("0.0.0.0", port))
                self.server.listen(1)
                self.log("status", text=f"Listening on port {port} ...", color="#e3b341")
                self.sock, addr = self.server.accept()
                self.log("status", text=f"Connected: {addr[0]}:{addr[1]}", color="#3fb950")
            else:
                self.log("status", text=f"Connecting to {host}:{port} ...", color="#e3b341")
                self.sock = socket.create_connection((host, port), timeout=10)
                self.sock.settimeout(None)
                self.log("status", text=f"Connected to {host}:{port}", color="#3fb950")
            self.log("connected")
            self._recv_loop()
        except Exception as e:
            if self.running:
                self.log("status", text=f"Error: {e}", color="#f85149")
        finally:
            self.log("disconnected")

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Peer closed connection")
            buf += chunk
        return buf

    def _recv_loop(self):
        while self.running:
            length = struct.unpack("!I", self._recv_exact(4))[0]
            if not 1 <= length <= MAX_FRAME:
                raise ValueError("Bad frame length")
            frame = self._recv_exact(length)
            flag, payload = frame[0], frame[1:]
            if flag == FLAG_ENC:
                try:
                    text, ok = decrypt(self.key, payload).decode("utf-8"), True
                except Exception:
                    text, ok = "DECRYPTION FAILED (wrong passphrase or tampered data)", False
                self.log("rx", text=text, wire=payload.hex(), enc=True, ok=ok)
            else:
                self.log("rx", text=payload.decode("utf-8", "replace"),
                         wire=payload.hex(), enc=False, ok=True)

    def send(self, text, use_enc):
        data = text.encode()
        payload = encrypt(self.key, data) if use_enc else data
        frame = bytes([FLAG_ENC if use_enc else FLAG_PLAIN]) + payload
        with self.lock:
            self.sock.sendall(struct.pack("!I", len(frame)) + frame)
        self.log("tx", text=text, wire=payload.hex(), enc=use_enc, ok=True)

    def stop(self):
        self.running = False
        for s in (self.sock, self.server):
            try:
                if s:
                    s.close()
            except Exception:
                pass
        self.sock = self.server = None


# ------------------------------------------------------------------- GUI
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


def local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("SecureLink")
        self.geometry("1000x680")
        self.minsize(860, 560)
        self.events = queue.Queue()
        self.peer, self.connected = None, False
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self._sidebar()
        self._main()
        self._mode_changed("Sender")
        self.after(100, self._poll)
        self.protocol("WM_DELETE_WINDOW", self._close)

    # ---- layout
    def _sidebar(self):
        sb = ctk.CTkFrame(self, width=260, corner_radius=0)
        sb.grid(row=0, column=0, sticky="nsew")
        sb.grid_propagate(False)
        ctk.CTkLabel(sb, text="🔐 SecureLink", font=ctk.CTkFont(size=24, weight="bold")
                     ).pack(pady=(24, 2), padx=20, anchor="w")
        ctk.CTkLabel(sb, text="AES-256-GCM encrypted link", text_color="gray"
                     ).pack(padx=20, anchor="w")

        ctk.CTkLabel(sb, text="Mode").pack(padx=20, pady=(22, 4), anchor="w")
        self.mode = ctk.CTkSegmentedButton(sb, values=["Receiver", "Sender"],
                                           command=self._mode_changed)
        self.mode.pack(padx=20, fill="x")
        self.mode.set("Sender")

        ctk.CTkLabel(sb, text=f"My IP:  {local_ip()}", text_color="gray"
                     ).pack(padx=20, pady=(14, 0), anchor="w")

        ctk.CTkLabel(sb, text="Peer IP").pack(padx=20, pady=(14, 4), anchor="w")
        self.host = ctk.CTkEntry(sb, placeholder_text="192.168.x.x")
        self.host.pack(padx=20, fill="x")
        self.host.insert(0, "127.0.0.1")

        ctk.CTkLabel(sb, text="Port").pack(padx=20, pady=(14, 4), anchor="w")
        self.port = ctk.CTkEntry(sb)
        self.port.pack(padx=20, fill="x")
        self.port.insert(0, "5050")

        ctk.CTkLabel(sb, text="Passphrase").pack(padx=20, pady=(14, 4), anchor="w")
        self.passw = ctk.CTkEntry(sb, show="•")
        self.passw.pack(padx=20, fill="x")
        self.passw.insert(0, "change-me")

        self.btn_start = ctk.CTkButton(sb, text="Start", height=38, command=self._toggle)
        self.btn_start.pack(padx=20, pady=(22, 8), fill="x")

        self.status = ctk.CTkLabel(sb, text="● Idle", text_color="gray",
                                   wraplength=220, justify="left")
        self.status.pack(padx=20, anchor="w")

        self.theme = ctk.CTkSwitch(sb, text="Dark mode", command=self._theme)
        self.theme.select()
        self.theme.pack(padx=20, pady=20, side="bottom", anchor="w")

    def _main(self):
        m = ctk.CTkFrame(self, fg_color="transparent")
        m.grid(row=0, column=1, sticky="nsew", padx=14, pady=14)
        m.grid_columnconfigure(0, weight=1)
        m.grid_rowconfigure(1, weight=3)
        m.grid_rowconfigure(3, weight=2)

        ctk.CTkLabel(m, text="Messages (decrypted)", font=ctk.CTkFont(weight="bold")
                     ).grid(row=0, column=0, sticky="w")
        self.chat = ctk.CTkTextbox(m, state="disabled", wrap="word",
                                   font=ctk.CTkFont(size=14))
        self.chat.grid(row=1, column=0, sticky="nsew", pady=(4, 10))
        self.chat.tag_config("tx", foreground="#58a6ff")
        self.chat.tag_config("rx", foreground="#3fb950")
        self.chat.tag_config("bad", foreground="#f85149")
        self.chat.tag_config("sys", foreground="#8b949e")

        ctk.CTkLabel(m, text="Wire view  (exactly what Wireshark sees)",
                     font=ctk.CTkFont(weight="bold")).grid(row=2, column=0, sticky="w")
        self.wire = ctk.CTkTextbox(m, state="disabled", wrap="char",
                                   font=ctk.CTkFont(family="Courier", size=11))
        self.wire.grid(row=3, column=0, sticky="nsew", pady=(4, 10))
        self.wire.tag_config("tx", foreground="#58a6ff")
        self.wire.tag_config("rx", foreground="#3fb950")

        bar = ctk.CTkFrame(m, fg_color="transparent")
        bar.grid(row=4, column=0, sticky="ew")
        bar.grid_columnconfigure(0, weight=1)
        self.entry = ctk.CTkEntry(bar, height=40, placeholder_text="Type a message...")
        self.entry.grid(row=0, column=0, sticky="ew")
        self.entry.bind("<Return>", lambda e: self._send())
        self.enc_switch = ctk.CTkSwitch(bar, text="Encrypt")
        self.enc_switch.select()
        self.enc_switch.grid(row=0, column=1, padx=14)
        self.btn_send = ctk.CTkButton(bar, text="Send", width=90, height=40,
                                      state="disabled", command=self._send)
        self.btn_send.grid(row=0, column=2)

    # ---- helpers
    def _append(self, box, text, tag=None):
        box.configure(state="normal")
        box.insert("end", text + "\n", tag)
        box.see("end")
        box.configure(state="disabled")

    def _set_status(self, text, color="gray"):
        self.status.configure(text="● " + text, text_color=color)

    def _theme(self):
        ctk.set_appearance_mode("dark" if self.theme.get() else "light")

    def _mode_changed(self, value):
        self.host.configure(state="disabled" if value == "Receiver" else "normal")

    # ---- actions
    def _toggle(self):
        if self.peer:
            return self._stop()
        try:
            port = int(self.port.get())
            if not self.passw.get():
                raise ValueError("Passphrase required")
        except ValueError as e:
            return messagebox.showerror("Invalid input", str(e))
        self.peer = Peer(self.events)
        mode = "listen" if self.mode.get() == "Receiver" else "connect"
        self.peer.start(mode, self.host.get().strip(), port, self.passw.get())
        self.btn_start.configure(text="Stop", fg_color="#da3633", hover_color="#b62324")

    def _stop(self, msg="Stopped", color="gray"):
        if self.peer:
            self.peer.stop()
        self.peer, self.connected = None, False
        self.btn_start.configure(text="Start", fg_color=("#3a7ebf", "#1f538d"),
                                 hover_color=("#325882", "#14375e"))
        self.btn_send.configure(state="disabled")
        self._set_status(msg, color)

    def _send(self):
        text = self.entry.get().strip()
        if not text or not self.connected:
            return
        try:
            self.peer.send(text, bool(self.enc_switch.get()))
            self.entry.delete(0, "end")
        except Exception as e:
            self._set_status(f"Send failed: {e}", "#f85149")

    def _poll(self):
        try:
            while True:
                kind, d = self.events.get_nowait()
                if kind == "status":
                    self._set_status(d["text"], d["color"])
                    self._append(self.chat, d["text"], "sys")
                elif kind == "connected":
                    self.connected = True
                    self.btn_send.configure(state="normal")
                elif kind == "disconnected":
                    if self.peer:
                        self._stop("Disconnected", "#f85149")
                elif kind in ("tx", "rx"):
                    tag = "tx" if kind == "tx" else ("rx" if d["ok"] else "bad")
                    who = "ME  " if kind == "tx" else "PEER"
                    lock = "🔒" if d["enc"] else "⚠ PLAIN"
                    self._append(self.chat, f"{who} {lock}  {d['text']}", tag)
                    arrow = "SENT" if kind == "tx" else "RECV"
                    note = "" if d["enc"] else "  (plain hex)"
                    self._append(self.wire, f"{arrow}: {d['wire']}{note}", kind)
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def _close(self):
        if self.peer:
            self.peer.stop()
        self.destroy()


if __name__ == "__main__":
    App().mainloop()

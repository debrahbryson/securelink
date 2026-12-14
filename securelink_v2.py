import os
import queue
import socket
import struct
import threading
import time
import tkinter.font as tkfont
from tkinter import messagebox

import customtkinter as ctk
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

APP_SALT = b"SecureLink-v1-salt"
FLAG_PLAIN, FLAG_ENC = 0, 1
MAX_FRAME = 10 * 1024 * 1024

BG = ("#f3f4fb", "#090c14")
SURFACE = ("#ffffff", "#111626")
SURFACE2 = ("#eceffa", "#1a2036")
BORDER = ("#dde2f2", "#242b45")
TEXT = ("#161a2b", "#e8ecf8")
MUTED = ("#6b7390", "#8791b0")
ACCENT, ACCENT_H = "#7c5cff", "#6a49f0"
CYAN, GOOD, WARN, BAD = "#22d3ee", "#34d399", "#fbbf24", "#f87171"


def derive_key(passphrase: str) -> bytes:
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                      salt=APP_SALT, iterations=200_000).derive(passphrase.encode())


def encrypt(key, data):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, None)


def decrypt(key, blob):
    return AESGCM(key).decrypt(blob[:12], blob[12:], None)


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
                self.log("status", text=f"Listening on port {port}", color=WARN, pulse=True)
                self.sock, addr = self.server.accept()
                self.log("status", text=f"Connected to {addr[0]}:{addr[1]}", color=GOOD)
            else:
                self.log("status", text=f"Connecting to {host}:{port}", color=WARN, pulse=True)
                self.sock = socket.create_connection((host, port), timeout=10)
                self.sock.settimeout(None)
                self.log("status", text=f"Connected to {host}:{port}", color=GOOD)
            self.log("connected")
            self._recv_loop()
        except Exception as e:
            if self.running:
                self.log("status", text=f"Error: {e}", color=BAD)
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
                    text, ok = "Decryption failed - wrong passphrase or tampered data", False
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


# ---------------------------------------------------------------- GUI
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


def pick(candidates, fallback):
    have = set(tkfont.families())
    return next((f for f in candidates if f in have), fallback)


class App(ctk.CTk):
    def __init__(self):
        super().__init__(fg_color=BG)
        self.title("SecureLink")
        self.geometry("1280x760")
        self.minsize(1000, 640)
        ui = pick(["Inter", "SF Pro Display", "Segoe UI Variable", "Segoe UI",
                   "Cantarell", "Noto Sans", "Helvetica Neue"], "Helvetica")
        mono = pick(["JetBrains Mono", "Fira Code", "Cascadia Code",
                     "DejaVu Sans Mono", "Menlo", "Consolas"], "Courier")
        F = ctk.CTkFont
        self.f_title = F(family=ui, size=22, weight="bold")
        self.f_h = F(family=ui, size=15, weight="bold")
        self.f_body = F(family=ui, size=14)
        self.f_small = F(family=ui, size=11)
        self.f_cap = F(family=ui, size=10, weight="bold")
        self.f_mono = F(family=mono, size=11)

        self.events = queue.Queue()
        self.peer, self.connected = None, False
        self.encrypt_on = True
        self._pulsing, self._dot_on, self._dot_color = False, True, MUTED
        self.empty = None

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self._sidebar()
        self._main()
        self._wire_drawer()
        self._mode_changed("Sender")
        self._show_empty()
        self.after(100, self._poll)
        self.after(500, self._pulse)
        self.protocol("WM_DELETE_WINDOW", self._close)

    # ------------------------------------------------------- sidebar
    def _label(self, parent, text):
        ctk.CTkLabel(parent, text=text, font=self.f_cap, text_color=MUTED
                     ).pack(padx=22, pady=(16, 5), anchor="w")

    def _entry(self, parent, **kw):
        e = ctk.CTkEntry(parent, height=42, corner_radius=12, border_width=1,
                         border_color=BORDER, fg_color=SURFACE2, text_color=TEXT,
                         font=self.f_body, **kw)
        e.pack(padx=22, fill="x")
        return e

    def _sidebar(self):
        sb = ctk.CTkFrame(self, width=300, corner_radius=22, fg_color=SURFACE,
                          border_width=1, border_color=BORDER)
        sb.grid(row=0, column=0, sticky="nsew", padx=(16, 8), pady=16)
        sb.grid_propagate(False)

        head = ctk.CTkFrame(sb, fg_color="transparent")
        head.pack(fill="x", padx=22, pady=(24, 4))
        ctk.CTkLabel(head, text="🔐", width=46, height=46, corner_radius=14,
                     fg_color=ACCENT, font=ctk.CTkFont(size=22)).pack(side="left")
        col = ctk.CTkFrame(head, fg_color="transparent")
        col.pack(side="left", padx=12)
        ctk.CTkLabel(col, text="SecureLink", font=self.f_title, text_color=TEXT
                     ).pack(anchor="w")
        ctk.CTkLabel(col, text="Private. Encrypted. Direct.", font=self.f_small,
                     text_color=MUTED).pack(anchor="w")

        self._label(sb, "MODE")
        self.mode = ctk.CTkSegmentedButton(
            sb, values=["Receiver", "Sender"], command=self._mode_changed, height=38,
            corner_radius=12, selected_color=ACCENT, selected_hover_color=ACCENT_H,
            unselected_color=SURFACE2, unselected_hover_color=BORDER,
            fg_color=SURFACE2, text_color=("#161a2b", "#ffffff"), font=self.f_body)
        self.mode.pack(padx=22, fill="x")
        self.mode.set("Sender")

        self._label(sb, "PEER IP")
        self.host = self._entry(sb, placeholder_text="192.168.x.x")
        self.host.insert(0, "127.0.0.1")
        self._label(sb, "PORT")
        self.port = self._entry(sb)
        self.port.insert(0, "5050")
        self._label(sb, "PASSPHRASE")
        self.passw = self._entry(sb, show="•")
        self.passw.insert(0, "change-me")

        self.btn_start = ctk.CTkButton(
            sb, text="Start connection", height=46, corner_radius=14, font=self.f_h,
            fg_color=ACCENT, hover_color=ACCENT_H, command=self._toggle)
        self.btn_start.pack(padx=22, pady=(24, 12), fill="x")

        pill = ctk.CTkFrame(sb, corner_radius=14, fg_color=SURFACE2)
        pill.pack(padx=22, fill="x")
        self.dot = ctk.CTkLabel(pill, text="●", width=18, text_color=MUTED,
                                font=ctk.CTkFont(size=14))
        self.dot.pack(side="left", padx=(12, 4), pady=10)
        self.status = ctk.CTkLabel(pill, text="Idle", font=self.f_body, text_color=TEXT,
                                   anchor="w", justify="left", wraplength=200)
        self.status.pack(side="left", fill="x", expand=True, pady=10, padx=(0, 10))

        bottom = ctk.CTkFrame(sb, fg_color="transparent")
        bottom.pack(side="bottom", fill="x", padx=22, pady=20)
        ip = local_ip()
        chip = ctk.CTkFrame(bottom, corner_radius=12, fg_color=SURFACE2)
        chip.pack(fill="x", pady=(0, 14))
        ctk.CTkLabel(chip, text=f"My IP  {ip}", font=self.f_small, text_color=MUTED
                     ).pack(side="left", padx=12, pady=8)
        ctk.CTkButton(chip, text="Copy", width=52, height=26, corner_radius=8,
                      font=self.f_small, fg_color=BORDER, hover_color=ACCENT,
                      text_color=TEXT,
                      command=lambda: (self.clipboard_clear(), self.clipboard_append(ip))
                      ).pack(side="right", padx=8)
        self.theme = ctk.CTkSwitch(bottom, text="Dark mode", font=self.f_small,
                                   text_color=MUTED, progress_color=ACCENT,
                                   command=self._theme)
        self.theme.select()
        self.theme.pack(anchor="w")

    # ---------------------------------------------------------- main
    def _main(self):
        m = ctk.CTkFrame(self, fg_color="transparent")
        m.grid(row=0, column=1, sticky="nsew", padx=8, pady=16)
        m.grid_columnconfigure(0, weight=1)
        m.grid_rowconfigure(1, weight=1)

        top = ctk.CTkFrame(m, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", pady=(2, 12))
        ctk.CTkLabel(top, text="Secure channel", font=self.f_title, text_color=TEXT
                     ).pack(side="left", padx=(6, 12))
        ctk.CTkLabel(top, text="  AES-256-GCM  ", font=self.f_cap, text_color=CYAN,
                     fg_color=SURFACE, corner_radius=12, height=26).pack(side="left")
        self.wire_switch = ctk.CTkSwitch(top, text="Wire view", font=self.f_body,
                                         text_color=TEXT, progress_color=ACCENT,
                                         command=self._toggle_wire)
        self.wire_switch.select()
        self.wire_switch.pack(side="right", padx=6)

        self.chat = ctk.CTkScrollableFrame(m, corner_radius=22, fg_color=SURFACE,
                                           border_width=1, border_color=BORDER,
                                           scrollbar_button_color=BORDER)
        self.chat.grid(row=1, column=0, sticky="nsew")

        bar = ctk.CTkFrame(m, corner_radius=30, fg_color=SURFACE, border_width=1,
                           border_color=BORDER, height=64)
        bar.grid(row=2, column=0, sticky="ew", pady=(12, 0))
        bar.grid_columnconfigure(1, weight=1)
        self.lock_btn = ctk.CTkButton(
            bar, text="🔒 Encrypted", width=128, height=42, corner_radius=21,
            font=self.f_body, fg_color=GOOD, hover_color="#22b887",
            text_color="#06281c", command=self._toggle_encrypt)
        self.lock_btn.grid(row=0, column=0, padx=(10, 6), pady=10)
        self.entry = ctk.CTkEntry(bar, height=42, border_width=0, fg_color="transparent",
                                  font=self.f_body, text_color=TEXT,
                                  placeholder_text="Write a secure message...")
        self.entry.grid(row=0, column=1, sticky="ew", padx=6)
        self.entry.bind("<Return>", lambda e: self._send())
        self.btn_send = ctk.CTkButton(
            bar, text="➤", width=46, height=46, corner_radius=23, fg_color=ACCENT,
            hover_color=ACCENT_H, font=ctk.CTkFont(size=18), state="disabled",
            command=self._send)
        self.btn_send.grid(row=0, column=2, padx=(6, 9))

    def _wire_drawer(self):
        self.drawer = ctk.CTkFrame(self, width=380, corner_radius=22, fg_color=SURFACE,
                                   border_width=1, border_color=BORDER)
        self.drawer.grid(row=0, column=2, sticky="nsew", padx=(8, 16), pady=16)
        self.drawer.grid_propagate(False)
        self.drawer.grid_columnconfigure(0, weight=1)
        self.drawer.grid_rowconfigure(2, weight=1)
        ctk.CTkLabel(self.drawer, text="Wire view", font=self.f_h, text_color=TEXT
                     ).grid(row=0, column=0, sticky="w", padx=18, pady=(18, 0))
        ctk.CTkLabel(self.drawer, text="Exactly what Wireshark captures",
                     font=self.f_small, text_color=MUTED
                     ).grid(row=1, column=0, sticky="w", padx=18, pady=(0, 8))
        ctk.CTkButton(self.drawer, text="Clear", width=56, height=26, corner_radius=8,
                      font=self.f_small, fg_color=SURFACE2, hover_color=BORDER,
                      text_color=TEXT, command=self._clear_wire
                      ).grid(row=0, column=0, sticky="e", padx=18, pady=(18, 0))
        self.wire = ctk.CTkTextbox(self.drawer, state="disabled", wrap="char",
                                   corner_radius=14, fg_color=SURFACE2, text_color=TEXT,
                                   font=self.f_mono, border_width=0)
        self.wire.grid(row=2, column=0, sticky="nsew", padx=14, pady=(0, 14))
        self.wire.tag_config("tx", foreground=ACCENT)
        self.wire.tag_config("rx", foreground=GOOD)
        self.wire.tag_config("plain", foreground=WARN)

    # ----------------------------------------------------- UI helpers
    def _wrap(self):
        w = self.chat.winfo_width()
        return max(240, int(w * 0.62)) if w > 50 else 420

    def _scroll_bottom(self):
        self.update_idletasks()
        self.chat._parent_canvas.yview_moveto(1.0)

    def _show_empty(self):
        self.empty = ctk.CTkLabel(
            self.chat, text="No messages yet\nStart the connection to begin",
            font=self.f_body, text_color=MUTED, justify="center")
        self.empty.pack(pady=120)

    def _hide_empty(self):
        if self.empty:
            self.empty.destroy()
            self.empty = None

    def _system(self, text):
        self._hide_empty()
        ctk.CTkLabel(self.chat, text=f"  {text}  ", font=self.f_small, text_color=MUTED,
                     fg_color=SURFACE2, corner_radius=12, height=24).pack(pady=6)
        self._scroll_bottom()

    def _bubble(self, text, me, enc, ok):
        self._hide_empty()
        row = ctk.CTkFrame(self.chat, fg_color="transparent")
        row.pack(fill="x", pady=4, padx=6)
        fill = ACCENT if me else SURFACE2
        if not ok:
            fill = ("#fde2e2", "#4a1d24")
        b = ctk.CTkFrame(row, corner_radius=18, fg_color=fill,
                         border_width=0 if enc else 1, border_color=WARN)
        b.pack(side="right" if me else "left")
        ctk.CTkLabel(b, text=text, font=self.f_body, wraplength=self._wrap(),
                     justify="left", text_color="#ffffff" if me else TEXT
                     ).pack(anchor="w", padx=14, pady=(10, 2))
        tag = "🔒 encrypted" if enc else "⚠ plaintext"
        meta = f"{time.strftime('%H:%M')}  ·  {tag}"
        ctk.CTkLabel(b, text=meta, font=self.f_small,
                     text_color="#d9d0ff" if me else MUTED
                     ).pack(anchor="e", padx=14, pady=(0, 8))
        self._scroll_bottom()

    def _wire_line(self, tag, text):
        self.wire.configure(state="normal")
        self.wire.insert("end", text + "\n\n", tag)
        self.wire.see("end")
        self.wire.configure(state="disabled")

    def _clear_wire(self):
        self.wire.configure(state="normal")
        self.wire.delete("1.0", "end")
        self.wire.configure(state="disabled")

    def _set_status(self, text, color=MUTED, pulse=False):
        self.status.configure(text=text)
        self.dot.configure(text_color=color)
        self._pulsing, self._dot_color = pulse, color

    def _pulse(self):
        if self._pulsing:
            self._dot_on = not self._dot_on
            self.dot.configure(text_color=self._dot_color if self._dot_on else MUTED)
        self.after(500, self._pulse)

    def _theme(self):
        ctk.set_appearance_mode("dark" if self.theme.get() else "light")

    def _toggle_wire(self):
        if self.wire_switch.get():
            self.drawer.grid()
        else:
            self.drawer.grid_remove()

    def _toggle_encrypt(self):
        self.encrypt_on = not self.encrypt_on
        if self.encrypt_on:
            self.lock_btn.configure(text="🔒 Encrypted", fg_color=GOOD,
                                    hover_color="#22b887", text_color="#06281c")
        else:
            self.lock_btn.configure(text="🔓 Plaintext", fg_color=WARN,
                                    hover_color="#e0a815", text_color="#2b1f00")

    def _mode_changed(self, value):
        self.host.configure(state="disabled" if value == "Receiver" else "normal")

    # ------------------------------------------------------- actions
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
        self.btn_start.configure(text="Stop", fg_color=BAD, hover_color="#dc5757")

    def _stop(self, msg="Stopped", color=MUTED):
        if self.peer:
            self.peer.stop()
        self.peer, self.connected = None, False
        self.btn_start.configure(text="Start connection", fg_color=ACCENT,
                                 hover_color=ACCENT_H)
        self.btn_send.configure(state="disabled")
        self._set_status(msg, color)

    def _send(self):
        text = self.entry.get().strip()
        if not text or not self.connected:
            return
        try:
            self.peer.send(text, self.encrypt_on)
            self.entry.delete(0, "end")
        except Exception as e:
            self._set_status(f"Send failed: {e}", BAD)

    def _poll(self):
        try:
            while True:
                kind, d = self.events.get_nowait()
                if kind == "status":
                    self._set_status(d["text"], d["color"], d.get("pulse", False))
                    self._system(d["text"])
                elif kind == "connected":
                    self.connected = True
                    self.btn_send.configure(state="normal")
                elif kind == "disconnected":
                    if self.peer:
                        self._stop("Disconnected", BAD)
                elif kind in ("tx", "rx"):
                    self._bubble(d["text"], kind == "tx", d["enc"], d["ok"])
                    arrow = "SENT ▸" if kind == "tx" else "RECV ◂"
                    tag = ("tx" if kind == "tx" else "rx") if d["enc"] else "plain"
                    note = "" if d["enc"] else "  [plain hex]"
                    self._wire_line(tag, f"{arrow}{note}\n{d['wire']}")
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def _close(self):
        if self.peer:
            self.peer.stop()
        self.destroy()


if __name__ == "__main__":
    App().mainloop()

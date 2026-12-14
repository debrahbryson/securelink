# SecureLink 🔐

A class assignment project: a **desktop GUI application written in Python** that sends
messages between two peers over **TCP**, with **end-to-end encryption**, built so the
traffic can be inspected in **Wireshark** to prove the payload is unreadable on the wire.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![GUI](https://img.shields.io/badge/GUI-CustomTkinter-7c5cff)
![Crypto](https://img.shields.io/badge/Crypto-AES--256--GCM-22d3ee)

---

## What it does

SecureLink opens a chat-style window. One instance acts as the **Receiver** (listens on a
port), the other as the **Sender** (connects to that port). Messages typed in one window
travel over a TCP socket and appear in the other.

The point of the assignment is the network layer, so the app ships with a **Wire view**
panel that shows the exact bytes handed to the socket — the same bytes Wireshark captures.

## Features

- 🖥️ Modern dark/light GUI built with **CustomTkinter**
- 📡 Real **TCP** client/server connection (`Receiver` = listen, `Sender` = connect)
- 🔒 **AES-256-GCM** encryption of every message
- 🧂 Key derived from a shared passphrase with **PBKDF2-HMAC-SHA256** (200,000 iterations)
- 🔁 Length-prefixed framing so messages of any size arrive intact (max 10 MB/frame)
- ⚡ Networking on a background thread — the UI never freezes
- 🧾 **Wire view** showing the raw hex payload for every sent/received message
- 🚫 A plaintext toggle so you can *deliberately* send unencrypted and compare
- 🌐 Auto-detects your local IP and copies it to the clipboard (handy for LAN testing)

## How the encryption works

```
passphrase ──▶ PBKDF2-HMAC-SHA256 ──▶ 256-bit key
                 (salt = "SecureLink-v1-salt", 200k iterations)

message ──▶ random 12-byte nonce ──▶ AES-256-GCM(key, nonce) ──▶ nonce ‖ ciphertext ‖ tag
```

The receiver derives the **same key from the same passphrase**, reads the nonce from the
front of the payload and decrypts. GCM also authenticates the data, so a tampered or
wrong-passphrase message fails cleanly instead of producing garbage.

### Wire format

```
[ 4 bytes: frame length (big-endian) ][ 1 byte: flag ][ payload ]
flag = 0x00 → plaintext      flag = 0x01 → encrypted (nonce ‖ ciphertext ‖ tag)
```

## Requirements

- Python 3.10+
- `cryptography`
- `customtkinter`
- `tkinter` (ships with Python; on Debian/Ubuntu install `python3-tk`)

## Installation

**Linux / macOS**
```bash
git clone https://github.com/debrahbryson/securelink.git
cd securelink
python3 -m venv .venv
source .venv/bin/activate
pip install cryptography customtkinter
```

**Windows (PowerShell)**
```powershell
git clone https://github.com/debrahbryson/securelink.git
cd securelink
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install cryptography customtkinter
```

## Running it

```bash
python securelink_v2.py
```

1. **Window 1** — set mode to **Receiver**, pick a port (default `5050`), enter a
   passphrase, then click **Start connection**.
2. **Window 2** — set mode to **Sender**, leave the host as `127.0.0.1` (or enter the
   receiver's LAN IP), use the **same passphrase**, then **Start connection**.
3. Type a message and hit **Enter** or **➤**.

> Both sides must use the **same passphrase** — otherwise decryption fails and the bubble
> turns red with *"Decryption failed - wrong passphrase or tampered data"*.

### Testing on one machine

Use `127.0.0.1` as the peer IP: the Sender connects back to the same PC over the loopback
interface. For a two-machine test over Wi-Fi, start the Receiver on machine A, click
**Copy** next to *My IP* in its sidebar, and paste that address into the Sender on machine B.

## Looking at the traffic in Wireshark

Start a capture on the interface carrying the traffic (or on **loopback** when both peers
run on the same PC) and apply the display filter:

```
tcp.port == 5050
```

Then expand a packet → **TCP payload** to see the bytes:

| What you sent | What Wireshark shows |
|---|---|
| 🔒 Encrypted mode | Random-looking hex — no readable words anywhere. The first 12 bytes are the nonce, the rest is AES-GCM ciphertext + auth tag. |
| 🚫 Plaintext mode | The message in plain hex, easily decoded back to readable text. |

The in-app **Wire view** (top-right toggle) prints the identical hex, so you can line it
up byte-for-byte with the Wireshark capture. Send one encrypted and one plaintext message
to see the contrast side by side.

**Try it:** capture with Wireshark, send a message with encryption on, then send the same
message with the 🔒 button toggled to 🚫 Plaintext — only the second one is readable.

## Project structure

```
securelink/
├── securelink_v2.py   # the application (crypto + TCP + GUI)
├── README.md
├── .gitignore
└── .venv/             # local virtual environment (not committed)
```

## Notes

- The passphrase is a **shared secret**: it is never sent over the network, only used
  locally to derive the key.
- The hardcoded salt (`SecureLink-v1-salt`) is fine for a demo, but a real application
  should use a random salt transmitted alongside each message.
- This is a coursework demo, not a production messenger — no forward secrecy, no
  authentication of peers, single connection at a time (`listen(1)`).

## License

Released for educational use.

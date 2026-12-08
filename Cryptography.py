"""
Cryptography - Secure Digital Dead-Drop  (AES + DES)
Message  --DES-CBC-->  ciphertext
DES key  --AES-128-CBC (key derived from secret keyword)-->  wrapped key
Capsule = ciphertext + IV + wrapped key + salt + expiry; deleted after one open.
Run:   python Cryptography.py          (opens the window)
Tests: python Cryptography.py --test   (runs self-tests)
"""
import base64, hashlib, json, os, time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

# ================= DES =================
IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
      57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7]
FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
      36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25]
E  = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,
      16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1]
P  = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25]
PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
       63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4]
PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
       41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32]
SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]
SBOX = [
 [[14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],[0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],
  [4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],[15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13]],
 [[15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10],[3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5],
  [0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15],[13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9]],
 [[10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8],[13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1],
  [13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7],[1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12]],
 [[7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15],[13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9],
  [10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4],[3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14]],
 [[2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9],[14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6],
  [4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14],[11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3]],
 [[12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11],[10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8],
  [9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6],[4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13]],
 [[4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1],[13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6],
  [1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2],[6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12]],
 [[13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7],[1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2],
  [7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8],[2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]],
]

def _bits(data: bytes):
    return [(b >> (7 - i)) & 1 for b in data for i in range(8)]

def _bytes(bits):
    return bytes(int("".join(map(str, bits[i:i+8])), 2) for i in range(0, len(bits), 8))

def _permute(bits, table):
    return [bits[i - 1] for i in table]

def _xor(a, b):
    return [x ^ y for x, y in zip(a, b)]

def _subkeys(key: bytes):
    k = _permute(_bits(key), PC1)
    c, d = k[:28], k[28:]
    keys = []
    for s in SHIFTS:
        c, d = c[s:] + c[:s], d[s:] + d[:s]
        keys.append(_permute(c + d, PC2))
    return keys

def _f(r, subkey):
    x = _xor(_permute(r, E), subkey)
    out = []
    for i in range(8):
        chunk = x[i*6:(i+1)*6]
        row = (chunk[0] << 1) | chunk[5]
        col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4]
        val = SBOX[i][row][col]
        out += [(val >> j) & 1 for j in (3, 2, 1, 0)]
    return _permute(out, P)

def _block(block: bytes, subkeys) -> bytes:
    b = _permute(_bits(block), IP)
    l, r = b[:32], b[32:]
    for k in subkeys:
        l, r = r, _xor(l, _f(r, k))
    return _bytes(_permute(r + l, FP))

def des_encrypt_block(block, key):
    return _block(block, _subkeys(key))

def des_decrypt_block(block, key):
    return _block(block, _subkeys(key)[::-1])

# ---------- CBC mode + PKCS7 padding ----------
def _pad(data: bytes) -> bytes:
    n = 8 - len(data) % 8
    return data + bytes([n]) * n

def _unpad(data: bytes) -> bytes:
    n = data[-1]
    if not 1 <= n <= 8 or data[-n:] != bytes([n]) * n:
        raise ValueError("Bad padding (wrong key?)")
    return data[:-n]

def des_encrypt(plain: bytes, key: bytes):
    """Returns (iv, ciphertext)."""
    iv = os.urandom(8)
    prev, out = iv, b""
    sk = _subkeys(key)
    data = _pad(plain)
    for i in range(0, len(data), 8):
        blk = bytes(a ^ b for a, b in zip(data[i:i+8], prev))
        prev = _block(blk, sk)
        out += prev
    return iv, out

def des_decrypt(cipher: bytes, key: bytes, iv: bytes) -> bytes:
    prev, out = iv, b""
    sk = _subkeys(key)[::-1]
    for i in range(0, len(cipher), 8):
        c = cipher[i:i+8]
        out += bytes(a ^ b for a, b in zip(_block(c, sk), prev))
        prev = c
    return _unpad(out)


# ================= AES-128 =================
def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1

def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r

def _make_sbox():
    sbox = [0] * 256
    p = q = 1
    rot = lambda x, s: ((x << s) | (x >> (8 - s))) & 0xFF
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)      # p *= 3
        q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xFF           # q /= 3
        if q & 0x80:
            q ^= 0x09
        sbox[p] = q ^ rot(q, 1) ^ rot(q, 2) ^ rot(q, 3) ^ rot(q, 4) ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox

SBOX_AES = _make_sbox()
INV_SBOX_AES = [0] * 256
for _i, _v in enumerate(SBOX_AES):
    INV_SBOX_AES[_v] = _i
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]

def _expand_key(key: bytes):
    w = [list(key[4*i:4*i+4]) for i in range(4)]
    for i in range(4, 44):
        t = w[i-1][:]
        if i % 4 == 0:
            t = [SBOX_AES[b] for b in t[1:] + t[:1]]
            t[0] ^= RCON[i // 4 - 1]
        w.append([a ^ b for a, b in zip(w[i-4], t)])
    return [sum(w[4*r:4*r+4], []) for r in range(11)]

def _add_rk(s, rk):
    return [a ^ b for a, b in zip(s, rk)]

def _shift_rows(s):
    return [s[r + 4 * ((c + r) % 4)] for c in range(4) for r in range(4)]

def _inv_shift_rows(s):
    out = [0] * 16
    for c in range(4):
        for r in range(4):
            out[r + 4 * ((c + r) % 4)] = s[r + 4 * c]
    return out

def _mix(s, m):
    out = []
    for c in range(4):
        col = s[4*c:4*c+4]
        for r in range(4):
            out.append(_gmul(col[0], m[(0 - r) % 4]) ^ _gmul(col[1], m[(1 - r) % 4]) ^
                       _gmul(col[2], m[(2 - r) % 4]) ^ _gmul(col[3], m[(3 - r) % 4]))
    return out

MIX = [2, 3, 1, 1]
INV_MIX = [14, 11, 13, 9]

def aes_encrypt_block(block: bytes, key: bytes) -> bytes:
    rks = _expand_key(key)
    s = _add_rk(list(block), rks[0])
    for r in range(1, 10):
        s = [SBOX_AES[b] for b in s]
        s = _shift_rows(s)
        s = _mix(s, MIX)
        s = _add_rk(s, rks[r])
    s = _shift_rows([SBOX_AES[b] for b in s])
    return bytes(_add_rk(s, rks[10]))

def aes_decrypt_block(block: bytes, key: bytes) -> bytes:
    rks = _expand_key(key)
    s = _add_rk(list(block), rks[10])
    for r in range(9, 0, -1):
        s = _inv_shift_rows(s)
        s = [INV_SBOX_AES[b] for b in s]
        s = _add_rk(s, rks[r])
        s = _mix(s, INV_MIX)
    s = [INV_SBOX_AES[b] for b in _inv_shift_rows(s)]
    return bytes(_add_rk(s, rks[0]))

def aes_encrypt(plain: bytes, key: bytes):
    """AES-128-CBC with PKCS7. Returns (iv, ciphertext)."""
    iv = os.urandom(16)
    n = 16 - len(plain) % 16
    data = plain + bytes([n]) * n
    prev, out = iv, b""
    for i in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[i:i+16], prev))
        prev = aes_encrypt_block(blk, key)
        out += prev
    return iv, out

def aes_decrypt(cipher: bytes, key: bytes, iv: bytes) -> bytes:
    prev, out = iv, b""
    for i in range(0, len(cipher), 16):
        c = cipher[i:i+16]
        out += bytes(a ^ b for a, b in zip(aes_decrypt_block(c, key), prev))
        prev = c
    n = out[-1]
    if not 1 <= n <= 16 or out[-n:] != bytes([n]) * n:
        raise ValueError("Bad padding (wrong key?)")
    return out[:-n]

def derive_key(keyword: str, salt: bytes) -> bytes:
    """Secret keyword -> 128-bit AES key (PBKDF2-HMAC-SHA256)."""
    return hashlib.pbkdf2_hmac("sha256", keyword.encode("utf-8"), salt, 100_000, 16)

# ================= CAPSULE =================
b64e = lambda b: base64.b64encode(b).decode()
b64d = base64.b64decode

def create_capsule(message: str, keyword: str, ttl_seconds: int, path: str):
    des_key = os.urandom(8)                                    # random DES key
    iv, ct = des_encrypt(message.encode("utf-8"), des_key)     # message -> DES
    salt = os.urandom(16)
    wrap_iv, wrapped = aes_encrypt(des_key, derive_key(keyword, salt))   # key wrapping (AES)
    capsule = {
        "ciphertext": b64e(ct), "iv": b64e(iv),
        "wrapped_key": b64e(wrapped), "wrap_iv": b64e(wrap_iv), "salt": b64e(salt),
        "expires_at": time.time() + ttl_seconds,
    }
    with open(path, "w") as f:
        json.dump(capsule, f, indent=2)
    return capsule, des_key

def open_capsule(path: str, keyword: str) -> str:
    with open(path) as f:
        cap = json.load(f)
    if time.time() > cap["expires_at"]:
        os.remove(path)
        raise TimeoutError("Capsule expired and was destroyed.")
    try:
        des_key = aes_decrypt(b64d(cap["wrapped_key"]), derive_key(keyword, b64d(cap["salt"])),
                              b64d(cap["wrap_iv"]))
        if len(des_key) != 8:
            raise ValueError
        text = des_decrypt(b64d(cap["ciphertext"]), des_key, b64d(cap["iv"])).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        raise ValueError("Wrong secret keyword.")
    os.remove(path)                                            # self-destruct
    return text

# ================= GUI =================
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Cryptography")
        self.geometry("720x640")
        self.minsize(640, 560)
        tk.Label(self, text="Cryptography", font=("Segoe UI", 22, "bold")).pack(pady=(14, 0))
        tk.Label(self, text="Secure Digital Dead-Drop  |  Message: DES   Key wrapping: AES-128",
                 font=("Segoe UI", 10), fg="#555").pack(pady=(0, 8))
        tabs = ttk.Notebook(self)
        tabs.pack(fill="both", expand=True, padx=12, pady=6)
        self.create_tab = ttk.Frame(tabs, padding=12)
        self.open_tab = ttk.Frame(tabs, padding=12)
        tabs.add(self.create_tab, text="  Create Capsule  ")
        tabs.add(self.open_tab, text="  Open Capsule  ")
        self._build_create()
        self._build_open()
        self.status = tk.StringVar(value="Ready.")
        tk.Label(self, textvariable=self.status, anchor="w", fg="#333", relief="sunken").pack(fill="x", side="bottom")

    # ---------- Create tab ----------
    def _build_create(self):
        f = self.create_tab
        f.columnconfigure(1, weight=1)
        ttk.Label(f, text="Message:").grid(row=0, column=0, sticky="nw", pady=4)
        self.msg = tk.Text(f, height=5, wrap="word")
        self.msg.grid(row=0, column=1, columnspan=2, sticky="ew", pady=4)
        ttk.Label(f, text="Secret keyword:").grid(row=1, column=0, sticky="w", pady=4)
        self.c_kw = ttk.Entry(f)
        self.c_kw.grid(row=1, column=1, columnspan=2, sticky="ew", pady=4)
        ttk.Label(f, text="Expires after (min):").grid(row=2, column=0, sticky="w", pady=4)
        self.mins = ttk.Spinbox(f, from_=1, to=10080, width=8)
        self.mins.set(10)
        self.mins.grid(row=2, column=1, sticky="w", pady=4)
        ttk.Label(f, text="Save as:").grid(row=3, column=0, sticky="w", pady=4)
        self.c_path = ttk.Entry(f)
        self.c_path.insert(0, "capsule.json")
        self.c_path.grid(row=3, column=1, sticky="ew", pady=4)
        ttk.Button(f, text="Browse...", command=self._browse_save).grid(row=3, column=2, padx=(6, 0))
        ttk.Button(f, text="Create Capsule", command=self.do_create).grid(row=4, column=0, columnspan=3, pady=10)
        ttk.Label(f, text="What was stored in the capsule:").grid(row=5, column=0, columnspan=3, sticky="w")
        self.c_out = tk.Text(f, height=8, wrap="word", state="disabled", bg="#f4f4f4")
        self.c_out.grid(row=6, column=0, columnspan=3, sticky="nsew")
        f.rowconfigure(6, weight=1)

    def _browse_save(self):
        p = filedialog.asksaveasfilename(defaultextension=".json", initialfile="capsule.json",
                                         filetypes=[("Capsule", "*.json")])
        if p:
            self.c_path.delete(0, "end"); self.c_path.insert(0, p)

    def do_create(self):
        message = self.msg.get("1.0", "end").strip()
        kw = self.c_kw.get()
        path = self.c_path.get().strip() or "capsule.json"
        if not message or not kw:
            messagebox.showwarning("Missing data", "Please enter a message and a secret keyword.")
            return
        try:
            mins = float(self.mins.get())
            if mins <= 0:
                raise ValueError
        except ValueError:
            messagebox.showwarning("Invalid time", "Minutes must be a positive number.")
            return
        try:
            cap, key = create_capsule(message, kw, int(mins * 60), path)
        except OSError as e:
            messagebox.showerror("Error", str(e)); return
        text = ("Random DES key (demo only): " + key.hex() + "\n\n"
                "DES ciphertext:\n" + cap["ciphertext"] + "\n\n"
                "DES key wrapped by AES:\n" + cap["wrapped_key"] + "\n\n"
                "Saved to: " + os.path.abspath(path))
        self._show(self.c_out, text)
        self.status.set("Capsule created. Send the file + tell the receiver the keyword.")

    # ---------- Open tab ----------
    def _build_open(self):
        f = self.open_tab
        f.columnconfigure(1, weight=1)
        ttk.Label(f, text="Capsule file:").grid(row=0, column=0, sticky="w", pady=4)
        self.o_path = ttk.Entry(f)
        self.o_path.insert(0, "capsule.json")
        self.o_path.grid(row=0, column=1, sticky="ew", pady=4)
        ttk.Button(f, text="Browse...", command=self._browse_open).grid(row=0, column=2, padx=(6, 0))
        ttk.Label(f, text="Secret keyword:").grid(row=1, column=0, sticky="w", pady=4)
        self.o_kw = ttk.Entry(f)
        self.o_kw.grid(row=1, column=1, columnspan=2, sticky="ew", pady=4)
        ttk.Button(f, text="Open Capsule", command=self.do_open).grid(row=2, column=0, columnspan=3, pady=10)
        ttk.Label(f, text="Decrypted message:").grid(row=3, column=0, columnspan=3, sticky="w")
        self.o_out = tk.Text(f, height=10, wrap="word", state="disabled", bg="#f4f4f4")
        self.o_out.grid(row=4, column=0, columnspan=3, sticky="nsew")
        f.rowconfigure(4, weight=1)

    def _browse_open(self):
        p = filedialog.askopenfilename(filetypes=[("Capsule", "*.json")])
        if p:
            self.o_path.delete(0, "end"); self.o_path.insert(0, p)

    def do_open(self):
        path = self.o_path.get().strip()
        if not os.path.exists(path):
            messagebox.showerror("Not found", "Capsule not found (already opened or expired).")
            return
        try:
            text = open_capsule(path, self.o_kw.get())
        except TimeoutError as e:
            messagebox.showerror("Expired", str(e)); return
        except ValueError as e:
            messagebox.showerror("Wrong keyword", str(e)); return
        except Exception as e:
            messagebox.showerror("Error", str(e)); return
        self._show(self.o_out, text)
        self.status.set("Message decrypted. The capsule has been destroyed.")

    @staticmethod
    def _show(widget, text):
        widget.config(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.config(state="disabled")

def self_test():
    k = bytes.fromhex("133457799BBCDFF1")
    assert des_encrypt_block(bytes.fromhex("0123456789ABCDEF"), k).hex().upper() == "85E813540F0AB405"
    k = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    assert aes_encrypt_block(bytes.fromhex("00112233445566778899aabbccddeeff"), k).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
    create_capsule("secret message", "kw", 60, "_t.json")
    try:
        open_capsule("_t.json", "wrong"); assert False
    except ValueError:
        assert os.path.exists("_t.json")
    assert open_capsule("_t.json", "kw") == "secret message" and not os.path.exists("_t.json")
    print("DES OK | AES OK | Capsule OK - all tests passed")

if __name__ == "__main__":
    import sys
    if "--test" in sys.argv:
        self_test()
    else:
        App().mainloop()

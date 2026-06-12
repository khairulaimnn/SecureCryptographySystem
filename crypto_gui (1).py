import os
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from Crypto.Cipher import AES

# ---------- AES ----------
def aes_encrypt(data, key):
    cipher = AES.new(key, AES.MODE_CBC)
    pad_len = 16 - (len(data) % 16)
    data += bytes([pad_len]) * pad_len
    return cipher.iv + cipher.encrypt(data)

def aes_decrypt(data, key):
    iv = data[:16]
    ct = data[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pt = cipher.decrypt(ct)
    pad_len = pt[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError("Invalid padding")
    if pt[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid padding")
    return pt[:-pad_len]

# ---------- LFSR ----------
def lfsr_keystream(seed, taps, length):
    sr = seed[:]
    ks = []
    for _ in range(length * 8):
        xor = 0
        for t in taps:
            xor ^= sr[t]
        out_bit = sr[-1]
        ks.append(out_bit)
        sr = [xor] + sr[:-1]
    out_bytes = []
    for i in range(0, len(ks), 8):
        byte = 0
        for j in range(8):
            if i + j < len(ks):
                byte = (byte << 1) | ks[i + j]
        out_bytes.append(byte)
    return bytes(out_bytes[:length])

def lfsr_encrypt_decrypt(data, seed, taps):
    ks = lfsr_keystream(seed, taps, len(data))
    return bytes([a ^ b for a, b in zip(data, ks)])

class CryptoSys(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title("Secure Cryptography System")
        self.geometry("1000x600")
        self.configure(bg="white")

        self.style = ttk.Style()
        self.style.theme_use("clam")

        self.sidebar = tk.Frame(self, bg="#f1f1f8", width=220)
        self.sidebar.pack(side="left", fill="y")

        self.content = tk.Frame(self, bg="white")
        self.content.pack(side="right", fill="both", expand=True)

        tk.Label(
            self.sidebar,
            text="CryptoSys\nv2.0",
            font=("Segoe UI", 18, "bold"),
            bg="#f1f1f8",
            fg="#4f46e5"
        ).pack(pady=30)

        menu = [
            ("AES Message", self.show_aes_message),
            ("LFSR Message", self.show_lfsr_message),
            ("AES File", self.show_aes_file),
            ("LFSR File", self.show_lfsr_file),
        ]

        for text, cmd in menu:
            tk.Button(
                self.sidebar,
                text=text,
                command=cmd,
                bg="#e9e7ff",
                fg="#4f46e5",
                relief="flat",
                font=("Segoe UI", 11, "bold")
            ).pack(fill="x", padx=15, pady=6)

        self.status = tk.StringVar(value="Ready")
        tk.Label(
            self,
            textvariable=self.status,
            anchor="w",
            bg="#efefef"
        ).pack(side="bottom", fill="x")

        self.show_aes_message()

    def clear_content(self):
        for w in self.content.winfo_children():
            w.destroy()

    def title_block(self, title, subtitle=""):
        tk.Label(
            self.content,
            text=title,
            bg="white",
            fg="#1f2937",
            font=("Segoe UI", 20, "bold")
        ).pack(anchor="w", padx=30, pady=(20, 5))

        tk.Label(
            self.content,
            text=subtitle,
            bg="white",
            fg="gray"
        ).pack(anchor="w", padx=30)

    # ---------- AES MESSAGE ----------
    def show_aes_message(self):
        self.clear_content()
        self.title_block("AES Message Encryption", "AES-CBC with 128-bit key")

        frm = tk.Frame(self.content, bg="white")
        frm.pack(fill="both", expand=True, padx=30, pady=15)

        tk.Label(frm, text="Secret Key", bg="white").pack(anchor="w")
        key = ttk.Entry(frm, width=70)
        key.pack(pady=5)

        tk.Label(frm, text="Plaintext", bg="white").pack(anchor="w")
        plain = ttk.Entry(frm, width=70)
        plain.pack(pady=5)

        tk.Label(frm, text="Ciphertext (hex)", bg="white").pack(anchor="w")
        cipher = ttk.Entry(frm, width=70)
        cipher.pack(pady=5)

        tk.Label(frm, text="Decrypted Message", bg="white").pack(anchor="w")
        output = ttk.Entry(frm, width=70)
        output.pack(pady=5)

        def enc():
            try:
                k = key.get().encode()[:16].ljust(16, b'0')
                ct = aes_encrypt(plain.get().encode(), k)
                cipher.delete(0, tk.END)
                cipher.insert(0, ct.hex())
                self.status.set("AES message encrypted.")
            except Exception as e:
                messagebox.showerror("Error", str(e))

        def dec():
            try:
                k = key.get().encode()[:16].ljust(16, b'0')
                pt = aes_decrypt(bytes.fromhex(cipher.get()), k)
                output.delete(0, tk.END)
                output.insert(0, pt.decode("utf-8", errors="replace"))
                self.status.set("AES message decrypted.")
            except Exception as e:
                messagebox.showerror("Error", str(e))

        btn = tk.Frame(frm, bg="white")
        btn.pack(pady=10)

        ttk.Button(btn, text="Encrypt", command=enc).pack(side="left", padx=5)
        ttk.Button(btn, text="Decrypt", command=dec).pack(side="left", padx=5)
        ttk.Button(btn, text="Clear",
                   command=lambda: [x.delete(0, tk.END) for x in [key, plain, cipher, output]]
                   ).pack(side="left", padx=5)

    # ---------- LFSR MESSAGE ----------
    def show_lfsr_message(self):
        self.clear_content()
        self.title_block("LFSR Message Encryption", "Simple stream cipher")

        frm = tk.Frame(self.content, bg="white")
        frm.pack(fill="both", expand=True, padx=30)

        tk.Label(frm, text="Seed (e.g. 10101010)", bg="white").pack(anchor="w")
        seed = ttk.Entry(frm, width=70)
        seed.pack()

        tk.Label(frm, text="Plaintext", bg="white").pack(anchor="w")
        plain = ttk.Entry(frm, width=70)
        plain.pack()

        tk.Label(frm, text="Ciphertext (hex)", bg="white").pack(anchor="w")
        cipher = ttk.Entry(frm, width=70)
        cipher.pack()

        tk.Label(frm, text="Decrypted Message", bg="white").pack(anchor="w")
        out = ttk.Entry(frm, width=70)
        out.pack()

        taps = [0, 2, 3, 5]

        def enc():
            try:
                s = [int(x) for x in seed.get() if x in "01"]
                ct = lfsr_encrypt_decrypt(plain.get().encode(), s, taps)
                cipher.delete(0, tk.END)
                cipher.insert(0, ct.hex())
                self.status.set("LFSR message encrypted.")
            except Exception as e:
                messagebox.showerror("Error", str(e))

        def dec():
            try:
                s = [int(x) for x in seed.get() if x in "01"]
                pt = lfsr_encrypt_decrypt(bytes.fromhex(cipher.get()), s, taps)
                out.delete(0, tk.END)
                out.insert(0, pt.decode(errors="ignore"))
                self.status.set("LFSR message decrypted.")
            except Exception as e:
                messagebox.showerror("Error", str(e))

        btn = tk.Frame(frm, bg="white")
        btn.pack(pady=10)

        ttk.Button(btn, text="Encrypt", command=enc).pack(side="left", padx=5)
        ttk.Button(btn, text="Decrypt", command=dec).pack(side="left", padx=5)
        ttk.Button(btn, text="Clear",
                   command=lambda: [x.delete(0, tk.END) for x in [seed, plain, cipher, out]]
                   ).pack(side="left", padx=5)

    # ---------- AES FILE ----------
    def show_aes_file(self):
        self.clear_content()
        self.title_block("AES File Encryption")

        OUTPUT_DIR = r"C:\xampp\htdocs\crypto"
        os.makedirs(OUTPUT_DIR, exist_ok=True)

        frm = tk.Frame(self.content, bg="white")
        frm.pack(padx=30, pady=20, anchor="w")

        ttk.Label(frm, text="Key (16 chars)").pack(anchor="w")
        key = ttk.Entry(frm, width=50)
        key.pack(pady=5)

        ttk.Label(frm, text="Selected File").pack(anchor="w")
        file_path_var = tk.StringVar(value="No file selected")
        ttk.Entry(frm, textvariable=file_path_var, width=50, state="readonly").pack(pady=5)

        # result_var must be declared before browse functions reference it
        result_var = tk.StringVar(value="")
        result_icon = tk.StringVar(value="")

        def browse():
            fp = filedialog.askopenfilename()
            if fp:
                file_path_var.set(fp)
                result_var.set("")
                result_icon.set("")

        def browse_enc():
            fp = filedialog.askopenfilename(filetypes=[("Encrypted", "*.enc")])
            if fp:
                file_path_var.set(fp)
                result_var.set("")
                result_icon.set("")

        ttk.Button(frm, text="📂 Browse File to Encrypt", command=browse).pack(anchor="w", pady=3)
        ttk.Button(frm, text="📂 Browse .enc File to Decrypt", command=browse_enc).pack(anchor="w", pady=3)

        ttk.Label(frm, text="Output Directory").pack(anchor="w", pady=(10, 0))
        out_dir_var = tk.StringVar(value=OUTPUT_DIR)
        ttk.Entry(frm, textvariable=out_dir_var, width=50).pack(pady=5)

        # ---- Result label area ----
        result_frame = tk.Frame(frm, bg="#f0fdf4", relief="groove", bd=1)
        result_frame.pack(fill="x", pady=(10, 0), ipady=8, ipadx=8)

        tk.Label(result_frame, textvariable=result_icon, bg="#f0fdf4",
                 font=("Segoe UI", 14)).pack(side="left", padx=(10, 5))
        tk.Label(result_frame, textvariable=result_var, bg="#f0fdf4",
                 fg="#166534", font=("Segoe UI", 9), wraplength=400,
                 justify="left").pack(side="left", padx=5)

        def show_result(action, out_path):
            result_icon.set("✅")
            result_var.set(f"{action} complete!\nSaved as: {os.path.basename(out_path)}\nPath: {out_path}")
            for w in result_frame.winfo_children():
                w.configure(bg="#f0fdf4", fg="#166534" if isinstance(w, tk.Label) else "#166534")
            result_frame.configure(bg="#f0fdf4")

        def show_error_label(msg):
            result_icon.set("❌")
            result_var.set(f"Error: {msg}")
            result_frame.configure(bg="#fef2f2")
            for w in result_frame.winfo_children():
                w.configure(bg="#fef2f2")

        def enc():
            try:
                fp = file_path_var.get()
                if not fp or fp == "No file selected":
                    messagebox.showwarning("Warning", "Please select a file first.")
                    return
                k = key.get().encode()[:16].ljust(16, b'0')
                data = open(fp, "rb").read()
                ct = aes_encrypt(data, k)
                # Fix: keep original full filename e.g. testfile.txt → testfile.txt.enc
                original_name = os.path.basename(fp)
                filename = original_name + ".enc"
                out_path = os.path.join(os.path.dirname(fp), filename)
                with open(out_path, "wb") as f:
                    f.write(ct)
                show_result("🔒 Encrypted", out_path)
                self.status.set(f"AES file encrypted → {out_path}")
            except Exception as e:
                show_error_label(str(e))

        def dec():
            try:
                fp = file_path_var.get()
                if not fp or fp == "No file selected":
                    messagebox.showwarning("Warning", "Please select a .enc file first.")
                    return
                k = key.get().encode()[:16].ljust(16, b'0')
                data = open(fp, "rb").read()
                pt = aes_decrypt(data, k)
                # Fix: strip only the .enc extension → testfile.txt.enc → testfile.txt
                original_name = os.path.basename(fp)
                if original_name.endswith(".enc"):
                    filename = original_name[:-4] + ".dec"
                else:
                    filename = original_name + ".dec"
                out_path = os.path.join(os.path.dirname(fp), filename)
                with open(out_path, "wb") as f:
                    f.write(pt)
                show_result("🔓 Decrypted", out_path)
                self.status.set(f"AES file decrypted → {out_path}")
            except Exception as e:
                show_error_label(str(e))

        btn_frm = tk.Frame(frm, bg="white")
        btn_frm.pack(pady=15)
        ttk.Button(btn_frm, text="🔒 Encrypt File", command=enc).pack(side="left", padx=8)
        ttk.Button(btn_frm, text="🔓 Decrypt File", command=dec).pack(side="left", padx=8)
        ttk.Button(btn_frm, text="🗑 Clear", command=lambda: [
            key.delete(0, tk.END),
            file_path_var.set("No file selected"),
            result_var.set(""),
            result_icon.set("")
        ]).pack(side="left", padx=8)

    # ---------- LFSR FILE ----------
    def show_lfsr_file(self):
        self.clear_content()
        self.title_block("LFSR File Encryption")

        OUTPUT_DIR = r"C:\xampp\htdocs\crypto"
        os.makedirs(OUTPUT_DIR, exist_ok=True)

        frm = tk.Frame(self.content, bg="white")
        frm.pack(padx=30, pady=20, anchor="w")

        ttk.Label(frm, text="Seed (e.g. 10101010)").pack(anchor="w")
        seed = ttk.Entry(frm, width=50)
        seed.pack(pady=5)

        ttk.Label(frm, text="Selected File").pack(anchor="w")
        file_path_var = tk.StringVar(value="No file selected")
        ttk.Entry(frm, textvariable=file_path_var, width=50, state="readonly").pack(pady=5)

        # result_var must be declared before browse functions reference it
        result_var = tk.StringVar(value="")
        result_icon = tk.StringVar(value="")

        def browse():
            fp = filedialog.askopenfilename()
            if fp:
                file_path_var.set(fp)
                result_var.set("")
                result_icon.set("")

        def browse_enc():
            fp = filedialog.askopenfilename(filetypes=[("Encrypted", "*.enc")])
            if fp:
                file_path_var.set(fp)
                result_var.set("")
                result_icon.set("")

        ttk.Button(frm, text="📂 Browse File to Encrypt", command=browse).pack(anchor="w", pady=3)
        ttk.Button(frm, text="📂 Browse .enc File to Decrypt", command=browse_enc).pack(anchor="w", pady=3)

        ttk.Label(frm, text="Output Directory").pack(anchor="w", pady=(10, 0))
        out_dir_var = tk.StringVar(value=OUTPUT_DIR)
        ttk.Entry(frm, textvariable=out_dir_var, width=50).pack(pady=5)

        # ---- Result label area ----
        result_frame = tk.Frame(frm, bg="#f0fdf4", relief="groove", bd=1)
        result_frame.pack(fill="x", pady=(10, 0), ipady=8, ipadx=8)

        tk.Label(result_frame, textvariable=result_icon, bg="#f0fdf4",
                 font=("Segoe UI", 14)).pack(side="left", padx=(10, 5))
        tk.Label(result_frame, textvariable=result_var, bg="#f0fdf4",
                 fg="#166534", font=("Segoe UI", 9), wraplength=400,
                 justify="left").pack(side="left", padx=5)

        def show_result(action, out_path):
            result_icon.set("✅")
            result_var.set(f"{action} complete!\nSaved as: {os.path.basename(out_path)}\nPath: {out_path}")
            result_frame.configure(bg="#f0fdf4")
            for w in result_frame.winfo_children():
                w.configure(bg="#f0fdf4")

        def show_error_label(msg):
            result_icon.set("❌")
            result_var.set(f"Error: {msg}")
            result_frame.configure(bg="#fef2f2")
            for w in result_frame.winfo_children():
                w.configure(bg="#fef2f2")

        taps = [0, 2, 3, 5]

        def enc():
            try:
                fp = file_path_var.get()
                if not fp or fp == "No file selected":
                    messagebox.showwarning("Warning", "Please select a file first.")
                    return
                s = [int(x) for x in seed.get() if x in "01"]
                if not s:
                    messagebox.showwarning("Warning", "Please enter a valid binary seed.")
                    return
                data = open(fp, "rb").read()
                ct = lfsr_encrypt_decrypt(data, s, taps)
                # Fix: keep original full filename e.g. testfile.txt → testfile.txt.enc
                original_name = os.path.basename(fp)
                filename = original_name + ".enc"
                out_path = os.path.join(os.path.dirname(fp), filename)
                with open(out_path, "wb") as f:
                    f.write(ct)
                show_result("🔒 Encrypted", out_path)
                self.status.set(f"LFSR file encrypted → {out_path}")
            except Exception as e:
                show_error_label(str(e))

        def dec():
            try:
                fp = file_path_var.get()
                if not fp or fp == "No file selected":
                    messagebox.showwarning("Warning", "Please select a .enc file first.")
                    return
                s = [int(x) for x in seed.get() if x in "01"]
                if not s:
                    messagebox.showwarning("Warning", "Please enter a valid binary seed.")
                    return
                data = open(fp, "rb").read()
                pt = lfsr_encrypt_decrypt(data, s, taps)
                # Fix: strip only the .enc extension → testfile.txt.enc → testfile.txt
                original_name = os.path.basename(fp)
                if original_name.endswith(".enc"):
                    filename = original_name[:-4] + ".dec"
                else:
                    filename = original_name + ".dec"
                out_path = os.path.join(os.path.dirname(fp), filename)
                with open(out_path, "wb") as f:
                    f.write(pt)
                show_result("🔓 Decrypted", out_path)
                self.status.set(f"LFSR file decrypted → {out_path}")
            except Exception as e:
                show_error_label(str(e))

        btn_frm = tk.Frame(frm, bg="white")
        btn_frm.pack(pady=15)
        ttk.Button(btn_frm, text="🔒 Encrypt File", command=enc).pack(side="left", padx=8)
        ttk.Button(btn_frm, text="🔓 Decrypt File", command=dec).pack(side="left", padx=8)
        ttk.Button(btn_frm, text="🗑 Clear", command=lambda: [
            seed.delete(0, tk.END),
            file_path_var.set("No file selected"),
            result_var.set(""),
            result_icon.set("")
        ]).pack(side="left", padx=8)

# ---------- MAIN ----------
if __name__ == "__main__":
    app = CryptoSys()
    app.mainloop()
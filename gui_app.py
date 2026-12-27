"""Secure File Protection - Cyber Security GUI (Tkinter, no extra packages).
Run:  python gui_app.py
All cryptography lives in crypto_engine.py - this file is UI only.
"""
import os
import re
import tkinter as tk
from tkinter import filedialog, messagebox, font as tkfont

import crypto_engine as ce

os.chdir(os.path.dirname(os.path.abspath(__file__)))

# ------------------------------------------------------------------ palette
BG, PANEL, PANEL2, BORDER = "#060a11", "#0c131f", "#101a2a", "#1b2a42"
CYAN, GREEN, RED, AMBER = "#00e5ff", "#00ff9c", "#ff3b5c", "#ffb020"
TEXT, MUTED, TERM = "#d6e4f5", "#62768f", "#04070c"


def pick_font(candidates, fallback="Courier"):
    have = set(tkfont.families())
    for c in candidates:
        if c in have:
            return c
    return fallback


# ------------------------------------------------------------------ widgets
class CButton(tk.Label):
    """Flat neon-outline button with hover glow (works on every OS)."""
    KINDS = {"primary": CYAN, "danger": RED, "ghost": MUTED}

    def __init__(self, parent, text, command, kind="primary", font=None, padx=16, pady=7):
        self.color = self.KINDS[kind]
        super().__init__(parent, text=text, bg=PANEL, fg=self.color, font=font,
                         padx=padx, pady=pady, cursor="hand2",
                         highlightthickness=1, highlightbackground=self.color)
        self.command = command
        self.enabled = True
        self.bind("<Enter>", lambda e: self.enabled and self.config(bg=self.color, fg=BG))
        self.bind("<Leave>", lambda e: self.config(bg=PANEL, fg=self.color))
        self.bind("<Button-1>", lambda e: self.enabled and self.command())


class Panel(tk.Frame):
    """Bordered card with a '// TITLE' header."""
    def __init__(self, parent, title, num, fonts):
        super().__init__(parent, bg=PANEL, highlightthickness=1, highlightbackground=BORDER)
        head = tk.Frame(self, bg=PANEL)
        head.pack(fill="x", padx=14, pady=(10, 4))
        tk.Label(head, text=f"{num}", bg=PANEL, fg=CYAN, font=fonts["mono_b"]).pack(side="left")
        tk.Label(head, text=f"  //  {title}", bg=PANEL, fg=TEXT, font=fonts["mono_b"]).pack(side="left")
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x", padx=14)
        self.body = tk.Frame(self, bg=PANEL)
        self.body.pack(fill="x", padx=14, pady=10)


# ------------------------------------------------------------------ app
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SECURE FILE PROTECTION  //  SHA-256 · DES · AES · RSA")
        self.geometry("1000x800")
        self.minsize(900, 720)
        self.configure(bg=BG)

        mono = pick_font(["Cascadia Mono", "Consolas", "JetBrains Mono", "Menlo", "DejaVu Sans Mono", "Courier New"])
        ui = pick_font(["Segoe UI", "SF Pro Text", "Helvetica Neue", "DejaVu Sans", "Arial"])
        self.fonts = {
            "mono": (mono, 10), "mono_b": (mono, 10, "bold"), "mono_s": (mono, 9),
            "ui": (ui, 10), "title": (mono, 20, "bold"), "big": (mono, 14, "bold"),
            "btn": (mono, 10, "bold"),
        }

        self.pub_var = tk.StringVar(value="keys/public_key.pem")
        self.priv_var = tk.StringVar(value="keys/private_key.pem")
        self.pwd_var = tk.StringVar()
        self.file_var = tk.StringVar()
        self.pkg_var = tk.StringVar()

        self._scan_w, self._scan_x, self._blink = 900, 0, True
        self._build_header()
        main = tk.Frame(self, bg=BG)
        main.pack(fill="both", expand=True, padx=16, pady=(10, 0))
        self._build_keys(main)
        self._build_tabs(main)
        self._build_verdict(main)
        self._build_log(main)
        self._build_footer()
        self.set_verdict("STANDBY", "Awaiting operation. Generate keys or load existing ones.", "idle")
        self._animate()

    # ---------------------------------------------------------- header
    def _build_header(self):
        h = tk.Frame(self, bg=BG)
        h.pack(fill="x", padx=16, pady=(14, 0))

        logo = tk.Canvas(h, width=58, height=64, bg=BG, highlightthickness=0)
        logo.pack(side="left")
        logo.create_polygon(29, 3, 54, 12, 54, 34, 29, 61, 4, 34, 4, 12,
                            outline=CYAN, fill="#06202a", width=2)
        logo.create_rectangle(20, 28, 38, 43, outline=GREEN, fill="#04140e", width=2)
        logo.create_arc(23, 17, 35, 35, start=0, extent=180, style="arc", outline=GREEN, width=2)
        logo.create_oval(27, 33, 31, 37, fill=GREEN, outline=GREEN)

        t = tk.Frame(h, bg=BG)
        t.pack(side="left", padx=12)
        tk.Label(t, text="SECURE FILE PROTECTION", bg=BG, fg=TEXT, font=self.fonts["title"]).pack(anchor="w")
        tk.Label(t, text="> encrypt  |  hash  |  verify integrity  |  detect tampering",
                 bg=BG, fg=MUTED, font=self.fonts["mono_s"]).pack(anchor="w")

        chips = tk.Frame(h, bg=BG)
        chips.pack(side="right")
        for txt, col in (("SHA-256", GREEN), ("DES", AMBER), ("AES-256", CYAN), ("RSA-2048", "#b388ff")):
            tk.Label(chips, text=f" {txt} ", bg=BG, fg=col, font=self.fonts["mono_s"],
                     highlightthickness=1, highlightbackground=col).pack(side="left", padx=3)

        self.scan = tk.Canvas(self, height=3, bg=BORDER, highlightthickness=0)
        self.scan.pack(fill="x", padx=16, pady=(10, 0))
        self.scan.bind("<Configure>", lambda e: setattr(self, "_scan_w", e.width))

    # ---------------------------------------------------------- keys
    def _field(self, parent, label, var, r, browse=None, show=None):
        tk.Label(parent, text=label, bg=PANEL, fg=MUTED, font=self.fonts["mono_s"],
                 width=16, anchor="w").grid(row=r, column=0, sticky="w", pady=4)
        e = tk.Entry(parent, textvariable=var, bg=TERM, fg=GREEN, insertbackground=CYAN,
                     relief="flat", font=self.fonts["mono"], show=show or "",
                     highlightthickness=1, highlightbackground=BORDER, highlightcolor=CYAN)
        e.grid(row=r, column=1, sticky="ew", padx=8, ipady=5)
        if browse:
            CButton(parent, "BROWSE", browse, "ghost", self.fonts["mono_s"], 12, 4).grid(row=r, column=2)
        return e

    def _build_keys(self, parent):
        p = Panel(parent, "KEY MANAGEMENT", "01", self.fonts)
        p.pack(fill="x", pady=(0, 8))
        b = p.body
        b.columnconfigure(1, weight=1)
        self._field(b, "PUBLIC KEY", self.pub_var, 0, lambda: self._browse(self.pub_var, [("PEM", "*.pem")]))
        self._field(b, "PRIVATE KEY", self.priv_var, 1, lambda: self._browse(self.priv_var, [("PEM", "*.pem")]))
        self._field(b, "KEY PASSWORD", self.pwd_var, 2, show="●")
        CButton(b, "⚿  GENERATE RSA-2048 KEY PAIR", self.gen_keys, "primary", self.fonts["btn"]
                ).grid(row=3, column=1, sticky="w", padx=8, pady=(8, 0))

    # ---------------------------------------------------------- tabs
    def _build_tabs(self, parent):
        p = Panel(parent, "OPERATIONS", "02", self.fonts)
        p.pack(fill="x", pady=(0, 8))
        bar = tk.Frame(p.body, bg=PANEL)
        bar.pack(fill="x", pady=(0, 10))
        self.tab_btns, self.tab_frames = {}, {}
        for key, text in (("enc", "▣  ENCRYPT & PROTECT"), ("dec", "◈  DECRYPT & VERIFY")):
            cell = tk.Frame(bar, bg=PANEL)
            cell.pack(side="left", padx=(0, 18))
            lbl = tk.Label(cell, text=text, bg=PANEL, fg=MUTED, font=self.fonts["btn"], cursor="hand2")
            lbl.pack()
            line = tk.Frame(cell, bg=PANEL, height=2)
            line.pack(fill="x", pady=(4, 0))
            lbl.bind("<Button-1>", lambda e, k=key: self._select_tab(k))
            self.tab_btns[key] = (lbl, line)

        holder = tk.Frame(p.body, bg=PANEL)
        holder.pack(fill="x")

        t1 = tk.Frame(holder, bg=PANEL)
        t1.columnconfigure(1, weight=1)
        self._field(t1, "TARGET FILE", self.file_var, 0,
                    lambda: self._browse(self.file_var, [("Supported", "*.txt *.docx *.pptx")]))
        CButton(t1, "▣  ENCRYPT FILE", self.encrypt, "primary", self.fonts["btn"]
                ).grid(row=1, column=1, sticky="w", padx=8, pady=(8, 0))

        t2 = tk.Frame(holder, bg=PANEL)
        t2.columnconfigure(1, weight=1)
        self._field(t2, "PACKAGE (.sfp)", self.pkg_var, 0,
                    lambda: self._browse(self.pkg_var, [("Secure package", "*.sfp")]))
        row = tk.Frame(t2, bg=PANEL)
        row.grid(row=1, column=1, sticky="w", padx=8, pady=(8, 0))
        CButton(row, "◈  DECRYPT & VERIFY", self.decrypt, "primary", self.fonts["btn"]).pack(side="left")
        CButton(row, "☠  SIMULATE ATTACKER", self.tamper, "danger", self.fonts["btn"]).pack(side="left", padx=12)

        self.tab_frames = {"enc": t1, "dec": t2}
        self._select_tab("enc")

    def _select_tab(self, key):
        for k, (lbl, line) in self.tab_btns.items():
            active = k == key
            lbl.config(fg=CYAN if active else MUTED)
            line.config(bg=CYAN if active else PANEL)
            if active:
                self.tab_frames[k].pack(fill="x")
            else:
                self.tab_frames[k].pack_forget()

    # ---------------------------------------------------------- verdict
    def _build_verdict(self, parent):
        self.v_frame = tk.Frame(parent, bg=PANEL, highlightthickness=1, highlightbackground=BORDER)
        self.v_frame.pack(fill="x", pady=(0, 8))
        self.v_strip = tk.Frame(self.v_frame, width=8, bg=MUTED)
        self.v_strip.pack(side="left", fill="y")
        self.v_icon = tk.Label(self.v_frame, text="●", bg=PANEL, fg=MUTED, font=(self.fonts["big"][0], 26))
        self.v_icon.pack(side="left", padx=(16, 10), pady=10)
        box = tk.Frame(self.v_frame, bg=PANEL)
        box.pack(side="left", fill="x", expand=True, pady=8)
        self.v_title = tk.Label(box, text="", bg=PANEL, fg=MUTED, font=self.fonts["big"], anchor="w")
        self.v_title.pack(fill="x")
        self.v_sub = tk.Label(box, text="", bg=PANEL, fg=MUTED, font=self.fonts["mono_s"],
                              anchor="w", justify="left", wraplength=820)
        self.v_sub.pack(fill="x")

    def set_verdict(self, title, sub, state):
        col = {"idle": MUTED, "info": CYAN, "ok": GREEN, "bad": RED}[state]
        icon = {"idle": "●", "info": "◈", "ok": "✔", "bad": "✖"}[state]
        self.v_state, self.v_col = state, col
        self.v_strip.config(bg=col)
        self.v_frame.config(highlightbackground=col if state != "idle" else BORDER)
        self.v_icon.config(text=icon, fg=col)
        self.v_title.config(text=title, fg=col)
        self.v_sub.config(text=sub, fg=TEXT if state != "idle" else MUTED)

    # ---------------------------------------------------------- log
    def _build_log(self, parent):
        p = tk.Frame(parent, bg=TERM, highlightthickness=1, highlightbackground=BORDER)
        p.pack(fill="both", expand=True, pady=(0, 8))
        bar = tk.Frame(p, bg=PANEL2)
        bar.pack(fill="x")
        for c in (RED, AMBER, GREEN):
            tk.Label(bar, text="●", fg=c, bg=PANEL2, font=self.fonts["mono_s"]).pack(side="left", padx=(8, 0))
        tk.Label(bar, text="  crypto-trace  —  step-by-step log", bg=PANEL2, fg=MUTED,
                 font=self.fonts["mono_s"]).pack(side="left", pady=5)
        CButton(bar, "CLEAR", lambda: self.log_box.delete("1.0", "end"), "ghost",
                self.fonts["mono_s"], 10, 1).pack(side="right", padx=8, pady=3)

        self.log_box = tk.Text(p, font=self.fonts["mono_s"], wrap="char", bg=TERM, fg="#8fb3a5",
                               insertbackground=GREEN, relief="flat", padx=12, pady=8,
                               selectbackground="#12395a", highlightthickness=0, height=10)
        sb = tk.Scrollbar(p, command=self.log_box.yview, bg=PANEL2, troughcolor=TERM,
                          relief="flat", bd=0, width=10)
        self.log_box.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.log_box.pack(fill="both", expand=True)
        for name, col in (("step", CYAN), ("hex", AMBER), ("ok", GREEN), ("bad", RED), ("dim", MUTED)):
            self.log_box.tag_configure(name, foreground=col)
        self.log_box.tag_configure("ok", font=self.fonts["mono_b"])
        self.log_box.tag_configure("bad", font=self.fonts["mono_b"])

    def log(self, msg):
        for line in str(msg).split("\n"):
            m = re.match(r"^(\s*\[\d+\])(.*)$", line)
            if m:
                self.log_box.insert("end", m.group(1), "step")
                line = m.group(2)
            body = "bad" if re.search(r"NOT MATCH|FAILED|MODIFIED|corrupt", line, re.I) else \
                   "ok" if re.search(r"MATCH|AUTHENTIC|: OK", line) else None
            if body:
                self.log_box.insert("end", line, body)
            else:
                pos = 0
                for h in re.finditer(r"[0-9a-f]{16,}(\.\.\.)?", line):
                    self.log_box.insert("end", line[pos:h.start()])
                    self.log_box.insert("end", h.group(0), "hex")
                    pos = h.end()
                self.log_box.insert("end", line[pos:])
            self.log_box.insert("end", "\n")
        self.log_box.see("end")
        self.update_idletasks()

    # ---------------------------------------------------------- footer
    def _build_footer(self):
        f = tk.Frame(self, bg=PANEL2)
        f.pack(fill="x", side="bottom")
        self.foot = tk.Label(f, text="  ● READY", bg=PANEL2, fg=GREEN, font=self.fonts["mono_s"], anchor="w")
        self.foot.pack(side="left", pady=4)
        tk.Label(f, text="AES-256-CBC · RSA-2048 OAEP · SHA-256 · DES-CBC   ", bg=PANEL2, fg=MUTED,
                 font=self.fonts["mono_s"]).pack(side="right")

    def _foot(self, text, col=GREEN):
        self.foot.config(text="  ● " + text, fg=col)

    # ---------------------------------------------------------- animation
    def _animate(self):
        self.scan.delete("all")
        w = self._scan_w
        self._scan_x = (self._scan_x + 14) % (w + 200)
        self.scan.create_rectangle(self._scan_x - 200, 0, self._scan_x, 3, fill=CYAN, outline="")
        self._blink = not self._blink
        if getattr(self, "v_state", "idle") == "idle":
            self.v_icon.config(fg=MUTED if self._blink else BORDER)
        self.after(40, self._animate)

    # ---------------------------------------------------------- helpers
    def _browse(self, var, types):
        p = filedialog.askopenfilename(filetypes=types + [("All files", "*.*")])
        if p:
            var.set(p)

    def _fail(self, ex):
        self.set_verdict("ERROR", str(ex), "bad")
        self._foot("ERROR", RED)
        self.log(f"[!] ERROR: {ex}")
        messagebox.showerror("Error", str(ex))

    # ---------------------------------------------------------- actions
    def gen_keys(self):
        try:
            priv, pub = ce.generate_rsa_keypair("keys", self.pwd_var.get())
            self.priv_var.set(priv)
            self.pub_var.set(pub)
            self.log(f"RSA-2048 key pair generated:\n  {pub}\n  {priv}")
            self.set_verdict("KEYS GENERATED", "RSA-2048 key pair saved in the 'keys' folder.", "info")
            self._foot("KEYS READY", CYAN)
            messagebox.showinfo("Keys", "RSA key pair generated in the 'keys' folder.")
        except Exception as ex:
            self._fail(ex)

    def encrypt(self):
        self.log_box.delete("1.0", "end")
        try:
            if not self.file_var.get():
                raise ValueError("Please choose a file first.")
            self.set_verdict("ENCRYPTING…", os.path.basename(self.file_var.get()), "info")
            out, tr = ce.protect_file(self.file_var.get(), self.pub_var.get(), log=self.log)
            self.pkg_var.set(out)
            self.set_verdict("FILE ENCRYPTED & PROTECTED",
                             f"{os.path.basename(out)}   |   {tr['file_size']} B → {tr['package_size']} B   |   {tr['seconds']*1000:.1f} ms",
                             "info")
            self._foot("ENCRYPTED", CYAN)
        except Exception as ex:
            self._fail(ex)

    def _verify(self, package, attacked=False):
        path, res = ce.recover_file(package, self.priv_var.get(), self.pwd_var.get(), "output", log=self.log)
        if res["authentic"]:
            self.set_verdict("AUTHENTIC — INTEGRITY MAINTAINED",
                             "SHA-256 hashes MATCH. File is exactly as it was when protected.", "ok")
            self._foot("VERIFIED", GREEN)
            self.log(f"\nRecovered file saved to: {path}")
        else:
            why = res.get("reason") or "SHA-256 hashes DO NOT match — file modified or corrupted."
            self.set_verdict("⚠ TAMPERING DETECTED — NOT AUTHENTIC", why, "bad")
            self._foot("INTEGRITY VIOLATION", RED)

    def decrypt(self):
        self.log_box.delete("1.0", "end")
        try:
            if not self.pkg_var.get():
                raise ValueError("Please choose a .sfp package first.")
            self.set_verdict("DECRYPTING…", os.path.basename(self.pkg_var.get()), "info")
            self._verify(self.pkg_var.get())
        except Exception as ex:
            self._fail(ex)

    def tamper(self):
        self.log_box.delete("1.0", "end")
        try:
            if not self.pkg_var.get():
                raise ValueError("Please choose a .sfp package first.")
            bad = ce.tamper_package(self.pkg_var.get(), self.pkg_var.get().replace(".sfp", "_TAMPERED.sfp"))
            self.log(f"[!] Attacker modified 1 byte -> {bad}\n")
            self._verify(bad, attacked=True)
        except Exception as ex:
            self._fail(ex)


if __name__ == "__main__":
    App().mainloop()

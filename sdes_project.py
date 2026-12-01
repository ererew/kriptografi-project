"""
Project Akhir Praktikum Kriptografi
Implementasi Simplified DES (S-DES) dengan GUI Tkinter.

Catatan:
- Algoritma S-DES diimplementasikan sendiri.
- Tidak menggunakan library kriptografi.
- Format plaintext/ciphertext: biner 8-bit.
- Format kunci: biner 10-bit.
"""

import tkinter as tk
from tkinter import ttk, messagebox


# =========================
# TABEL STANDAR S-DES
# =========================

P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
P8 = [6, 3, 7, 4, 8, 5, 10, 9]
IP = [2, 6, 3, 1, 4, 8, 5, 7]
IP_INV = [4, 1, 3, 5, 7, 2, 8, 6]
EP = [4, 1, 2, 3, 2, 3, 4, 1]
P4 = [2, 4, 3, 1]

S0 = [
    [1, 0, 3, 2],
    [3, 2, 1, 0],
    [0, 2, 1, 3],
    [3, 1, 3, 2],
]

S1 = [
    [0, 1, 2, 3],
    [2, 0, 1, 3],
    [3, 0, 1, 0],
    [2, 1, 0, 3],
]


# =========================
# FUNGSI DASAR
# =========================

def permute(bits, table):
    """Mengubah urutan bit berdasarkan tabel permutasi."""
    return ''.join(bits[i - 1] for i in table)


def left_shift(bits, amount):
    """Melakukan circular left shift."""
    amount %= len(bits)
    return bits[amount:] + bits[:amount]


def xor_bits(a, b):
    """Operasi XOR untuk dua string biner."""
    return ''.join(str(int(x) ^ int(y)) for x, y in zip(a, b))


def sbox_lookup(bits, box):
    """Mengambil keluaran S-Box berdasarkan baris dan kolom."""
    row_bits = bits[0] + bits[3]
    col_bits = bits[1] + bits[2]
    row = int(row_bits, 2)
    col = int(col_bits, 2)
    value = box[row][col]
    return format(value, '02b'), row, col, value


# =========================
# PEMBANGKITAN SUBKEY
# =========================

def generate_keys(key):
    trace = []
    trace.append("=== PEMBANGKITAN SUBKEY ===")
    trace.append(f"Kunci awal             : {key}")

    p10 = permute(key, P10)
    trace.append(f"P10 {P10} : {p10}")

    left, right = p10[:5], p10[5:]
    trace.append(f"Pembagian kiri         : {left}")
    trace.append(f"Pembagian kanan        : {right}")

    left1 = left_shift(left, 1)
    right1 = left_shift(right, 1)
    trace.append(f"LS-1 kiri              : {left1}")
    trace.append(f"LS-1 kanan             : {right1}")

    k1 = permute(left1 + right1, P8)
    trace.append(f"K1 setelah P8 {P8} : {k1}")

    left2 = left_shift(left1, 2)
    right2 = left_shift(right1, 2)
    trace.append(f"LS-2 kiri              : {left2}")
    trace.append(f"LS-2 kanan             : {right2}")

    k2 = permute(left2 + right2, P8)
    trace.append(f"K2 setelah P8 {P8} : {k2}")
    trace.append("")

    return k1, k2, trace


# =========================
# FUNGSI F (FK)
# =========================

def fk(bits, subkey, round_name, trace):
    left, right = bits[:4], bits[4:]

    trace.append(f"--- {round_name} ---")
    trace.append(f"Input                  : {bits}")
    trace.append(f"L                      : {left}")
    trace.append(f"R                      : {right}")

    expanded = permute(right, EP)
    trace.append(f"Expansion/Permutation  : {expanded}")

    mixed = xor_bits(expanded, subkey)
    trace.append(f"XOR dengan subkey {subkey}: {mixed}")

    left_sbox, right_sbox = mixed[:4], mixed[4:]

    out0, row0, col0, val0 = sbox_lookup(left_sbox, S0)
    out1, row1, col1, val1 = sbox_lookup(right_sbox, S1)

    trace.append(
        f"S0 input {left_sbox}: baris {row0}, kolom {col0}, "
        f"nilai {val0} -> {out0}"
    )
    trace.append(
        f"S1 input {right_sbox}: baris {row1}, kolom {col1}, "
        f"nilai {val1} -> {out1}"
    )

    sbox_output = out0 + out1
    trace.append(f"Gabungan keluaran S-Box: {sbox_output}")

    p4 = permute(sbox_output, P4)
    trace.append(f"P4 {P4}               : {p4}")

    new_left = xor_bits(left, p4)
    result = new_left + right

    trace.append(f"L XOR P4               : {new_left}")
    trace.append(f"Output {round_name}         : {result}")
    trace.append("")

    return result


# =========================
# ENKRIPSI DAN DEKRIPSI
# =========================

def encrypt(plaintext, key):
    k1, k2, trace = generate_keys(key)

    trace.append("=== PROSES ENKRIPSI ===")
    trace.append(f"Plaintext              : {plaintext}")

    current = permute(plaintext, IP)
    trace.append(f"Initial Permutation IP : {current}")
    trace.append("")

    current = fk(current, k1, "ROUND 1 (K1)", trace)

    current = current[4:] + current[:4]
    trace.append(f"SW (pertukaran blok)   : {current}")
    trace.append("")

    current = fk(current, k2, "ROUND 2 (K2)", trace)

    ciphertext = permute(current, IP_INV)
    trace.append(f"Inverse IP             : {ciphertext}")
    trace.append(f"CIPHERTEXT             : {ciphertext}")

    return ciphertext, '\n'.join(trace)


def decrypt(ciphertext, key):
    k1, k2, trace = generate_keys(key)

    trace.append("=== PROSES DEKRIPSI ===")
    trace.append(f"Ciphertext             : {ciphertext}")

    current = permute(ciphertext, IP)
    trace.append(f"Initial Permutation IP : {current}")
    trace.append("")

    # Dekripsi menggunakan urutan subkey terbalik: K2 lalu K1.
    current = fk(current, k2, "ROUND 1 (K2)", trace)

    current = current[4:] + current[:4]
    trace.append(f"SW (pertukaran blok)   : {current}")
    trace.append("")

    current = fk(current, k1, "ROUND 2 (K1)", trace)

    plaintext = permute(current, IP_INV)
    trace.append(f"Inverse IP             : {plaintext}")
    trace.append(f"PLAINTEXT              : {plaintext}")

    return plaintext, '\n'.join(trace)


# =========================
# VALIDASI INPUT
# =========================

def validate_binary(value, length, label):
    value = value.strip()
    if len(value) != length or any(bit not in '01' for bit in value):
        raise ValueError(
            f"{label} harus berupa tepat {length} bit (hanya 0 dan 1)."
        )
    return value


# =========================
# GUI
# =========================

class SDESApp:
    def __init__(self, root):
        self.root = root
        self.root.title("S-DES Cryptography - Project Akhir")
        self.root.geometry("1000x760")
        self.root.minsize(820, 620)
        self.root.configure(bg="#eef2f7")

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("TButton", font=("Segoe UI", 10, "bold"), padding=8)
        style.configure("TLabel", background="#eef2f7", font=("Segoe UI", 10))
        style.configure("Title.TLabel", font=("Segoe UI", 19, "bold"))
        style.configure("Subtitle.TLabel", font=("Segoe UI", 10))

        self.build_ui()

    def build_ui(self):
        main = ttk.Frame(self.root, padding=18)
        main.pack(fill="both", expand=True)

        ttk.Label(
            main, text="SIMPLIFIED DATA ENCRYPTION STANDARD",
            style="Title.TLabel"
        ).pack(anchor="w")

        ttk.Label(
            main,
            text="Implementasi S-DES: Enkripsi, Dekripsi, dan Step-by-Step Trace",
            style="Subtitle.TLabel"
        ).pack(anchor="w", pady=(3, 15))

        input_frame = ttk.LabelFrame(main, text="Input Data", padding=12)
        input_frame.pack(fill="x", pady=(0, 12))
        input_frame.columnconfigure(1, weight=1)

        ttk.Label(input_frame, text="Plaintext (8-bit):").grid(
            row=0, column=0, sticky="w", padx=5, pady=6
        )
        self.plain_entry = ttk.Entry(input_frame, font=("Consolas", 12))
        self.plain_entry.grid(row=0, column=1, sticky="ew", padx=5, pady=6)
        self.plain_entry.insert(0, "11010111")

        ttk.Label(input_frame, text="Ciphertext (8-bit):").grid(
            row=1, column=0, sticky="w", padx=5, pady=6
        )
        self.cipher_entry = ttk.Entry(input_frame, font=("Consolas", 12))
        self.cipher_entry.grid(row=1, column=1, sticky="ew", padx=5, pady=6)

        ttk.Label(input_frame, text="Kunci (10-bit):").grid(
            row=2, column=0, sticky="w", padx=5, pady=6
        )
        self.key_entry = ttk.Entry(input_frame, font=("Consolas", 12))
        self.key_entry.grid(row=2, column=1, sticky="ew", padx=5, pady=6)
        self.key_entry.insert(0, "1010000010")

        button_frame = ttk.Frame(main)
        button_frame.pack(fill="x", pady=(0, 12))

        ttk.Button(
            button_frame, text="Enkripsi",
            command=self.run_encrypt
        ).pack(side="left", padx=(0, 8))

        ttk.Button(
            button_frame, text="Dekripsi",
            command=self.run_decrypt
        ).pack(side="left", padx=8)

        ttk.Button(
            button_frame, text="Uji Test Vector",
            command=self.run_test_vector
        ).pack(side="left", padx=8)

        ttk.Button(
            button_frame, text="Bersihkan Trace",
            command=self.clear_trace
        ).pack(side="left", padx=8)

        result_frame = ttk.LabelFrame(main, text="Hasil", padding=12)
        result_frame.pack(fill="x", pady=(0, 12))
        result_frame.columnconfigure(1, weight=1)

        ttk.Label(result_frame, text="Output:").grid(
            row=0, column=0, sticky="w", padx=5, pady=5
        )
        self.result_var = tk.StringVar(value="-")
        ttk.Label(
            result_frame, textvariable=self.result_var,
            font=("Consolas", 16, "bold")
        ).grid(row=0, column=1, sticky="w", padx=5, pady=5)

        ttk.Label(result_frame, text="Status:").grid(
            row=1, column=0, sticky="w", padx=5, pady=5
        )
        self.status_var = tk.StringVar(value="Menunggu input.")
        ttk.Label(
            result_frame, textvariable=self.status_var
        ).grid(row=1, column=1, sticky="w", padx=5, pady=5)

        trace_frame = ttk.LabelFrame(
            main, text="Step-by-Step Trace Perhitungan", padding=10
        )
        trace_frame.pack(fill="both", expand=True)

        self.trace_text = tk.Text(
            trace_frame, wrap="none", font=("Consolas", 9),
            bg="#111827", fg="#e5e7eb",
            insertbackground="white", padx=10, pady=10
        )

        y_scroll = ttk.Scrollbar(
            trace_frame, orient="vertical", command=self.trace_text.yview
        )
        x_scroll = ttk.Scrollbar(
            trace_frame, orient="horizontal", command=self.trace_text.xview
        )
        self.trace_text.configure(
            yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set
        )

        self.trace_text.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        trace_frame.rowconfigure(0, weight=1)
        trace_frame.columnconfigure(0, weight=1)

        footer = ttk.Label(
            main,
            text="S-DES dibuat dari implementasi fungsi dasar Python tanpa library kriptografi instan.",
            style="Subtitle.TLabel"
        )
        footer.pack(anchor="w", pady=(10, 0))

    def get_key(self):
        return validate_binary(self.key_entry.get(), 10, "Kunci")

    def show_trace(self, trace):
        self.trace_text.delete("1.0", tk.END)
        self.trace_text.insert(tk.END, trace)
        self.trace_text.see("1.0")

    def run_encrypt(self):
        try:
            plaintext = validate_binary(
                self.plain_entry.get(), 8, "Plaintext"
            )
            key = self.get_key()
            ciphertext, trace = encrypt(plaintext, key)

            self.cipher_entry.delete(0, tk.END)
            self.cipher_entry.insert(0, ciphertext)
            self.result_var.set(ciphertext)
            self.status_var.set("Enkripsi berhasil.")
            self.show_trace(trace)
        except ValueError as error:
            messagebox.showerror("Input tidak valid", str(error))

    def run_decrypt(self):
        try:
            ciphertext = validate_binary(
                self.cipher_entry.get(), 8, "Ciphertext"
            )
            key = self.get_key()
            plaintext, trace = decrypt(ciphertext, key)

            self.plain_entry.delete(0, tk.END)
            self.plain_entry.insert(0, plaintext)
            self.result_var.set(plaintext)
            self.status_var.set("Dekripsi berhasil.")
            self.show_trace(trace)
        except ValueError as error:
            messagebox.showerror("Input tidak valid", str(error))

    def run_test_vector(self):
        plaintext = "11010111"
        key = "1010000010"
        expected = "10101000"

        self.plain_entry.delete(0, tk.END)
        self.plain_entry.insert(0, plaintext)
        self.key_entry.delete(0, tk.END)
        self.key_entry.insert(0, key)

        ciphertext, trace = encrypt(plaintext, key)
        self.cipher_entry.delete(0, tk.END)
        self.cipher_entry.insert(0, ciphertext)

        if ciphertext == expected:
            self.result_var.set(ciphertext)
            self.status_var.set(
                "LULUS: hasil sesuai test vector yang digunakan."
            )
            trace += (
                "\n\n=== VERIFIKASI TEST VECTOR ===\n"
                f"Plaintext acuan : {plaintext}\n"
                f"Kunci acuan     : {key}\n"
                f"Ciphertext acuan: {expected}\n"
                f"Hasil program   : {ciphertext}\n"
                "Status          : LULUS\n"
            )
        else:
            self.result_var.set(ciphertext)
            self.status_var.set("GAGAL: hasil tidak sesuai test vector.")
            trace += "\n\nStatus: GAGAL\n"

        self.show_trace(trace)

    def clear_trace(self):
        self.trace_text.delete("1.0", tk.END)
        self.result_var.set("-")
        self.status_var.set("Trace dibersihkan.")


def main():
    root = tk.Tk()
    SDESApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

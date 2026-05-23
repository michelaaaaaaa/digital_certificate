from flask import Flask, request, render_template, send_file, redirect, url_for, flash, jsonify
from pathlib import Path
import hashlib
import json
import secrets
import datetime
import os
from math import gcd

app = Flask(__name__)
app.secret_key = "ganti-secret-key-ini"

BASE_DIR = Path(__file__).parent
UPLOAD_DIR = BASE_DIR / "uploads"
SIGNATURE_DIR = BASE_DIR / "signatures"
KEY_FILE = BASE_DIR / "keys.json"

UPLOAD_DIR.mkdir(exist_ok=True)
SIGNATURE_DIR.mkdir(exist_ok=True)


def egcd(a, b):
    if a == 0:
        return b, 0, 1
    g, y, x = egcd(b % a, a)
    return g, x - (b // a) * y, y


def mod_inverse(a, m):
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("Inverse modulo tidak ditemukan")
    return x % m


def is_prime(n):
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    i = 3
    while i * i <= n:
        if n % i == 0:
            return False
        i += 2
    return True


def generate_prime(min_value=10000, max_value=50000):
    while True:
        number = secrets.randbelow(max_value - min_value) + min_value
        if number % 2 == 0:
            number += 1
        if is_prime(number):
            return number


def generate_keys():
    """
    Membuat pasangan kunci RSA.
    Untuk tugas kuliah/demonstrasi, ukuran prima dibuat sedang agar cepat.
    Untuk keamanan asli, gunakan library kriptografi profesional.
    """
    p = generate_prime()
    q = generate_prime()
    while q == p:
        q = generate_prime()

    n = p * q
    phi = (p - 1) * (q - 1)

    e = 65537
    if gcd(e, phi) != 1:
        e = 17
        while gcd(e, phi) != 1:
            e += 2

    d = mod_inverse(e, phi)

    data = {
        "public_key": {"e": e, "n": n},
        "private_key": {"d": d, "n": n},
        "p": p,
        "q": q,
        "phi": phi,
        "created_at": datetime.datetime.now().isoformat(timespec="seconds")
    }

    KEY_FILE.write_text(json.dumps(data, indent=4), encoding="utf-8")
    return data


def load_keys():
    if KEY_FILE.exists():
        return json.loads(KEY_FILE.read_text(encoding="utf-8"))
    return generate_keys()


def sha256_file(file_path):
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest(), int(h.hexdigest(), 16)


def create_signature(file_path):
    keys = load_keys()
    d = keys["private_key"]["d"]
    n = keys["private_key"]["n"]

    hash_hex, hash_int = sha256_file(file_path)
    hash_mod_n = hash_int % n

    # Signing: S = h^d mod n
    signature = pow(hash_mod_n, d, n)

    signature_data = {
        "document_name": Path(file_path).name,
        "algorithm": "RSA + SHA-256",
        "hash_sha256": hash_hex,
        "hash_mod_n": hash_mod_n,
        "signature": signature,
        "public_key": keys["public_key"],
        "signed_at": datetime.datetime.now().isoformat(timespec="seconds")
    }

    signature_filename = Path(file_path).stem + "_signature.json"
    signature_path = SIGNATURE_DIR / signature_filename
    signature_path.write_text(json.dumps(signature_data, indent=4), encoding="utf-8")

    return signature_data, signature_path


def verify_signature(file_path, signature_path):
    keys = load_keys()

    signature_path = Path(signature_path)
    signature_data = json.loads(signature_path.read_text(encoding="utf-8"))
    signature = int(signature_data["signature"])

    e = int(signature_data.get("public_key", keys["public_key"])["e"])
    n = int(signature_data.get("public_key", keys["public_key"])["n"])

    hash_hex, hash_int = sha256_file(file_path)
    hash_mod_n = hash_int % n

    # Verification: h' = S^e mod n
    verified_hash = pow(signature, e, n)

    valid = hash_mod_n == verified_hash
    verification_status = "VALID" if valid else "TIDAK VALID"
    verified_at = datetime.datetime.now().isoformat(timespec="seconds")

    signature_data["verification_status"] = verification_status
    signature_data["verified_at"] = verified_at
    signature_data["verified_document_name"] = Path(file_path).name
    signature_data["verified_hash_sha256"] = hash_hex
    signature_data["verified_hash_mod_n"] = hash_mod_n
    signature_data["signature_hash_mod_n"] = verified_hash

    signature_path.write_text(json.dumps(signature_data, indent=4), encoding="utf-8")

    result = {
        "valid": valid,
        "document_name": Path(file_path).name,
        "signature_file": signature_path.name,
        "algorithm": signature_data.get("algorithm", "RSA + SHA-256"),
        "current_hash_sha256": hash_hex,
        "current_hash_mod_n": hash_mod_n,
        "signature_hash_mod_n": verified_hash,
        "signed_hash_sha256": signature_data.get("hash_sha256", "-"),
        "signed_at": signature_data.get("signed_at", "-"),
        "verified_at": verified_at
    }

    return result


@app.route("/")
def index():
    return redirect(url_for("sign_page"))


@app.route("/sign", methods=["GET", "POST"])
def sign_page():
    if request.method == "POST":
        document = request.files.get("document")

        if not document or document.filename == "":
            flash("Pilih dokumen terlebih dahulu.", "error")
            return redirect(url_for("sign_page"))

        filename = document.filename
        file_path = UPLOAD_DIR / filename
        document.save(file_path)

        signature_data, signature_path = create_signature(file_path)

        return render_template(
            "sign.html",
            signature_data=signature_data,
            signature_file=signature_path.name,
            download_url=url_for("download_signature", filename=signature_path.name)
        )

    return render_template("sign.html")


@app.route("/verify", methods=["GET", "POST"])
def verify_page():
    if request.method == "POST":
        document = request.files.get("document")
        signature = request.files.get("signature")

        if not document or document.filename == "":
            flash("Pilih dokumen yang akan diverifikasi.", "error")
            return redirect(url_for("verify_page"))

        if not signature or signature.filename == "":
            flash("Pilih file signature JSON.", "error")
            return redirect(url_for("verify_page"))

        document_path = UPLOAD_DIR / document.filename
        signature_path = SIGNATURE_DIR / signature.filename

        document.save(document_path)
        signature.save(signature_path)

        result = verify_signature(document_path, signature_path)

        return render_template("verify.html", result=result)

    return render_template("verify.html")


@app.route("/dashboard")
def dashboard():
    keys = load_keys()
    signatures = []

    for path in SIGNATURE_DIR.glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            signatures.append({
                "file": path.name,
                "document_name": data.get("document_name", "-"),
                "algorithm": data.get("algorithm", "-"),
                "signed_at": data.get("signed_at", "-"),
                "verification_status": data.get("verification_status", "Belum Diverifikasi"),
                "verified_at": data.get("verified_at", "-"),
                "download_url": url_for("download_signature", filename=path.name)
            })
        except Exception:
            pass

    signatures = sorted(signatures, key=lambda x: x["signed_at"], reverse=True)

    return render_template("dashboard.html", keys=keys, signatures=signatures)

@app.route("/download/signature/<filename>")
def download_signature(filename):
    path = SIGNATURE_DIR / filename
    if not path.exists():
        return "File signature tidak ditemukan", 404
    return send_file(path, as_attachment=True)


@app.route("/api/public-key")
def api_public_key():
    keys = load_keys()
    return jsonify(keys["public_key"])


@app.route("/reset-keys")
def reset_keys():
    generate_keys()
    flash("Kunci RSA baru berhasil dibuat.", "success")
    return redirect(url_for("dashboard"))


if __name__ == '__main__':
    app.run(debug=True)
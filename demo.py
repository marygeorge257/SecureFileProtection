"""End-to-end demo + benchmark. Run:  python demo.py
Shows: key generation, encryption, decryption, file recovery, integrity
verification, and a tampering test for TXT / DOCX / PPTX.
Also writes results.json (used for the results slides)."""
import json
import os
import hashlib
import crypto_engine as ce
from make_samples import make_samples


def line(t): print("\n" + "=" * 70 + f"\n{t}\n" + "=" * 70)


def main():
    line("STEP -1 - DES self-test (official test vector)")
    ok = ce.des_self_test()
    print("DES (3DES with K1=K2=K3) matches the official vector:", ok)
    assert ok, "DES self-test failed"

    line("STEP 0 - RSA key generation (2048 bit)")
    priv, pub = ce.generate_rsa_keypair("keys", password="")
    print("keys saved:", priv, pub)

    results = {"files": [], "bench": []}
    for f in make_samples():
        line(f"FILE: {f}")
        pkg, tr = ce.protect_file(f, pub)
        print("\n--- decryption & verification ---")
        rec, res = ce.recover_file(pkg, priv)
        same = hashlib.sha256(open(f, "rb").read()).digest() == \
               hashlib.sha256(open(rec, "rb").read()).digest()
        print("Recovered file identical to original:", same)

        print("\n--- tamper test ---")
        bad = ce.tamper_package(pkg, pkg.replace(".sfp", "_TAMPERED.sfp"))
        _, bres = ce.recover_file(bad, priv)
        results["files"].append({
            "name": os.path.basename(f), "size": tr["file_size"],
            "sha256": tr["sha256"], "des": tr["des_result"],
            "aes": tr["aes_result"], "rsa": tr["rsa_result"],
            "package_size": tr["package_size"],
            "identical": same, "authentic": res["authentic"],
            "tamper_detected": not bres["authentic"],
            "tamper_hash": bres.get("recovered_hash"),
        })

    line("BENCHMARK (time vs file size)")
    os.makedirs("output/bench", exist_ok=True)
    for kb in (1, 100, 1024, 5120, 10240):
        path = f"output/bench/test_{kb}KB.txt"
        with open(path, "wb") as fh:
            fh.write(os.urandom(kb * 1024))
        pk, tr = ce.protect_file(path, pub, log=lambda *_: None)
        _, rs = ce.recover_file(pk, priv, output_dir="output/bench", log=lambda *_: None)
        row = {"kb": kb, "enc_ms": round(tr["seconds"] * 1000, 1),
               "dec_ms": round(rs["seconds"] * 1000, 1),
               "package_kb": round(tr["package_size"] / 1024, 1),
               "ok": rs["authentic"]}
        results["bench"].append(row)
        print(row)

    with open("results.json", "w") as fh:
        json.dump(results, fh, indent=2)
    line("ALL TESTS PASSED" if all(r["identical"] and r["authentic"] and
          r["tamper_detected"] for r in results["files"]) else "SOMETHING FAILED")


if __name__ == "__main__":
    main()

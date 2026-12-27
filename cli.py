"""Command-line interface for the Secure File Protection prototype.

  python cli.py keygen   [--password PWD]
  python cli.py encrypt  FILE [--pub keys/public_key.pem]
  python cli.py decrypt  PACKAGE.sfp [--priv keys/private_key.pem] [--password PWD]
  python cli.py tamper   PACKAGE.sfp          (simulate an attacker, then decrypt it)
"""
import argparse
import os
import sys

import crypto_engine as ce


def main():
    p = argparse.ArgumentParser(description="Secure File Protection")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="generate RSA-2048 key pair")
    k.add_argument("--password", default="")
    k.add_argument("--dir", default="keys")

    e = sub.add_parser("encrypt", help="encrypt a .txt/.docx/.pptx file")
    e.add_argument("file")
    e.add_argument("--pub", default="keys/public_key.pem")
    e.add_argument("--out")

    d = sub.add_parser("decrypt", help="decrypt + verify a .sfp package")
    d.add_argument("package")
    d.add_argument("--priv", default="keys/private_key.pem")
    d.add_argument("--password", default="")
    d.add_argument("--outdir", default="output")

    t = sub.add_parser("tamper", help="modify a package then try to decrypt it")
    t.add_argument("package")
    t.add_argument("--priv", default="keys/private_key.pem")
    t.add_argument("--password", default="")

    a = p.parse_args()
    try:
        if a.cmd == "keygen":
            priv, pub = ce.generate_rsa_keypair(a.dir, a.password)
            print("Private key:", priv, "\nPublic key :", pub)
        elif a.cmd == "encrypt":
            out, _ = ce.protect_file(a.file, a.pub, a.out)
            print("\nDONE ->", out)
        elif a.cmd == "decrypt":
            path, res = ce.recover_file(a.package, a.priv, a.password, a.outdir)
            print("\nRESULT:", "AUTHENTIC - integrity maintained" if res["authentic"]
                  else "NOT AUTHENTIC - file modified / corrupted")
            sys.exit(0 if res["authentic"] else 2)
        elif a.cmd == "tamper":
            bad = ce.tamper_package(a.package, a.package.replace(".sfp", "_TAMPERED.sfp"))
            print("Tampered copy created:", bad, "\n")
            _, res = ce.recover_file(bad, a.priv, a.password, "output")
            print("\nRESULT:", "AUTHENTIC" if res["authentic"]
                  else "NOT AUTHENTIC - tampering detected")
    except Exception as ex:      # friendly errors for the demo
        print("ERROR:", ex)
        sys.exit(1)


if __name__ == "__main__":
    main()

# Secure File Protection  (SHA-256 / DES / AES / RSA)
Principles of Cryptology - Group Project

## Install (once)
    pip install -r requirements.txt
(Python 3.9+; Tkinter comes with the normal Windows/macOS Python installer.)

## Quick demo (everything automatic)
    python demo.py
Creates sample TXT/DOCX/PPTX files, encrypts, decrypts, verifies, simulates an
attacker, and prints a benchmark.  Expect "ALL TESTS PASSED" at the end.

## Graphical interface
    python gui_app.py
1. Click "Generate new RSA-2048 key pair".
2. Tab "Encrypt & protect" -> choose a file -> ENCRYPT FILE.
3. Tab "Decrypt & verify" -> DECRYPT & VERIFY  (green = authentic).
4. "Simulate attacker" modifies the package; verdict turns red.

## Command line
    python make_samples.py      (only if sample_files/ is missing)
    python cli.py keygen
    python cli.py encrypt sample_files/sample.docx
    python cli.py decrypt output/sample.docx.sfp
    python cli.py tamper  output/sample.docx.sfp

## Files
| File | Purpose |
|---|---|
| crypto_engine.py | all cryptography (SHA-256, DES, AES, RSA, package format) |
| gui_app.py | Tkinter UI (optional deliverable) |
| cli.py | command-line interface |
| demo.py | automatic demo + benchmark (writes results.json) |
| make_samples.py | creates sample TXT/DOCX/PPTX |

## Design
Confidentiality : file --AES-256-CBC--> ciphertext ; AES key --RSA-OAEP--> protected key
Integrity       : file -> SHA-256 -> DES-CBC -> AES-256-CBC -> RSA-OAEP -> protected integrity info
The DES key and the integrity-AES key are also RSA-protected inside the package.
The RSA private key can be protected with a password (GUI field "KEY PASSWORD" / `--password`).
Output is one JSON file (.sfp) with Base64 fields.

## Known limitations (discuss in the presentation)
* DES has a 56-bit key and is obsolete - used only because the project requires it.
* Encrypting a hash with the *public* RSA key does not prove who created the file
  (anyone can do it). A real authenticity proof needs an RSA digital signature.
* AES-CBC alone gives no integrity; AES-GCM would. Here the SHA-256 chain provides it.

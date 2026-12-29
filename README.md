# custom-sp-cipher
Educational 16-round SP-network cipher CLI in Python with PBKDF2 key derivation and Shannon entropy analysis.

# 16-Round Custom SP-Network Cipher (CLI)

> **Disclaimer:** This is an educational / R&D cryptography project created to explore Substitution-Permutation Network (SPN) mechanics, key derivation (KDF), bit-level diffusion, and Shannon entropy analysis in Python. **Do not use custom ciphers in production environments.**

## Features
- **Key Derivation (`PBKDF2-HMAC-SHA256`):** 200,000 iterations with a 16-byte cryptographically secure random salt (`secrets`).
- **Dynamic S-Box:** Deterministic 256-byte substitution and inverse tables generated via Fisher-Yates shuffle.
- **Bitwise Rotation & Avalanche Effect:** 8-bit circular shifts (`rotl8` / `rotr8`) combined with bidirectional byte chaining across 16 rounds.
- **Shannon Entropy Analysis:** Measures data randomness (bits/byte) before and after encryption.
- **Deniable / Decoy Output:** Decryption with an incorrect password produces non-meaningful noise without leaking key validity.
- **Zero External Dependencies:** Built using only Python standard library (`secrets`, `hashlib`, `math`, `argparse`).

## Usage

Run the interactive demo with default text:
```bash
python3 cipher.py --demo
python3 cipher.py --demo --text "Secret DevSecOps payload 2026"

# Caesar Cipher Tool

A command-line tool that encrypts and decrypts text using the classic Caesar cipher — shift every letter forward by a fixed number of positions to encrypt, shift it back to decrypt, and verify the round trip actually works.

Built as **Project 2** of the DecodeLabs Cybersecurity Internship (2026 Batch) Industrial Training Kit.

**Author:** Adewumi Dolapo Sunday
**Signature:** DolapotheEthicalHacker

---

## Table of Contents

- [What It Does](#what-it-does)
- [How the Caesar Cipher Works](#how-the-caesar-cipher-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Example Run](#example-run)
- [Design Notes](#design-notes)
- [Roadmap / Ideas for v2](#roadmap--ideas-for-v2)
- [Disclaimer](#disclaimer)
- [License](#license)

---

## What It Does

The tool takes a piece of text and a shift key from the user, then:

1. **Encrypts** the text by shifting every letter forward by the shift key
2. **Decrypts** that encrypted text back using the same shift key in reverse
3. **Verifies** the decrypted text matches the original, so you can confirm the encryption/decryption logic is correct rather than just trusting it visually

All three results — original, encrypted, and decrypted — are printed side by side.

## How the Caesar Cipher Works

A Caesar cipher shifts each letter of the alphabet by a fixed number of positions. For example, with a shift of `3`:

```
A -> D    B -> E    C -> F    ...    Z -> C (wraps around)
```

So `"HELLO"` with shift `3` becomes `"KHOOR"`.

This implementation:

- Preserves the **case** of each letter (uppercase stays uppercase, lowercase stays lowercase)
- Leaves **non-letters untouched** — spaces, numbers, punctuation, emojis, etc. pass through unchanged
- Wraps around the alphabet using modulo 26, so a shift of `27` behaves the same as a shift of `1`
- Accepts **negative shifts** — decryption is simply encryption run with the shift negated

## Requirements

- Python 3 (script uses the `#!/bin/python3` shebang)
- No third-party packages — pure Python standard library

## Installation

```bash
# Clone the repository
git clone https://github.com/DolapotheEthicalHacker/caesar-cipher.git
cd caesar-cipher

# Make the script executable (optional)
chmod +x caesar_cipher.py
```

## Usage

Run the script directly:

```bash
python3 caesar_cipher.py
```

or, if it's executable:

```bash
./caesar_cipher.py
```

You'll be prompted for:

1. **The text you want to encrypt** — any string, including spaces and punctuation
2. **A shift key** — any whole number (positive, negative, or larger than 26; the script validates this is a real integer and will keep asking until you give it one)

The script then prints the original text, the shift key used, the encrypted text, and the decrypted text — plus a pass/fail check confirming the decrypted text matches what you started with.

## Example Run

```
$ python3 caesar_cipher.py
=== DecodeLabs Caesar Cipher Tool ===

Enter the text you want to encrypt: Hello, World!
Enter shift key (a whole number, e.g. 3): 3

--- Results ---
Original text : Hello, World!
Shift key     : 3
Encrypted text: Khoor, Zruog!
Decrypted text: Hello, World!

[OK] Decryption matches the original text.
```

If you enter something that isn't a whole number for the shift key:

```
Enter shift key (a whole number, e.g. 3): abc
Please enter a valid whole number.

Enter shift key (a whole number, e.g. 3): 3
```

## Design Notes

- **Case-aware shifting**: uppercase letters are shifted relative to ASCII `65` (`'A'`), lowercase relative to ASCII `97` (`'a'`), so `'A'` and `'a'` both map correctly within their own case rather than bleeding into each other.
- **Decryption reuses encryption**: rather than writing a separate decrypt routine, `caesar_decrypt()` just calls `caesar_encrypt()` with the shift negated — one shifting function to maintain, less room for the two to drift out of sync.
- **Self-verifying output**: the script decrypts its own encrypted output and checks it against the original, so a bug in the shift math would show up as a visible `[FAIL]` rather than silently producing wrong output.

## Roadmap / Ideas for v2

- Optional `--encrypt-only` / `--decrypt-only` flags for scripting/piping instead of interactive prompts
- Support reading input text from a file
- A brute-force mode that tries all 26 shifts against a given ciphertext (classic Caesar-cipher-breaking exercise)
- Frequency analysis to auto-guess the most likely shift on unknown ciphertext

## Disclaimer

This is an educational tool demonstrating a classical (and cryptographically weak) cipher. The Caesar cipher is trivially breakable — it exists here to teach the mechanics of shift-based encryption, not to secure real data.

## License

This project is open for educational and personal use. Add your preferred license (e.g. MIT) here if you plan to distribute it publicly on GitHub.

---

*Built by Adewumi Dolapo Sunday — DolapotheEthicalHacker*

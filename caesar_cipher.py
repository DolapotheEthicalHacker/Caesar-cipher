#!/bin/python3
"""
DecodeLabs Cyber Security - Project 2
Basic Encryption & Decryption (Caesar Cipher)

Goal: Encrypt user text with a shift key, then decrypt it back,
      and display both outputs.
"""


def caesar_encrypt(text: str, shift: int) -> str:
    """Shift every letter forward by `shift` positions. Non-letters are left as-is."""
    result = []
    for char in text:
        if char.isupper():
            # 'A' = 65 in ASCII. Subtract 65 to get 0-25, shift, wrap with %26, add 65 back.
            shifted = (ord(char) - 65 + shift) % 26 + 65
            result.append(chr(shifted))
        elif char.islower():
            # 'a' = 97 in ASCII, same logic but with lowercase base.
            shifted = (ord(char) - 97 + shift) % 26 + 97
            result.append(chr(shifted))
        else:
            # spaces, numbers, punctuation, emojis etc. -> leave untouched
            result.append(char)
    return "".join(result)


def caesar_decrypt(text: str, shift: int) -> str:
    """Decryption is just encryption with the shift reversed."""
    return caesar_encrypt(text, -shift)


def main():
    print("=== DecodeLabs Caesar Cipher Tool ===\n")

    plaintext = input("Enter the text you want to encrypt: ")

    while True:
        shift_input = input("Enter shift key (a whole number, e.g. 3): ")
        try:
            shift = int(shift_input)
            break
        except ValueError:
            print("Please enter a valid whole number.\n")

    encrypted = caesar_encrypt(plaintext, shift)
    decrypted = caesar_decrypt(encrypted, shift)

    print("\n--- Results ---")
    print(f"Original text : {plaintext}")
    print(f"Shift key     : {shift}")
    print(f"Encrypted text: {encrypted}")
    print(f"Decrypted text: {decrypted}")

    if decrypted == plaintext:
        print("\n[OK] Decryption matches the original text.")
    else:
        print("\n[FAIL] Decryption did NOT match the original text.")


if __name__ == "__main__":
    main()

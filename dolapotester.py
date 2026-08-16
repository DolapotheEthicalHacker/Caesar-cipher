#!/usr/bin/env python3
"""
Password Strength Checker
DecodeLabs Cyber Security - Project 1

Evaluates password strength using length + character-variety checks.
Uses Pythonic idioms (any() with generator expressions) instead of
manual loops - faster and cleaner.
"""

import re
import getpass

# A tiny sample of extremely common/leaked passwords.
# In a real tool you'd load this from a much larger wordlist file
# (e.g. the "rockyou.txt" list that ships with Kali).
COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123",
    "password1", "111111", "letmein", "admin", "welcome"
}


def check_password_strength(password: str) -> dict:
    """
    Analyzes a password and returns a dict with the breakdown
    and a final verdict: Weak / Medium / Strong.
    """
    length = len(password)

    checks = {
        "length_ok": length >= 8,
        "long_bonus": length >= 12,          # extra credit for longer passwords
        "has_upper": any(c.isupper() for c in password),
        "has_lower": any(c.islower() for c in password),
        "has_digit": any(c.isdigit() for c in password),
        "has_symbol": bool(re.search(r"[^\w\s]", password)),  # anything not a letter/digit/underscore/space
        "not_common": password.lower() not in COMMON_PASSWORDS,
    }

    # Score: how many of the meaningful checks passed
    score = sum([
        checks["length_ok"],
        checks["long_bonus"],
        checks["has_upper"],
        checks["has_lower"],
        checks["has_digit"],
        checks["has_symbol"],
    ])

    # A common leaked password auto-fails regardless of score
    if not checks["not_common"]:
        verdict = "Weak"
    elif not checks["length_ok"]:
        verdict = "Weak"
    elif score <= 3:
        verdict = "Weak"
    elif score <= 5:
        verdict = "Medium"
    else:
        verdict = "Strong"

    return {"checks": checks, "score": score, "verdict": verdict}


def print_report(password: str) -> None:
    result = check_password_strength(password)
    checks = result["checks"]

    print("\n--- Password Analysis ---")
    print(f"Length:              {len(password)} characters")
    print(f"[{'x' if checks['length_ok'] else ' '}] At least 8 characters")
    print(f"[{'x' if checks['long_bonus'] else ' '}] 12+ characters (bonus)")
    print(f"[{'x' if checks['has_upper'] else ' '}] Contains uppercase letter")
    print(f"[{'x' if checks['has_lower'] else ' '}] Contains lowercase letter")
    print(f"[{'x' if checks['has_digit'] else ' '}] Contains a number")
    print(f"[{'x' if checks['has_symbol'] else ' '}] Contains a symbol")
    print(f"[{'x' if checks['not_common'] else ' '}] Not a common leaked password")
    print(f"\nScore: {result['score']}/6")
    print(f"Verdict: {result['verdict']}")
    print("--------------------------\n")


def main():
    print("=== DecodeLabs Password Strength Checker ===")
    # getpass hides the input as you type it (like a real login prompt)
    password = getpass.getpass("Enter a password to test: ")
    print_report(password)


if __name__ == "__main__":
    main()

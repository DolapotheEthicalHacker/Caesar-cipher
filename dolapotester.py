#!/usr/bin/env python3
"""
DolapoTester — Password Strength Checker (v2)
DecodeLabs Cybersecurity Internship (2026 Batch) — Industrial Training Kit

v2 adds:
  - Shannon-entropy scoring (catches things like P@ssw0rd! that pass every
    checklist rule but are still weak/predictable)
  - Pattern detection: sequences (abcd, 1234), keyboard walks (qwerty, asdf),
    and repeated-character runs (aaaa)
  - A real 10,000-entry common/leaked password list (SecLists) instead of a
    handful of hardcoded strings
  - Batch mode: check a whole list of candidate passwords in one run and see
    them ranked, so you don't have to re-run the script and retype a
    password one at a time to find a strong one
"""

import argparse
import getpass
import math
import re
import string
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
COMMON_PASSWORDS_FILE = SCRIPT_DIR / "passwordlists.txt"

# Common keyboard walks worth flagging explicitly (rows, common diagonals).
KEYBOARD_WALKS = [
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "1234567890", "0987654321",
    "qazwsx", "wsxedc",
]


# --------------------------------------------------------------------------
# Data loading
# --------------------------------------------------------------------------

def load_common_passwords(path: Path = COMMON_PASSWORDS_FILE) -> set:
    """Load the common/leaked password list. Falls back to a small built-in
    list if the wordlist file isn't present, so the script still runs."""
    if path.exists():
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return {line.strip().lower() for line in f if line.strip()}
    return {
        "password", "123456", "12345678", "qwerty", "letmein",
        "111111", "abc123", "iloveyou", "admin", "welcome",
    }


# --------------------------------------------------------------------------
# Checklist rules (original DolapoTester checks)
# --------------------------------------------------------------------------

def checklist(password: str, common_passwords: set) -> dict:
    return {
        "At least 8 characters": len(password) >= 8,
        "12+ characters (bonus)": len(password) >= 12,
        "Contains uppercase letter": any(c.isupper() for c in password),
        "Contains lowercase letter": any(c.islower() for c in password),
        "Contains a number": any(c.isdigit() for c in password),
        "Contains a symbol": bool(re.search(r"[^\w\s]", password)),
        "Not a common leaked password": password.lower() not in common_passwords,
    }


# --------------------------------------------------------------------------
# Entropy scoring
# --------------------------------------------------------------------------

def character_pool_size(password: str) -> int:
    """Estimate the size of the character pool the password draws from,
    based on which categories actually appear in it."""
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)
    if any(c.isspace() for c in password):
        pool += 1
    return pool or 1


def calculate_entropy(password: str) -> float:
    """Shannon-style entropy in bits: log2(pool_size ^ length).
    This is what actually separates 'P@ssw0rd!' (predictable substitution
    pattern, low real-world entropy) from a genuinely random string of the
    same length and character variety."""
    pool = character_pool_size(password)
    if not password:
        return 0.0
    return len(password) * math.log2(pool)


def entropy_rating(bits: float) -> str:
    if bits < 28:
        return "Very Weak"
    if bits < 36:
        return "Weak"
    if bits < 60:
        return "Reasonable"
    if bits < 128:
        return "Strong"
    return "Very Strong"


# --------------------------------------------------------------------------
# Pattern detection
# --------------------------------------------------------------------------

def detect_patterns(password: str) -> list:
    """Flag predictable patterns that inflate a checklist score without
    actually making a password hard to guess."""
    found = []
    lower = password.lower()

    # Repeated character runs, e.g. "aaaa", "1111"
    if re.search(r"(.)\1{2,}", password):
        found.append("Contains a repeated-character run (e.g. 'aaaa')")

    # Ascending/descending numeric or alphabetic sequences of 4+
    def has_sequence(s: str, step: int) -> bool:
        run = 1
        for i in range(1, len(s)):
            if ord(s[i]) - ord(s[i - 1]) == step:
                run += 1
                if run >= 4:
                    return True
            else:
                run = 1
        return False

    if has_sequence(lower, 1) or has_sequence(lower, -1):
        found.append("Contains an ascending/descending sequence (e.g. 'abcd', '4321')")

    # Keyboard walks
    for walk in KEYBOARD_WALKS:
        for i in range(len(walk) - 3):
            chunk = walk[i:i + 4]
            if chunk in lower or chunk[::-1] in lower:
                found.append(f"Contains a keyboard-walk pattern (e.g. '{chunk}')")
                break

    # Common leetspeak substitution of a dictionary word, e.g. P@ssw0rd
    de_leeted = (
        lower.replace("@", "a").replace("0", "o").replace("1", "l")
        .replace("3", "e").replace("$", "s").replace("5", "s")
    )
    common_roots = {"password", "welcome", "admin", "letmein", "qwerty", "dragon", "monkey"}
    if de_leeted in common_roots or any(root in de_leeted for root in common_roots):
        found.append("Looks like a common word with leetspeak substitutions (e.g. 'P@ssw0rd')")

    return found


# --------------------------------------------------------------------------
# Overall analysis
# --------------------------------------------------------------------------

def analyze_password(password: str, common_passwords: set) -> dict:
    checks = checklist(password, common_passwords)
    score = sum(checks.values())
    max_score = len(checks)

    entropy = calculate_entropy(password)
    patterns = detect_patterns(password)

    # Final verdict blends the checklist with entropy and pattern penalties,
    # so a password can't game a "Strong" verdict just by hitting every
    # checklist box while still being predictable.
    if not checks["Not a common leaked password"] or entropy < 28:
        verdict = "Weak"
    elif patterns or entropy < 60 or score < max_score - 1:
        verdict = "Medium"
    else:
        verdict = "Strong"

    return {
        "password": password,
        "checks": checks,
        "score": score,
        "max_score": max_score,
        "entropy": entropy,
        "entropy_rating": entropy_rating(entropy),
        "patterns": patterns,
        "verdict": verdict,
    }


# --------------------------------------------------------------------------
# Display
# --------------------------------------------------------------------------

def print_full_report(result: dict, label: str = None) -> None:
    print("\n--- Password Analysis" + (f": {label}" if label else "") + " ---")
    print(f"Length:              {len(result['password'])} characters")
    for label_text, passed in result["checks"].items():
        mark = "x" if passed else " "
        print(f"[{mark}] {label_text}")

    print(f"\nEntropy:             {result['entropy']:.1f} bits ({result['entropy_rating']})")

    if result["patterns"]:
        print("Pattern warnings:")
        for p in result["patterns"]:
            print(f"  ! {p}")
    else:
        print("Pattern warnings:    none detected")

    print(f"\nChecklist Score:     {result['score']}/{result['max_score']}")
    print(f"Verdict:             {result['verdict']}")
    print("-" * 40)


def print_ranked_table(results: list) -> None:
    ranked = sorted(results, key=lambda r: r["entropy"], reverse=True)
    print("\n=== Ranked Results (strongest first) ===")
    header = f"{'Password':<24}{'Verdict':<10}{'Entropy':<12}{'Checklist':<10}{'Patterns'}"
    print(header)
    print("-" * len(header))
    for r in ranked:
        masked = r["password"][0] + "*" * (len(r["password"]) - 1) if len(r["password"]) > 1 else r["password"]
        pattern_flag = "yes" if r["patterns"] else "no"
        print(
            f"{masked:<24}{r['verdict']:<10}{r['entropy']:<12.1f}"
            f"{str(r['score']) + '/' + str(r['max_score']):<10}{pattern_flag}"
        )
    best = ranked[0]
    print(f"\nBest candidate: {best['password'][0]}{'*' * (len(best['password']) - 1)} "
          f"— {best['verdict']} ({best['entropy']:.1f} bits)")


# --------------------------------------------------------------------------
# Modes
# --------------------------------------------------------------------------

def interactive_mode(common_passwords: set) -> None:
    """Original single-password flow, but loops so you don't have to
    restart the script to test another password."""
    print("=== DecodeLabs Password Strength Checker (interactive) ===")
    while True:
        password = getpass.getpass("\nEnter a password to test (hidden): ")
        if not password:
            print("No password entered — try again.")
            continue
        result = analyze_password(password, common_passwords)
        print_full_report(result)

        again = input("\nCheck another password? [y/N]: ").strip().lower()
        if again != "y":
            break


def batch_prompt_mode(common_passwords: set, save_to: str = None) -> None:
    """For picking a strong password out of several candidates in one go.
    Passwords are entered visibly since the point is to compare candidates,
    not to log into anything.

    If save_to is given, every password typed in is also written to that
    file (one per line) as it's entered — so the list is saved for reuse
    with --file next time, without needing to open a text editor first."""
    print("=== Batch mode: enter candidate passwords, one per line ===")
    print("(Press Enter on a blank line when done)\n")

    out_file = None
    if save_to:
        out_file = open(save_to, "w", encoding="utf-8")
        print(f"(Saving each entry to {save_to} as you go)\n")

    passwords = []
    try:
        while True:
            pw = input(f"Candidate {len(passwords) + 1}: ")
            if not pw:
                break
            passwords.append(pw)
            if out_file:
                out_file.write(pw + "\n")
                out_file.flush()
    finally:
        if out_file:
            out_file.close()

    if not passwords:
        print("No candidates entered.")
        return

    if save_to:
        print(f"\nSaved {len(passwords)} password(s) to {save_to}")

    results = [analyze_password(pw, common_passwords) for pw in passwords]
    for i, r in enumerate(results, 1):
        print_full_report(r, label=f"Candidate {i}")
    print_ranked_table(results)


def batch_file_mode(file_path: str, common_passwords: set) -> None:
    """Check a list of candidate passwords from a text file, one per line."""
    path = Path(file_path)
    if not path.exists():
        print(f"File not found: {file_path}")
        sys.exit(1)

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        passwords = [line.rstrip("\n") for line in f if line.strip()]

    if not passwords:
        print("File is empty.")
        return

    results = [analyze_password(pw, common_passwords) for pw in passwords]
    for i, r in enumerate(results, 1):
        print_full_report(r, label=f"Line {i}")
    print_ranked_table(results)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="DolapoTester — Password Strength Checker (v2)"
    )
    parser.add_argument(
        "--file", "-f", metavar="PATH",
        help="Check a list of candidate passwords from a text file (one per line)."
    )
    parser.add_argument(
        "--batch", "-b", action="store_true",
        help="Enter several candidate passwords in one session and see them ranked."
    )
    parser.add_argument(
        "--save", metavar="PATH",
        help="Used with --batch: also save each entered password to this file "
             "(one per line), so you can re-check the same list later with --file."
    )
    args = parser.parse_args()

    common_passwords = load_common_passwords()

    if args.file:
        batch_file_mode(args.file, common_passwords)
    elif args.batch:
        batch_prompt_mode(common_passwords, save_to=args.save)
    else:
        interactive_mode(common_passwords)


if __name__ == "__main__":
    main()

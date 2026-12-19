"""RSA (educational version) implemented from scratch.

Part 1: the team's original code (prime check, key generation from p and q,
        number / text encryption and decryption, and a small CLI in main()).
Part 2: a thin adapter so the web API can use it: encrypt(text, key) / decrypt(text, key).

Key format used by the API (decimal numbers):
    public key  = "e,n"      private key = "d,n"      e.g.  7,3233   /   2143,3233
Ciphertext format: decimal numbers separated by spaces, e.g.  "2790 1953 ..."
"""
import math
import re
import secrets


# ======================================================================
# Part 1: original code
# ======================================================================
def is_prime(number):

    if number < 2:
        return False

    for i in range(2, math.isqrt(number) + 1):
        if number % i == 0:
            return False

    return True


def generate_keys(p, q):

    n = p * q
    phi = (p - 1) * (q - 1)

    e = 2

    while e < phi:

        if math.gcd(e, phi) == 1:
            break

        e += 1

    if e >= phi:
        raise ValueError("Cannot generate RSA keys.")

    d = pow(e, -1, phi)

    return n, phi, e, d


def encrypt_number(message, e, n):

    return pow(message, e, n)


def decrypt_number(cipher, d, n):

    return pow(cipher, d, n)


def encrypt_text(message, e, n):

    if message == "":
        raise ValueError("Message cannot be empty.")

    binary_message = ""

    for byte in message.encode("utf-8"):
        binary_message += format(byte, "08b")

    binary_message += "1"

    block_size = min(n.bit_length() - 1, 8)

    while len(binary_message) % block_size != 0:
        binary_message += "0"

    encrypted_blocks = []

    for i in range(0, len(binary_message), block_size):

        block = int(binary_message[i:i + block_size], 2)

        encrypted_block = pow(block, e, n)

        encrypted_blocks.append(encrypted_block)

    return encrypted_blocks


def decrypt_text(encrypted_blocks, d, n):

    block_size = min(n.bit_length() - 1, 8)

    binary_message = ""

    for number in encrypted_blocks:

        decrypted_block = pow(number, d, n)

        binary_message += format(
            decrypted_block, f"0{block_size}b"
        )

    marker_position = binary_message.rfind("1")

    if marker_position == -1:
        raise ValueError("Invalid encrypted message.")

    binary_message = binary_message[:marker_position]

    if len(binary_message) == 0 or len(binary_message) % 8 != 0:
        raise ValueError("Invalid encrypted message.")

    message_bytes = bytearray()

    for i in range(0, len(binary_message), 8):

        byte = int(binary_message[i:i + 8], 2)

        message_bytes.append(byte)

    return message_bytes.decode("utf-8")


# ======================================================================
# Part 2: adapter for the web API
# ======================================================================
MAX_PRIME = 10**12          # trial division stays fast below this


def keys_from_primes(p, q):
    """Validate p and q, build the keys, and return everything the UI shows."""
    if p > MAX_PRIME or q > MAX_PRIME:
        raise ValueError("p and q must be smaller than 10^12.")
    if not is_prime(p) or not is_prime(q) or p == q:
        raise ValueError("p and q must be different prime numbers.")
    n, phi, e, d = generate_keys(p, q)
    if n < 4:
        raise ValueError("n must be at least 4.")
    return {"p": p, "q": q, "n": n, "phi": phi, "e": e, "d": d,
            "public": f"{e},{n}", "private": f"{d},{n}"}


def random_keys(low=1000, high=100000):
    """Pick two random different primes in [low, high] and build the keys."""
    primes = []
    while len(primes) < 2:
        c = low + secrets.randbelow(high - low)
        if is_prime(c) and c not in primes:
            primes.append(c)
    return keys_from_primes(*primes)


def _parse_key(key):
    nums = re.findall(r"\d+", key)
    if len(nums) != 2:
        raise ValueError('RSA key must look like "e,n" (public) or "d,n" (private), e.g. 7,3233')
    x, n = int(nums[0]), int(nums[1])
    if n < 4 or x < 1:
        raise ValueError("Invalid RSA key (n must be at least 4).")
    return x, n


def encrypt(text, key):
    e, n = _parse_key(key)
    if text.isdecimal() and int(text) < n:          # a number smaller than n: encrypt it directly
        return str(encrypt_number(int(text), e, n))
    return " ".join(map(str, encrypt_text(text, e, n)))


def decrypt(text, key):
    d, n = _parse_key(key)
    try:
        numbers = [int(x) for x in text.split()]
    except ValueError:
        raise ValueError("Ciphertext must be numbers separated by spaces.")
    if not numbers:
        raise ValueError("Empty encrypted message.")
    if any(x < 0 or x >= n for x in numbers):
        raise ValueError("Invalid encrypted numbers for this key.")
    if len(numbers) == 1:
        return str(decrypt_number(numbers[0], d, n))
    try:
        return decrypt_text(numbers, d, n)
    except ValueError:                               # includes UnicodeDecodeError
        raise ValueError("Invalid encrypted message or wrong key.")


# ======================================================================
# Original command-line version (python rsa.py)
# ======================================================================
def main():

    print("========== RSA EDUCATIONAL SYSTEM ==========")

    try:

        p = int(input("Enter prime number p: "))
        q = int(input("Enter prime number q: "))

        if not is_prime(p) or not is_prime(q) or p == q:

            print("Error: p and q must be different prime numbers.")
            return

        n, phi, e, d = generate_keys(p, q)

        if n < 4:
            print("Error: n must be at least 4.")
            return

    except ValueError as error:

        print("Error:", error)
        return

    print("\n========== RSA KEYS ==========")

    print("p =", p)
    print("q =", q)
    print("n =", n)
    print("Phi =", phi)

    print("Public Key =", (e, n))
    print("Private Key =", (d, n))

    while True:

        print("\n========== MENU ==========")
        print("1. Encryption")
        print("2. Decryption")
        print("3. Exit")

        choice = input("\nChoose an option: ")

        if choice == "1":

            message = input("\nEnter your message: ")

            try:

                if message.isdigit() and int(message) < n:

                    number = int(message)

                    cipher = encrypt_number(number, e, n)

                    print("\nEncrypted Message:", cipher)

                else:

                    encrypted_blocks = encrypt_text(message, e, n)

                    print("\nEncrypted Message:")
                    print(" ".join(map(str, encrypted_blocks)))

            except ValueError as error:

                print("Error:", error)

        elif choice == "2":

            encrypted_input = input(
                "\nEnter encrypted message: "
            )

            try:

                numbers = [
                    int(number)
                    for number in encrypted_input.split()
                ]

                if not numbers:
                    raise ValueError("Empty encrypted message.")

                if any(number < 0 or number >= n for number in numbers):
                    raise ValueError("Invalid encrypted numbers.")

                if len(numbers) == 1:

                    result = decrypt_number(numbers[0], d, n)

                    print("\nDecrypted Message:", result)

                else:

                    result = decrypt_text(numbers, d, n)

                    print("\nDecrypted Message:", result)

            except (ValueError, UnicodeDecodeError):

                print("Error: Invalid encrypted message.")

        elif choice == "3":

            print("\nExiting RSA System...")
            break

        else:

            print("\nInvalid choice!")


if __name__ == "__main__":
    main()

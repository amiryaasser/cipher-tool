def get_valid_key():
    while True:
        key_text = input("Enter the key (an integer, positive or negative): ").strip()
        try:
            return int(key_text)
        except ValueError:
            print("Error: The key must be a whole number, such as 3, 0, or -3.")
def caesar_cipher(text, key):
    if not isinstance(text, str):
        raise TypeError("Text must be a string.")
    if not isinstance(key, int) or isinstance(key, bool):
        raise TypeError("Key must be an integer.")
    shift = key % 26
    result = []
    for char in text:
        if "A" <= char <= "Z":
            base = ord("A")
            result.append(chr((ord(char) - base + shift) % 26 + base))
        elif "a" <= char <= "z":
            base = ord("a")
            result.append(chr((ord(char) - base + shift) % 26 + base))
        else:
            result.append(char)
    return "".join(result)
def encrypt(plaintext, key):
    return caesar_cipher(plaintext, key)
def decrypt(ciphertext, key):
    return caesar_cipher(ciphertext, -key)
def main():
    print("Caesar Cipher")
    print("1. Encryption")
    print("2. Decryption")
    choice = input("Choose (1/2): ").strip()
    if choice not in ("1", "2"):
        print("Error: Please choose 1 or 2.")
        return
    text = input("Enter the text: ")
    key = get_valid_key()
    try:
        if choice == "1":
            result = encrypt(text, key)
            print("Encrypted text:", result)
        else:
            result = decrypt(text, key)
            print("Decrypted text:", result)
    except (TypeError, ValueError) as error:
        print("Error:", error)
if __name__ == "__main__":
    main()

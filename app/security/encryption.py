from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

# Encryption key ka permanent location
DATA_DIR = Path(
    os.environ.get(
        "SECURECLOUD_DATA_DIR",
        Path(__file__).resolve().parent.parent
    )
)

KEY_FOLDER = DATA_DIR / "instance"
KEY_FILE = KEY_FOLDER / "secret.key"


def load_or_create_key():

    # Key folder nahi hai toh create karo
    KEY_FOLDER.mkdir(parents=True, exist_ok=True)

    # Agar key pehle se hai toh wahi load karo
    if KEY_FILE.exists():
        return KEY_FILE.read_bytes()

    # Nayi 256-bit encryption key banao
    key = AESGCM.generate_key(bit_length=256)

    # Key ko save karo
    KEY_FILE.write_bytes(key)

    return key


def encrypt_file(file_data):

    key = load_or_create_key()

    # AES-256 encryption object
    aes = AESGCM(key)

    # Unique 12-byte nonce
    nonce = os.urandom(12)

    # File encrypt karo
    encrypted_data = aes.encrypt(nonce, file_data, None)

    return nonce + encrypted_data


def decrypt_file(encrypted_data):

    key = load_or_create_key()

    aes = AESGCM(key)

    # Pehle 12 bytes nonce hain
    nonce = encrypted_data[:12]

    # Remaining data encrypted content hai
    ciphertext = encrypted_data[12:]

    return aes.decrypt(nonce, ciphertext, None)
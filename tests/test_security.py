
import pytest

from app.security.encryption import encrypt_file, decrypt_file
from app.security.integrity import generate_file_hash, verify_file_hash


def test_file_encryption_decryption():
    original_data = b"SecureCloud security test"

    encrypted_data = encrypt_file(original_data)
    decrypted_data = decrypt_file(encrypted_data)

    assert decrypted_data == original_data


def test_file_hash_verification():
    original_data = b"SecureCloud security test"

    file_hash = generate_file_hash(original_data)

    assert verify_file_hash(original_data, file_hash)


def test_modified_file_hash_fails():
    original_data = b"SecureCloud security test"
    modified_data = b"Modified SecureCloud data"

    file_hash = generate_file_hash(original_data)

    assert not verify_file_hash(modified_data, file_hash)


def test_tampered_encrypted_file_fails():
    original_data = b"SecureCloud security test"

    encrypted_data = bytearray(encrypt_file(original_data))
    encrypted_data[-1] ^= 1

    with pytest.raises(Exception):
        decrypt_file(bytes(encrypted_data))

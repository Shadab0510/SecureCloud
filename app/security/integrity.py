
import hashlib


def generate_file_hash(file_data):
    """
    Generate SHA-256 hash of file data.
    """
    return hashlib.sha256(file_data).hexdigest()


def verify_file_hash(file_data, original_hash):
    """
    Verify whether file data has changed.
    """
    current_hash = generate_file_hash(file_data)

    return current_hash == original_hash

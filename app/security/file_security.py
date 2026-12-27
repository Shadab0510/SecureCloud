import uuid
from werkzeug.utils import secure_filename


def generate_unique_filename(original_filename):

    # Original filename ko safe banana
    safe_name = secure_filename(original_filename)

    # File extension alag karna
    extension = safe_name.rsplit(".", 1)[1].lower()

    # Unique ID generate karna
    unique_id = uuid.uuid4().hex

    # Naya unique filename banana
    return f"{unique_id}.{extension}"
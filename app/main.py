
import os
from io import BytesIO
from pathlib import Path

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    send_file
)

from flask_wtf.csrf import CSRFProtect

from database import (
    init_db,
    get_db_connection,
    log_activity
)

from auth.authentication import (
    register_user,
    verify_user
)

from security.encryption import (
    encrypt_file,
    decrypt_file
)

from security.integrity import (
    generate_file_hash,
    verify_file_hash
)

from security.file_security import generate_unique_filename


# Flask application
app = Flask(__name__)

# Secret key
app.secret_key = os.environ.get("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("SECRET_KEY environment variable is missing!")

# CSRF protection
csrf = CSRFProtect(app)

# Upload folder
UPLOAD_FOLDER = Path(__file__).resolve().parent / "uploads"
UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

ALLOWED_EXTENSIONS = {
    "pdf", "png", "jpg", "jpeg",
    "txt", "doc", "docx",
    "xls", "xlsx", "csv"
}

# Initialize database
init_db()


# Login check
def login_required():
    return "user_id" in session


# File extension check
def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


# Convert file size into readable format
def format_file_size(size):

    if size >= 1024 ** 3:
        return f"{size / (1024 ** 3):.2f} GB"

    elif size >= 1024 ** 2:
        return f"{size / (1024 ** 2):.2f} MB"

    elif size >= 1024:
        return f"{size / 1024:.2f} KB"

    return f"{size} Bytes"


# Registration
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or len(password) < 8:
            flash("Please enter valid registration details.")
            return redirect(url_for("register"))

        success = register_user(username, email, password)

        if success:
            flash("Account created successfully. Please login.")
            return redirect(url_for("login"))

        flash("Username or email already exists.")
        return redirect(url_for("register"))

    return render_template("register.html")


# Login
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = verify_user(email, password)

        if user:
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            log_activity(
                user["id"],
                "LOGIN",
                "User logged in successfully"
            )

            return redirect(url_for("index"))

        flash("Invalid email or password.")

    return render_template("login.html")


# Logout
@app.route("/logout", methods=["POST"])
def logout():

    if login_required():

        user_id = session["user_id"]

        log_activity(
            user_id,
            "LOGOUT",
            "User logged out successfully"
        )

    session.clear()

    return redirect(url_for("login"))


# Dashboard and File Upload
@app.route("/", methods=["GET", "POST"])
def index():

    if not login_required():
        return redirect(url_for("login"))

    user_id = session["user_id"]

    if request.method == "POST":

        uploaded_file = request.files.get("file")

        if not uploaded_file or not uploaded_file.filename:
            flash("Please select a file.")
            return redirect(url_for("index"))

        if not allowed_file(uploaded_file.filename):
            flash("This file type is not allowed.")
            return redirect(url_for("index"))

        original_filename = uploaded_file.filename

        stored_filename = (
            generate_unique_filename(original_filename) + ".enc"
        )

        file_path = UPLOAD_FOLDER / stored_filename

        try:
            file_data = uploaded_file.read()

            if not file_data:
                flash("Empty files cannot be uploaded.")
                return redirect(url_for("index"))

            original_file_size = len(file_data)

            # Generate SHA-256 hash before encryption
            original_file_hash = generate_file_hash(file_data)

            # Encrypt file
            encrypted_data = encrypt_file(file_data)

            file_path.write_bytes(encrypted_data)

            connection = get_db_connection()

            try:
                connection.execute(
                    """
                    INSERT INTO files
                    (
                        user_id,
                        original_filename,
                        stored_filename,
                        file_size,
                        file_hash
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        original_filename,
                        stored_filename,
                        original_file_size,
                        original_file_hash
                    )
                )

                connection.commit()

            finally:
                connection.close()

            log_activity(
                user_id,
                "FILE_UPLOAD",
                f"Uploaded file: {original_filename}"
            )

            flash("File uploaded, encrypted and hash generated successfully.")

        except Exception:
            if file_path.exists():
                file_path.unlink()

            flash("File upload failed. Check the terminal for errors.")

        return redirect(url_for("index"))

    # Get user's files
    connection = get_db_connection()

    try:
        files = connection.execute(
            """
            SELECT
                original_filename,
                stored_filename,
                file_size,
                uploaded_at
            FROM files
            WHERE user_id = ?
            ORDER BY uploaded_at DESC
            """,
            (user_id,)
        ).fetchall()

        # Calculate old file sizes where possible
        for file in files:

            if file["file_size"] == 0:

                old_file_path = UPLOAD_FOLDER / file["stored_filename"]

                if old_file_path.is_file():

                    try:
                        encrypted_data = old_file_path.read_bytes()
                        decrypted_data = decrypt_file(encrypted_data)

                        actual_size = len(decrypted_data)

                        connection.execute(
                            """
                            UPDATE files
                            SET file_size = ?
                            WHERE stored_filename = ? AND user_id = ?
                            """,
                            (
                                actual_size,
                                file["stored_filename"],
                                user_id
                            )
                        )

                    except Exception:
                        pass

        connection.commit()

        # Fetch updated file information
        files = connection.execute(
            """
            SELECT
                original_filename,
                stored_filename,
                file_size,
                uploaded_at
            FROM files
            WHERE user_id = ?
            ORDER BY uploaded_at DESC
            """,
            (user_id,)
        ).fetchall()

    finally:
        connection.close()

    # Prepare file details for dashboard
    files_for_display = []

    for file in files:

        filename = file["original_filename"]
        file_size = file["file_size"]

        file_details = {
            "original_filename": filename,
            "stored_filename": file["stored_filename"],
            "uploaded_at": file["uploaded_at"],
            "file_size": file_size,
            "file_size_display": format_file_size(file_size),
            "file_type": Path(filename).suffix.lstrip(".").upper()
        }

        files_for_display.append(file_details)

    # Calculate actual encrypted storage used
    total_storage_bytes = 0

    for file in files:

        file_path = UPLOAD_FOLDER / file["stored_filename"]

        if file_path.is_file():
            total_storage_bytes += file_path.stat().st_size

    total_storage = format_file_size(total_storage_bytes)

    return render_template(
        "index.html",
        files=files_for_display,
        total_storage=total_storage
    )


# Download File with SHA-256 Verification
@app.route("/download/<filename>")
def download_file(filename):

    if not login_required():
        return redirect(url_for("login"))

    user_id = session["user_id"]

    connection = get_db_connection()

    try:
        file_record = connection.execute(
            """
            SELECT
                original_filename,
                stored_filename,
                file_hash
            FROM files
            WHERE stored_filename = ? AND user_id = ?
            """,
            (filename, user_id)
        ).fetchone()

    finally:
        connection.close()

    if not file_record:
        return "File not found or access denied!", 404

    file_path = UPLOAD_FOLDER / file_record["stored_filename"]

    if not file_path.is_file():
        return "Stored file not found!", 404

    try:
        encrypted_data = file_path.read_bytes()

        # Decrypt file
        decrypted_data = decrypt_file(encrypted_data)

        # Generate current SHA-256 hash
        current_hash = generate_file_hash(decrypted_data)

        saved_hash = file_record["file_hash"]

        # Handle older files uploaded before hash feature
        if not saved_hash:

            connection = get_db_connection()

            try:
                connection.execute(
                    """
                    UPDATE files
                    SET file_hash = ?
                    WHERE stored_filename = ? AND user_id = ?
                    """,
                    (current_hash, filename, user_id)
                )

                connection.commit()

            finally:
                connection.close()

            log_activity(
                user_id,
                "FILE_HASH_INITIALIZED",
                f"Initial hash saved for: {file_record['original_filename']}"
            )

        # Verify file integrity
        elif not verify_file_hash(decrypted_data, saved_hash):

            log_activity(
                user_id,
                "FILE_INTEGRITY_FAILED",
                f"Integrity verification failed: {file_record['original_filename']}"
            )

            return "Security Alert: File integrity verification failed!", 403

        else:

            log_activity(
                user_id,
                "FILE_INTEGRITY_VERIFIED",
                f"SHA-256 verification successful: {file_record['original_filename']}"
            )

        log_activity(
            user_id,
            "FILE_DOWNLOAD",
            f"Downloaded file: {file_record['original_filename']}"
        )

        return send_file(
            BytesIO(decrypted_data),
            as_attachment=True,
            download_name=file_record["original_filename"]
        )

    except Exception:
        return "Unable to decrypt or verify this file!", 500


# Delete File
@app.route("/delete/<filename>", methods=["POST"])
def delete_file(filename):

    if not login_required():
        return redirect(url_for("login"))

    user_id = session["user_id"]

    connection = get_db_connection()

    try:
        file_record = connection.execute(
            """
            SELECT original_filename, stored_filename
            FROM files
            WHERE stored_filename = ? AND user_id = ?
            """,
            (filename, user_id)
        ).fetchone()

        if not file_record:
            return "File not found or access denied!", 404

        file_path = UPLOAD_FOLDER / file_record["stored_filename"]

        if not file_path.is_file():
            return "Stored file not found!", 404

        connection.execute(
            """
            DELETE FROM files
            WHERE stored_filename = ? AND user_id = ?
            """,
            (filename, user_id)
        )

        connection.commit()

        file_path.unlink()

        log_activity(
            user_id,
            "FILE_DELETE",
            f"Deleted file: {file_record['original_filename']}"
        )

        flash("File deleted successfully.")

    finally:
        connection.close()

    return redirect(url_for("index"))


# Security Activity
@app.route("/security-logs")
def security_logs():

    if not login_required():
        return redirect(url_for("login"))

    user_id = session["user_id"]

    connection = get_db_connection()

    try:
        logs = connection.execute(
            """
            SELECT action, details, created_at
            FROM security_logs
            WHERE user_id = ?
            ORDER BY created_at DESC
            """,
            (user_id,)
        ).fetchall()

    finally:
        connection.close()

    return render_template(
        "security_logs.html",
        logs=logs,
        security_logs=logs
    )


# Admin Dashboard
@app.route("/admin")
def admin_dashboard():

    user_id = session.get("user_id")

    if not user_id:
        return redirect(url_for("login"))

    connection = get_db_connection()

    try:
        # Verify admin role directly from database
        current_user = connection.execute(
            "SELECT role FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()

        if not current_user:
            session.clear()
            return redirect(url_for("login"))

        if current_user["role"] != "admin":
            return "Access Denied: Admin only!", 403

        # Total users
        total_users = connection.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        # Total files
        total_files = connection.execute(
            "SELECT COUNT(*) FROM files"
        ).fetchone()[0]

        # Total file storage
        total_storage = connection.execute(
            "SELECT COALESCE(SUM(file_size), 0) FROM files"
        ).fetchone()[0]

        # User list
        users = connection.execute(
            """
            SELECT id, username, role, created_at
            FROM users
            ORDER BY id DESC
            """
        ).fetchall()

        # Recent security logs
        recent_logs = connection.execute(
            """
            SELECT
                security_logs.action,
                security_logs.details,
                security_logs.created_at,
                users.username
            FROM security_logs
            LEFT JOIN users
            ON security_logs.user_id = users.id
            ORDER BY security_logs.id DESC
            LIMIT 20
            """
        ).fetchall()

        return render_template(
            "admin.html",
            total_users=total_users,
            total_files=total_files,
            total_storage=total_storage,
            users=users,
            recent_logs=recent_logs
        )

    finally:
        connection.close()


# Start Application
if __name__ == "__main__":
    app.run(debug=True)

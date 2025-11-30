import os
import tempfile
import logging
import io
import secrets
import uuid
from datetime import datetime, timedelta
from flask import Flask, render_template, request, send_file, flash, redirect, url_for
from werkzeug.utils import secure_filename
from clwe import ColorCipher

# Configure logging
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-here'  # Change this in production
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

# Ensure upload directory exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

cipher = ColorCipher()

# In-memory storage for encrypted and decrypted files
encrypted_files = {}  # uuid: {'data': bytes, 'timestamp': datetime, 'filename': str}
decrypted_files = {}  # uuid: {'data': bytes, 'timestamp': datetime, 'filename': str}

# Expiry time for stored files (1 hour)
EXPIRY_TIME = timedelta(hours=1)


def cleanup_expired_files():
    """Remove expired entries from in-memory storage."""
    now = datetime.now()
    expired_encrypted = [k for k, v in encrypted_files.items(
    ) if now - v['timestamp'] > EXPIRY_TIME]
    for k in expired_encrypted:
        del encrypted_files[k]
    expired_decrypted = [k for k, v in decrypted_files.items(
    ) if now - v['timestamp'] > EXPIRY_TIME]
    for k in expired_decrypted:
        del decrypted_files[k]
    logger.info(
        f"Cleaned up {len(expired_encrypted)} encrypted and {len(expired_decrypted)} decrypted files")


def encrypt_file(file_path, password, embed_filename=True, original_filename=None):
    """Encrypt a file using ColorCipher and return the UUID of the stored encrypted data."""
    try:
        if embed_filename:
            # Read file data and embed filename with length prefix
            if original_filename:
                basename = original_filename
            else:
                basename = os.path.basename(file_path)
            filename_bytes = basename.encode('utf-8')
            length = len(filename_bytes)
            length_bytes = length.to_bytes(4, 'big')
            with open(file_path, 'rb') as f:
                data = f.read()
            embedded_data = length_bytes + filename_bytes + data
            # Write to temporary file
            with tempfile.NamedTemporaryFile(delete=False) as temp:
                temp.write(embedded_data)
                temp_path = temp.name
            try:
                # Encrypt the temporary file
                encrypted_image = cipher.encrypt_to_image(temp_path, password)
            finally:
                os.remove(temp_path)
        else:
            # Encrypt the file directly
            encrypted_image = cipher.encrypt_to_image(file_path, password)

        # Generate UUID and store in memory
        file_uuid = str(uuid.uuid4())
        encrypted_filename = f"encrypted{secrets.token_hex(8)}.webp"
        encrypted_files[file_uuid] = {
            'data': encrypted_image,
            'timestamp': datetime.now(),
            'filename': encrypted_filename
        }

        logger.info(f"File encrypted successfully: UUID {file_uuid}")
        return file_uuid
    except Exception as e:
        logger.error(f"Encryption failed for {file_path}: {e}")
        raise


def decrypt_file(encrypted_data, password, embed_filename=True):
    """Decrypt an encrypted .webp image data and return the decrypted data and filename."""
    try:
        if embed_filename:
            # Decrypt to a temporary directory first
            with tempfile.TemporaryDirectory() as temp_dir:
                temp_decrypted_path = cipher.decrypt_from_image(
                    encrypted_data, password, output_dir=temp_dir)
                # Read the embedded data
                with open(temp_decrypted_path, 'rb') as f:
                    embedded_data = f.read()
                # Parse length-prefixed filename and file data
                if len(embedded_data) >= 4:
                    length = int.from_bytes(embedded_data[:4], 'big')
                    if length > 0 and 4 + length <= len(embedded_data):
                        filename_bytes = embedded_data[4:4 + length]
                        filename = filename_bytes.decode('utf-8')
                        file_data = embedded_data[4 + length:]
                    else:
                        # Old format or invalid, treat as old
                        filename = "decrypted_file"
                        file_data = embedded_data
                else:
                    # Too short, treat as old
                    filename = "decrypted_file"
                    file_data = embedded_data
        else:
            # Decrypt directly to temp
            with tempfile.TemporaryDirectory() as temp_dir:
                temp_decrypted_path = cipher.decrypt_from_image(
                    encrypted_data, password, output_dir=temp_dir)
                with open(temp_decrypted_path, 'rb') as f:
                    file_data = f.read()
                filename = "decrypted_file"

        logger.info(f"File decrypted successfully: {filename}")
        return file_data, filename
    except Exception as e:
        logger.error(f"Decryption failed: {e}")
        raise


def encrypt_text(text, password):
    """Encrypt text by creating a temporary file, encrypting it, and returning the encrypted image path."""
    try:
        # Create temporary text file
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as temp_file:
            temp_file.write(text)
            temp_path = temp_file.name

        # Encrypt the temporary file
        encrypted_path = encrypt_file(
            temp_path, password, embed_filename=True)

        # Clean up temporary text file
        os.remove(temp_path)

        logger.info(f"Text encrypted successfully: {encrypted_path}")
        return encrypted_path
    except Exception as e:
        logger.error(f"Text encryption failed: {e}")
        # Clean up temp file if it exists
        if 'temp_path' in locals() and os.path.exists(temp_path):
            os.remove(temp_path)
        raise


def decrypt_text(encrypted_data, password):
    """Decrypt an encrypted image data to text."""
    try:
        # Decrypt the data
        file_data, filename = decrypt_file(
            encrypted_data, password, embed_filename=True)

        # Read the decrypted text
        decrypted_text = file_data.decode('utf-8')

        logger.info(f"Decrypted text length: {len(decrypted_text)}")
        logger.info(f"Decrypted text preview: {repr(decrypted_text[:100])}")

        logger.info("Text decrypted successfully")
        return decrypted_text
    except UnicodeDecodeError as e:
        logger.error(f"Encoding error reading decrypted data: {e}")
        raise
    except Exception as e:
        logger.error(f"Text decryption failed: {e}")
        raise


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/text', methods=['GET', 'POST'])
def text_page():
    if request.method == 'POST':
        password = request.form.get('password')
        text = request.form.get('text')
        if not text or not password:
            flash('Text and password are required for encryption.')
            return redirect(url_for('text_page'))
        try:
            encrypted_uuid = encrypt_text(text, password)
            return render_template('encrypted_result.html', uuid=encrypted_uuid)
        except Exception as e:
            flash(f'Encryption failed: {str(e)}')
    return render_template('text.html')


@app.route('/file', methods=['GET', 'POST'])
def file_page():
    if request.method == 'POST':
        password = request.form.get('password')
        if 'file' not in request.files:
            flash('No file selected for encryption.')
            return redirect(url_for('file_page'))
        file = request.files['file']
        if file.filename == '':
            flash('No file selected.')
            return redirect(url_for('file_page'))
        if not password:
            flash('Password is required for encryption.')
            return redirect(url_for('file_page'))
        try:
            # Save to temp file to avoid triggering reload
            with tempfile.NamedTemporaryFile(delete=False) as temp_file:
                file.save(temp_file)
                temp_file_path = temp_file.name
            # Check file size limit (10 MB)
            if os.path.getsize(temp_file_path) > 10 * 1024 * 1024:
                os.remove(temp_file_path)
                flash('File size exceeds 10 MB limit.')
                return redirect(url_for('file_page'))
            logger.info(f"Starting encryption for {temp_file_path}")
            encrypted_uuid = encrypt_file(
                temp_file_path, password, original_filename=file.filename)
            logger.info(f"Encryption completed: {encrypted_uuid}")
            os.remove(temp_file_path)  # Clean up uploaded file
            return render_template('encrypted_result.html', uuid=encrypted_uuid)
        except Exception as e:
            flash(f'Encryption failed: {str(e)}')
    return render_template('file.html')


@app.route('/audio', methods=['GET', 'POST'])
def audio_page():
    if request.method == 'POST':
        password = request.form.get('password')
        if 'file' not in request.files:
            flash('No file selected for encryption.')
            return redirect(url_for('audio_page'))
        file = request.files['file']
        if file.filename == '':
            flash('No file selected.')
            return redirect(url_for('audio_page'))
        if not password:
            flash('Password is required for encryption.')
            return redirect(url_for('audio_page'))
        try:
            # Save to temp file to avoid triggering reload
            with tempfile.NamedTemporaryFile(delete=False) as temp_file:
                file.save(temp_file)
                temp_file_path = temp_file.name
            # Check file size limit (10 MB)
            if os.path.getsize(temp_file_path) > 10 * 1024 * 1024:
                os.remove(temp_file_path)
                flash('File size exceeds 10 MB limit.')
                return redirect(url_for('audio_page'))
            logger.info(f"Starting encryption for {temp_file_path}")
            encrypted_uuid = encrypt_file(
                temp_file_path, password, original_filename=file.filename)
            logger.info(f"Encryption completed: {encrypted_uuid}")
            os.remove(temp_file_path)  # Clean up uploaded file
            return render_template('encrypted_result.html', uuid=encrypted_uuid)
        except Exception as e:
            flash(f'Encryption failed: {str(e)}')
    return render_template('audio.html')


@app.route('/decryption', methods=['GET', 'POST'])
def decryption_page():
    if request.method == 'POST':
        if 'file' not in request.files:
            flash('No file selected for decryption.')
            return redirect(url_for('decryption_page'))
        file = request.files['file']
        password = request.form.get('password')
        if file.filename == '':
            flash('No file selected.')
            return redirect(url_for('decryption_page'))
        if not password:
            flash('Password is required for decryption.')
            return redirect(url_for('decryption_page'))
        try:
            # Read the uploaded file data
            file_data = file.read()
            # Decrypt
            decrypted_data, original_filename = decrypt_file(
                file_data, password)
            # Store in memory
            decrypted_uuid = str(uuid.uuid4())
            decrypted_files[decrypted_uuid] = {
                'data': decrypted_data,
                'timestamp': datetime.now(),
                'filename': original_filename
            }
            return render_template('decrypted_result.html', uuid=decrypted_uuid)
        except Exception as e:
            flash(f'Decryption failed: {str(e)}')
    return render_template('decryption.html')


@app.route('/download/<uuid>')
def download_encrypted(uuid):
    if uuid in encrypted_files:
        entry = encrypted_files[uuid]
        if datetime.now() - entry['timestamp'] > EXPIRY_TIME:
            del encrypted_files[uuid]
            flash('File expired.')
            return redirect(url_for('index'))
        return send_file(io.BytesIO(entry['data']), as_attachment=True, download_name=entry['filename'])
    else:
        flash('File not found.')
        return redirect(url_for('index'))


@app.route('/encrypted_image/<uuid>')
def encrypted_image(uuid):
    if uuid in encrypted_files:
        entry = encrypted_files[uuid]
        if datetime.now() - entry['timestamp'] > EXPIRY_TIME:
            del encrypted_files[uuid]
            return 'Image expired', 404
        return send_file(io.BytesIO(entry['data']), mimetype='image/webp')
    else:
        return 'Image not found', 404


@app.route('/download_decrypted/<uuid>')
def download_decrypted(uuid):
    if uuid in decrypted_files:
        entry = decrypted_files[uuid]
        if datetime.now() - entry['timestamp'] > EXPIRY_TIME:
            del decrypted_files[uuid]
            flash('File expired.')
            return redirect(url_for('index'))
        return send_file(io.BytesIO(entry['data']), as_attachment=True, download_name=entry['filename'])
    else:
        flash('File not found.')
        return redirect(url_for('index'))


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000, debug=True,
            ssl_context=('cert.pem', 'key.pem'))

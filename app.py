import os
import tempfile
import logging
import io
import secrets
from datetime import datetime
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


def encrypt_file(file_path, password, embed_filename=True, original_filename=None):
    """Encrypt a file using ColorCipher and return the path to the encrypted .webp image."""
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

        # Create cryptopixfiles directory if not exists
        crypto_dir = 'cryptopixfiles'
        os.makedirs(crypto_dir, exist_ok=True)

        # Generate unique filename
        random_str = secrets.token_hex(8)  # 16 character random hex string
        encrypted_filename = f"encrypted{random_str}.webp"
        encrypted_path = os.path.join(crypto_dir, encrypted_filename)

        # Save encrypted image
        with open(encrypted_path, "wb") as f:
            f.write(encrypted_image)

        logger.info(f"File encrypted successfully: {encrypted_path}")
        return encrypted_path
    except Exception as e:
        logger.error(f"Encryption failed for {file_path}: {e}")
        raise


def decrypt_file(encrypted_image_path, password, output_dir, embed_filename=True):
    """Decrypt an encrypted .webp image and return the path to the decrypted file."""
    try:
        # Read encrypted image data
        with open(encrypted_image_path, "rb") as f:
            encrypted_data = f.read()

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
                # Write to output_dir with extracted filename
                output_path = os.path.join(output_dir, filename)
                with open(output_path, 'wb') as f:
                    f.write(file_data)
                decrypted_path = output_path
        else:
            # Decrypt directly
            decrypted_path = cipher.decrypt_from_image(
                encrypted_data, password, output_dir=output_dir)

        logger.info(f"File decrypted successfully: {decrypted_path}")
        return decrypted_path
    except Exception as e:
        logger.error(f"Decryption failed for {encrypted_image_path}: {e}")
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


def decrypt_text(encrypted_image_path, password):
    """Decrypt an encrypted image to text by decrypting to a temp file, reading it, and cleaning up."""
    try:
        # Create temporary directory for decryption
        with tempfile.TemporaryDirectory() as temp_dir:
            # Decrypt to temp directory
            decrypted_path = decrypt_file(
                encrypted_image_path, password, temp_dir, embed_filename=True)

            logger.info(f"Decrypted file path: {decrypted_path}")
            logger.info(
                f"Decrypted file exists: {os.path.exists(decrypted_path)}")
            if os.path.exists(decrypted_path):
                file_size = os.path.getsize(decrypted_path)
                logger.info(f"Decrypted file size: {file_size} bytes")

            # Read the decrypted text
            with open(decrypted_path, 'r', encoding='utf-8') as f:
                decrypted_text = f.read()

            logger.info(f"Decrypted text length: {len(decrypted_text)}")
            logger.info(
                f"Decrypted text preview: {repr(decrypted_text[:100])}")

        logger.info(f"Text decrypted successfully from {encrypted_image_path}")
        return decrypted_text
    except UnicodeDecodeError as e:
        logger.error(f"Encoding error reading decrypted file: {e}")
        raise
    except Exception as e:
        logger.error(f"Text decryption failed for {encrypted_image_path}: {e}")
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
            encrypted_path = encrypt_text(text, password)
            filename = os.path.basename(encrypted_path)
            return render_template('encrypted_result.html', filename=filename)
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
            encrypted_path = encrypt_file(
                temp_file_path, password, original_filename=file.filename)
            logger.info(f"Encryption completed: {encrypted_path}")
            os.remove(temp_file_path)  # Clean up uploaded file
            filename = os.path.basename(encrypted_path)
            return render_template('encrypted_result.html', filename=filename)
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
            filename = secure_filename(file.filename)
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(file_path)
            encrypted_path = encrypt_file(
                file_path, password, original_filename=file.filename)
            os.remove(file_path)  # Clean up uploaded file
            filename = os.path.basename(encrypted_path)
            return render_template('encrypted_result.html', filename=filename)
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
            filename = secure_filename(file.filename)
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(file_path)
            # Create temp dir for decryption
            with tempfile.TemporaryDirectory() as temp_dir:
                decrypted_path = decrypt_file(file_path, password, temp_dir)
                # Get the actual filename from the temp dir
                files = os.listdir(temp_dir)
                if not files:
                    flash('Decryption failed: no decrypted file found.')
                    return redirect(url_for('decryption_page'))
                original_filename = files[0]
                with open(os.path.join(temp_dir, original_filename), 'rb') as f:
                    file_data = f.read()
            os.remove(file_path)  # Clean up uploaded file
            flash('File decrypted successfully.')
            return send_file(io.BytesIO(file_data), as_attachment=True, download_name=original_filename)
        except Exception as e:
            flash(f'Decryption failed: {str(e)}')
    return render_template('decryption.html')


@app.route('/download/<filename>')
def download_encrypted(filename):
    crypto_dir = 'cryptopixfiles'
    file_path = os.path.join(crypto_dir, filename)
    if os.path.exists(file_path):
        return send_file(file_path, as_attachment=True)
    else:
        flash('File not found.')
        return redirect(url_for('index'))


@app.route('/encrypted_image/<filename>')
def encrypted_image(filename):
    crypto_dir = 'cryptopixfiles'
    file_path = os.path.join(crypto_dir, filename)
    if os.path.exists(file_path):
        return send_file(file_path, mimetype='image/webp')
    else:
        return 'Image not found', 404


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000, debug=True,
            ssl_context=('cert.pem', 'key.pem'))

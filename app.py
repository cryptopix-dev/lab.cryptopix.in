import os
import tempfile
import logging
import io
import threading
import secrets
import uuid
import base64
import mimetypes
import random
import time
from datetime import datetime, timedelta
from flask import Flask, render_template, request, send_file, flash, redirect, url_for, session, jsonify
from werkzeug.utils import secure_filename
from clwe import ColorCipher
from flask_sqlalchemy import SQLAlchemy
from PIL import Image, ImageDraw, ImageFont, ImageFilter, ImageChops
import xml.etree.ElementTree as ET

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = 'super_secret_key_for_sessions'

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///analytics.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

# Ensure upload directory exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

cipher = ColorCipher()

# -------- CONFIG --------
TEMPLATE_PATH = "sign_template/template.webp"
FONTS_FOLDER = "sign_template/fonts"   # folder containing .ttf or .otf script fonts
NAME_BOX = (3100, 860, 4920, 1620) # (left, top, right, bottom)
# ------------------------

def get_random_font_path():
    fonts = [
        os.path.join(FONTS_FOLDER, f)
        for f in os.listdir(FONTS_FOLDER)
        if f.lower().endswith((".ttf", ".otf"))
    ]
    if not fonts:
        raise ValueError("No fonts (.ttf or .otf) found in sign_template/fonts/")
    return random.choice(fonts)

def simple_signature_image(text, font_path, font_size=160):
    """Render a clean handwritten-style signature with light effects."""

    # Basic rendering canvas
    w = font_size * (len(text) + 4)
    h = font_size * 5
    canvas = Image.new("RGBA", (w, h), (255, 255, 255, 0))

    draw = ImageDraw.Draw(canvas)
    font = ImageFont.truetype(font_path, font_size)

    # Draw crisp text on mask
    mask = Image.new("L", (w, h), 0)
    mdraw = ImageDraw.Draw(mask)
    mdraw.text((font_size, font_size // 2), text, fill=215, font=font)

    # Slight blur → simulates ink softness
    mask = mask.filter(ImageFilter.GaussianBlur(0.2))

    # Stronger fade on the right side
    FADE_FACTOR = 0.4  # lower → stronger fade
    fade = Image.new("L", (w, h), 0)
    fd = ImageDraw.Draw(fade)
    for x in range(w):
        fade_value = int(255 * (FADE_FACTOR + (1 - FADE_FACTOR) * (1 - x / w)))
        fd.line((x, 0, x, h), fill=fade_value)
    mask = ImageChops.multiply(mask, fade)


    # Apply mask to ink color
    ink = Image.new("RGBA", (w, h), (10, 10, 80, 255))
    ink.putalpha(mask)

    # Rotate lightly
    angle = 10
    ink = ink.rotate(angle, expand=True, resample=Image.BICUBIC)

    # Trim transparency
    bbox = ink.getbbox()
    if bbox:
        ink = ink.crop(bbox)

    return ink

def paste_signature(template_img, signature_img, box):
    left, top, right, bottom = box
    box_w = right - left
    box_h = bottom - top

    sig_w, sig_h = signature_img.size

    # Scale to fit
    scale = min(box_w * 0.9 / sig_w, box_h * 0.9 / sig_h)
    new_size = (int(sig_w * scale), int(sig_h * scale))
    signature_img = signature_img.resize(new_size, resample=Image.LANCZOS)

    sig_w, sig_h = signature_img.size

    # Center in box
    x = left + (box_w - sig_w) // 2
    y = top + (box_h - sig_h) // 2

    template_img.paste(signature_img, (x, y), signature_img)
    return template_img

def write_name_on_card(name):
    template = Image.open(TEMPLATE_PATH).convert("RGBA")
    font_path = get_random_font_path()

    signature = simple_signature_image(
        name,
        font_path=font_path,
        font_size=165
    )

    final = paste_signature(template, signature, NAME_BOX)
    return final

# Database models


class Visitor(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ip = db.Column(db.String(45), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


class Encryption(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    enc_type = db.Column(db.String(20), nullable=False)  # text, file, audio
    time_taken = db.Column(db.Float, nullable=False)  # seconds
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.String(100), unique=True, nullable=False)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


class EncryptionSpeeds(db.Model):
    __tablename__ = 'encryption_speeds'
    id = db.Column(db.Integer, primary_key=True)
    type = db.Column(db.String(20), nullable=False)  # text, file, audio
    speed = db.Column(db.Float, nullable=False)  # seconds
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


class EncryptedImage(db.Model):
    uuid = db.Column(db.String(36), primary_key=True)
    image_data = db.Column(db.LargeBinary, nullable=False)
    expiry = db.Column(db.DateTime, nullable=False)


# In-memory storage for decrypted files
decrypted_files = {}  # uuid: {'data': bytes, 'timestamp': datetime, 'filename': str}

# Expiry time for stored files (1 hour)
EXPIRY_TIME = timedelta(hours=1)


def encrypt_file(data, password, filename=None):
    """Encrypt data (str or bytes) using ColorCipher and return the encrypted image bytes."""
    try:
        if filename is not None:
            # file/audio: embed filename and encrypt data
            if isinstance(data, str):
                data = data.encode('utf-8')
            filename_bytes = secure_filename(filename).encode('utf-8')
            length = len(filename_bytes)
            length_bytes = length.to_bytes(4, 'big')
            embedded_data = length_bytes + filename_bytes + data
            encrypted_image = cipher.encrypt_to_image(embedded_data, password, max_width=5055)
        else:
            # text: encrypt data directly
            encrypted_image = cipher.encrypt_to_image(data, password, max_width=5055)

        return encrypted_image
    except Exception as e:
        logger.error(f"Encryption failed: {e}")
        raise


def decrypt_file(encrypted_data, password):
    """Decrypt an encrypted image data (WebP or PNG card) and return the decrypted data and filename."""
    filename = "decrypted_file"
    try:
        # Handle WebP cards: check for embedded encrypted data in XMP
        if encrypted_data.startswith(b'RIFF') and b'WEBP' in encrypted_data[:12]:
            img = Image.open(io.BytesIO(encrypted_data))
            if 'xmp' in img.info:
                xmp_data = img.info['xmp']
                root = ET.fromstring(xmp_data)
                enc_data_elem = root.find('.//enc_data')
                if enc_data_elem is not None:
                    enc_b64 = enc_data_elem.text
                    encrypted_data = base64.b64decode(enc_b64)
            # If no xmp or no enc_data, decrypt original data

        try:
            decrypted = cipher.decrypt_from_image(encrypted_data, password)
        except Exception as e:
            logger.error(f"Failed to decrypt from image: {e}")
            raise ValueError("Invalid encrypted data or incorrect password")
        if isinstance(decrypted, str):
            if os.path.isfile(decrypted):
                # new file: read from temp file
                with open(decrypted, 'rb') as f:
                    file_data = f.read()
                filename = os.path.basename(decrypted)
                os.remove(decrypted)  # clean up temp file
            else:
                # text
                file_data = decrypted.encode('utf-8')
                filename = "decrypted.txt"
        else:
            # old embedded for backward compatibility
            try:
                if len(decrypted) < 4:
                    raise ValueError("Corrupted data")
                length = int.from_bytes(decrypted[:4], 'big')
                if 4 + length > len(decrypted):
                    raise ValueError("Corrupted data")
                filename_bytes = decrypted[4:4+length]
                filename = filename_bytes.decode('utf-8')
                file_data = decrypted[4+length:]
            except (ValueError, UnicodeDecodeError):
                filename = "decrypted_file"
                file_data = decrypted

        return file_data, filename
    except Exception as e:
        logger.error(f"Decryption failed: {e}")
        raise


def composite_encrypted(encrypted_bytes, template_path):
    """Composite encrypted image bytes with template and embed xmp."""
    logger.info(f"Starting composite_encrypted with template: {template_path}")
    try:
        template = Image.open(template_path)
        logger.info(f"Template opened, size: {template.size}")
        encrypted_img = Image.open(io.BytesIO(encrypted_bytes))
        logger.info(f"Encrypted image opened, size: {encrypted_img.size}")
        if encrypted_img.mode != 'RGB':
            encrypted_img = encrypted_img.convert('RGB')
        new_width = 5055
        new_height = encrypted_img.height + template.height
        new_image = Image.new('RGB', (new_width, new_height))
        new_image.paste(encrypted_img, (0, 0))
        new_image.paste(template, (0, encrypted_img.height))
        new_image = new_image.convert('RGB')
        xmp = f'<xmp><enc_data>{base64.b64encode(encrypted_bytes).decode()}</enc_data></xmp>'.encode()
        output = io.BytesIO()
        new_image.save(output, format='WebP', lossless=True, xmp=xmp)
        logger.info(f"Compositing saved, output size: {len(output.getvalue())}")
        return output.getvalue()
    except Exception as e:
        logger.error(f"Compositing failed: {e}")
        raise


def process_card_compositing(user, file_uuid, encrypted_bytes, template_path):
    """Background process to create sign card and composite if user is registered."""
    logger.info(f"Starting process_card_compositing for uuid: {file_uuid}, user: {user.name if user else None}")
    try:
        if user:
            logger.info(f"User registered, proceeding with compositing for {user.name}")
            os.makedirs("signed_cards", exist_ok=True)
            personalized_card = write_name_on_card(user.name)
            personalized_card.save(f"signed_cards/{user.device_id}.webp")
            logger.info(f"Personalized card saved for {user.device_id}")
            composited_bytes = composite_encrypted(encrypted_bytes, f"signed_cards/{user.device_id}.webp")
            logger.info(f"Compositing completed, bytes length: {len(composited_bytes)}")
            with app.app_context():
                encrypted_image = EncryptedImage.query.filter_by(uuid=file_uuid).first()
                if encrypted_image:
                    encrypted_image.image_data = composited_bytes
                    db.session.commit()
                    logger.info(f"Database updated with composited image for uuid: {file_uuid}")
                else:
                    logger.error(f"EncryptedImage not found for uuid: {file_uuid}")
        else:
            logger.info("No user, skipping compositing")
    except Exception as e:
        logger.error(f"Background compositing failed: {e}")


def encrypt_text(text, password):
    """Encrypt text directly."""
    try:
        encrypted_bytes = encrypt_file(text, password)
        return encrypted_bytes
    except Exception as e:
        logger.error(f"Text encryption failed: {e}")
        raise


def decrypt_text(encrypted_data, password):
    """Decrypt an encrypted image data to text."""
    try:
        # Decrypt the data
        file_data, filename = decrypt_file(encrypted_data, password)

        # Read the decrypted text
        decrypted_text = file_data.decode('utf-8')

        return decrypted_text
    except UnicodeDecodeError as e:
        logger.error(f"Encoding error reading decrypted data: {e}")
        raise
    except Exception as e:
        logger.error(f"Text decryption failed: {e}")
        raise


@app.route('/', methods=['GET', 'POST'])
def index():
    device_id = session.get('device_id')
    if not device_id:
        device_id = str(uuid.uuid4())
        session['device_id'] = device_id

    user = User.query.filter_by(device_id=device_id).first()
    if not user:
        if request.method == 'POST':
            name = request.form.get('name')
            email = request.form.get('email')
            if not name or not email:
                flash('Name and email are required.')
                return render_template('register.html')
            user = User(device_id=device_id, name=name, email=email)
            db.session.add(user)
            db.session.commit()
            return redirect(url_for('index'))
        return render_template('register.html')

    ip = request.remote_addr
    # Track visitor (unique per IP per day to avoid duplicates)
    today = datetime.utcnow().date()
    existing = Visitor.query.filter_by(ip=ip).filter(
        db.func.date(Visitor.timestamp) == today).first()
    if not existing:
        visitor = Visitor(ip=ip)
        db.session.add(visitor)
        db.session.commit()

    # Get analytics
    total_visitors = Visitor.query.distinct(Visitor.ip).count()
    total_encryptions = Encryption.query.count()
    avg_times = {}
    for enc_type in ['text', 'file', 'audio']:
        avg = db.session.query(db.func.avg(Encryption.time_taken)).filter_by(
            enc_type=enc_type).scalar()
        avg_times[enc_type] = round(avg, 2) if avg else 0

    # Recent successful operations for scroll view
    recent_ops = db.session.query(Encryption, User).join(User).order_by(
        Encryption.timestamp.asc()).all()

    return render_template('index.html', total_visitors=total_visitors, total_encryptions=total_encryptions, avg_times=avg_times, recent_ops=recent_ops, user=user)
@app.route('/analytics')
def analytics():
    total_visitors = Visitor.query.distinct(Visitor.ip).count()
    total_encryptions = Encryption.query.count()
    avg_times = {}
    for enc_type in ['text', 'file', 'audio']:
        avg = db.session.query(db.func.avg(Encryption.time_taken)).filter_by(enc_type=enc_type).scalar()
        avg_times[enc_type] = round(avg, 2) if avg else 0
    recent_ops = db.session.query(Encryption).outerjoin(User).order_by(Encryption.timestamp.desc()).limit(10).all()
    device_id = session.get('device_id')
    user = User.query.filter_by(device_id=device_id).first() if device_id else None
    return render_template('analytics.html', total_visitors=total_visitors, total_encryptions=total_encryptions, avg_times=avg_times, recent_ops=recent_ops, user=user)
@app.route('/api/analytics/speeds')
def get_speeds():
    data = {}
    for enc_type in ['text', 'file', 'audio']:
        records = EncryptionSpeeds.query.filter_by(type=enc_type).order_by(EncryptionSpeeds.timestamp.desc()).limit(100).all()
        data[enc_type] = [{'x': r.timestamp.isoformat(), 'y': r.speed} for r in records]
    return jsonify(data)



@app.route('/text', methods=['GET', 'POST'])
def text_page():
    device_id = session.get('device_id')
    user = User.query.filter_by(
        device_id=device_id).first() if device_id else None
    if request.method == 'POST':
        password = request.form.get('password')
        text = request.form.get('text')
        if not text:
            flash('Text is required for encryption.')
            return redirect(url_for('text_page'))
        if not password:
            if user:
                password = user.email
            else:
                flash('Password is required for encryption.')
                return redirect(url_for('text_page'))
        try:
            start_time = datetime.now()
            encrypted_bytes = encrypt_text(text, password)
            time_taken = (datetime.now() - start_time).total_seconds()
            enc = Encryption(user_id=user.id if user else None, enc_type='text',
                              time_taken=time_taken)
            db.session.add(enc)
            speed_record = EncryptionSpeeds(type='text', speed=time_taken)
            db.session.add(speed_record)
            db.session.commit()
            file_uuid = str(uuid.uuid4())
            expiry_time = datetime.now() + EXPIRY_TIME
            encrypted_image = EncryptedImage(uuid=file_uuid, image_data=encrypted_bytes, expiry=expiry_time)
            db.session.add(encrypted_image)
            db.session.commit()
            logger.info(f"Stored encrypted file with uuid: {file_uuid}")
            template_path = f"signed_cards/{user.device_id}.webp" if user else None
            logger.info(f"Starting thread for compositing uuid: {file_uuid}")
            threading.Thread(target=process_card_compositing, args=(user, file_uuid, encrypted_bytes, template_path)).start()
            return render_template('encrypted_success.html', uuid=file_uuid, current_timestamp=int(time.time()))
        except Exception as e:
            flash(f'Encryption failed: {str(e)}')
    return render_template('text.html', user=user)


@app.route('/file', methods=['GET', 'POST'])
def file_page():
    device_id = session.get('device_id')
    user = User.query.filter_by(
        device_id=device_id).first() if device_id else None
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
            if user:
                password = user.email
            else:
                flash('Password is required for encryption.')
                return redirect(url_for('file_page'))
        try:
            file_data = file.read()
            # Check file size limit (10 MB)
            if len(file_data) > 10 * 1024 * 1024:
                flash('File size exceeds 10 MB limit.')
                return redirect(url_for('file_page'))
            start_time = datetime.now()
            encrypted_bytes = encrypt_file(file_data, password, file.filename)
            time_taken = (datetime.now() - start_time).total_seconds()
            enc = Encryption(user_id=user.id if user else None, enc_type='file',
                              time_taken=time_taken)
            db.session.add(enc)
            speed_record = EncryptionSpeeds(type='file', speed=time_taken)
            db.session.add(speed_record)
            db.session.commit()
            file_uuid = str(uuid.uuid4())
            expiry_time = datetime.now() + EXPIRY_TIME
            encrypted_image = EncryptedImage(uuid=file_uuid, image_data=encrypted_bytes, expiry=expiry_time)
            db.session.add(encrypted_image)
            db.session.commit()
            logger.info(f"Stored encrypted file with uuid: {file_uuid}")
            template_path = f"signed_cards/{user.device_id}.webp" if user else None
            logger.info(f"Starting thread for compositing uuid: {file_uuid}")
            threading.Thread(target=process_card_compositing, args=(user, file_uuid, encrypted_bytes, template_path)).start()
            return render_template('encrypted_success.html', uuid=file_uuid, current_timestamp=int(time.time()))
        except Exception as e:
            flash(f'Encryption failed: {str(e)}')
    return render_template('file.html', user=user)


@app.route('/audio', methods=['GET', 'POST'])
def audio_page():
    device_id = session.get('device_id')
    user = User.query.filter_by(
        device_id=device_id).first() if device_id else None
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
            if user:
                password = user.email
            else:
                flash('Password is required for encryption.')
                return redirect(url_for('audio_page'))
        try:
            file_data = file.read()
            # Check file size limit (10 MB)
            if len(file_data) > 10 * 1024 * 1024:
                flash('File size exceeds 10 MB limit.')
                return redirect(url_for('audio_page'))
            start_time = datetime.now()
            encrypted_bytes = encrypt_file(file_data, password, file.filename)
            time_taken = (datetime.now() - start_time).total_seconds()
            enc = Encryption(user_id=user.id if user else None, enc_type='audio',
                              time_taken=time_taken)
            db.session.add(enc)
            speed_record = EncryptionSpeeds(type='audio', speed=time_taken)
            db.session.add(speed_record)
            db.session.commit()
            file_uuid = str(uuid.uuid4())
            expiry_time = datetime.now() + EXPIRY_TIME
            encrypted_image = EncryptedImage(uuid=file_uuid, image_data=encrypted_bytes, expiry=expiry_time)
            db.session.add(encrypted_image)
            db.session.commit()
            logger.info(f"Stored encrypted file with uuid: {file_uuid}")
            template_path = f"signed_cards/{user.device_id}.webp" if user else None
            logger.info(f"Starting thread for compositing uuid: {file_uuid}")
            threading.Thread(target=process_card_compositing, args=(user, file_uuid, encrypted_bytes, template_path)).start()
            return render_template('encrypted_success.html', uuid=file_uuid, current_timestamp=int(time.time()))
        except Exception as e:
            flash(f'Encryption failed: {str(e)}')
    return render_template('audio.html', user=user)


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
            # Determine content type
            if original_filename == "decrypted.txt":
                content_type = 'text'
                mime = 'text/plain'
                display_data = decrypted_data.decode('utf-8')
            else:
                mime = mimetypes.guess_type(
                    original_filename)[0] or 'application/octet-stream'
                if mime.startswith('image/'):
                    content_type = 'image'
                elif mime.startswith('video/'):
                    content_type = 'video'
                elif mime.startswith('audio/'):
                    content_type = 'audio'
                else:
                    content_type = 'file'
                display_data = base64.b64encode(decrypted_data).decode(
                    'utf-8') if content_type != 'file' else None
            # Determine filename with extension
            filename = original_filename
            if content_type != 'text':
                extension = mimetypes.guess_extension(mime)
                if extension and not filename.endswith(extension):
                    filename += extension

            # Store in memory
            decrypted_uuid = str(uuid.uuid4())
            decrypted_files[decrypted_uuid] = {
                'data': decrypted_data,
                'timestamp': datetime.now(),
                'filename': filename,
                'mime': mime
            }
            return render_template('decrypted_result.html', uuid=decrypted_uuid, content_type=content_type, mime=mime, display_data=display_data, filename=filename)
        except Exception as e:
            flash(f'Decryption failed: {str(e)}')
    return render_template('decryption.html')


@app.route('/download/<uuid>')
def download_encrypted(uuid):
    encrypted_image = EncryptedImage.query.filter_by(uuid=uuid).first()
    if not encrypted_image:
        flash('File not found.')
        return redirect(url_for('index'))
    if datetime.now() > encrypted_image.expiry:
        db.session.delete(encrypted_image)
        db.session.commit()
        flash('File expired.')
        return redirect(url_for('index'))
    if 'device_id' in session:
        os.remove(os.path.join('signed_cards', f"{session['device_id']}.webp"))
    return send_file(io.BytesIO(encrypted_image.image_data), as_attachment=True, download_name='encrypted_card.webp', mimetype='image/webp')


@app.route('/encrypted_image/<uuid>')
def encrypted_image(uuid):
    logger.info(f"Request for encrypted_image with uuid: {uuid}")
    encrypted_image = EncryptedImage.query.filter_by(uuid=uuid).first()
    if not encrypted_image:
        logger.error(f"Image not found for uuid: {uuid}")
        return 'Image not found', 404
    if datetime.now() > encrypted_image.expiry:
        logger.warning(f"Image expired for uuid: {uuid}")
        db.session.delete(encrypted_image)
        db.session.commit()
        return 'Image expired', 404
    logger.info(f"Serving image for uuid: {uuid}")
    return send_file(io.BytesIO(encrypted_image.image_data), mimetype='image/webp')


@app.route('/download_decrypted/<uuid>')
def download_decrypted(uuid):
    if uuid in decrypted_files:
        entry = decrypted_files[uuid]
        if datetime.now() - entry['timestamp'] > EXPIRY_TIME:
            del decrypted_files[uuid]
            flash('File expired.')
            return redirect(url_for('index'))
        return send_file(io.BytesIO(entry['data']), as_attachment=True, download_name=entry['filename'], mimetype=entry['mime'])
    else:
        flash('File not found.')
        return redirect(url_for('index'))


if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(host='0.0.0.0', port=8000, debug=True)

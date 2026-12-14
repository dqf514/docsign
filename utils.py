from flask import current_app
from flask_mail import Message
from werkzeug.security import generate_password_hash, check_password_hash
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders
import random
import string
import bcrypt
import qrcode
import io
import base64
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.image import MIMEImage
from email.mime.application import MIMEApplication
from PIL import Image, ImageDraw, ImageFont
from flask import current_app, session, url_for
from models import SystemEmailConfig, UserEmailConfig
from datetime import datetime
import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from timezone_utils import get_beijing_time_display, get_beijing_time_display_en, get_beijing_timestamp

def generate_captcha():
    """Generate 4-digit verification code（使用密码学安全随机源，替代可预测的 random 模块）"""
    import secrets
    return ''.join(secrets.choice(string.digits) for _ in range(4))

def create_captcha_image(captcha_text, width=120, height=40):
    """Create captcha image"""
    # Create image
    img = Image.new('RGB', (width, height), color='white')
    draw = ImageDraw.Draw(img)
    
    # Improved font loading logic for cross-platform compatibility
    font = None
    font_size = 24
    
    # Define multiple font paths, try in priority order
    font_paths = [
        # Windows fonts
        "arial.ttf",
        "Arial.ttf", 
        "C:/Windows/Fonts/arial.ttf",
        "C:/Windows/Fonts/Arial.ttf",
        # macOS fonts
        "/System/Library/Fonts/Arial.ttf",
        "/System/Library/Fonts/Helvetica.ttc",
        # Linux fonts
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
        # More Linux font paths
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/opentype/noto/NotoSans-Regular.ttf",
    ]
    
    # Try to load font
    for font_path in font_paths:
        try:
            font = ImageFont.truetype(font_path, font_size)
            print(f"Successfully loaded font: {font_path}")
            break
        except (OSError, IOError):
            continue
    
    # If all fonts fail to load, use default font and adjust size
    if font is None:
        try:
            # Try to use PIL's default font, but specify larger size
            font = ImageFont.load_default()
            print("Using default font")
            
            # For default font, we need to adjust layout for readability
            # Default font is usually small, so we increase image size or adjust layout
            if hasattr(font, 'size'):
                actual_font_size = font.size
            else:
                actual_font_size = 11  # PIL default font size is usually 11
            
            # If default font is too small, we adjust text position and spacing
            if actual_font_size < 16:
                # Increase character spacing to compensate for small font
                font_size = actual_font_size
        except:
            # Final fallback solution
            font = ImageFont.load_default()
            font_size = 11
            print("Using most basic default font")
    
    # Calculate text position to ensure center alignment
    try:
        # Use textbbox to get more accurate text dimensions
        bbox = draw.textbbox((0, 0), captcha_text, font=font)
        text_width = bbox[2] - bbox[0]
        text_height = bbox[3] - bbox[1]
    except:
        # Fallback method: use textsize (older PIL versions)
        try:
            text_width, text_height = draw.textsize(captcha_text, font=font)
        except:
            # Final fallback solution: estimate text size
            text_width = len(captcha_text) * (font_size * 0.6)
            text_height = font_size
    
    # Calculate center position
    x = max(0, (width - text_width) // 2)
    y = max(0, (height - text_height) // 2)
    
    # Ensure text doesn't exceed image boundaries
    if x + text_width > width:
        x = width - text_width - 5
    if y + text_height > height:
        y = height - text_height - 5
    
    # Add some random colors
    colors = ['#FF6B6B', '#4ECDC4', '#45B7D1', '#96CEB4', '#FFEAA7']
    text_color = random.choice(colors)
    
    # Draw text
    draw.text((x, y), captcha_text, fill=text_color, font=font)
    
    # Add some interference lines, but not too dense
    for _ in range(2):
        x1 = random.randint(0, width)
        y1 = random.randint(0, height)
        x2 = random.randint(0, width)
        y2 = random.randint(0, height)
        line_color = random.choice(colors)
        # Use lighter colors for interference lines
        if line_color.startswith('#'):
            # Make color lighter
            r = int(line_color[1:3], 16)
            g = int(line_color[3:5], 16)
            b = int(line_color[5:7], 16)
            # Increase brightness
            r = min(255, r + 100)
            g = min(255, g + 100)
            b = min(255, b + 100)
            line_color = f"#{r:02x}{g:02x}{b:02x}"
        
        draw.line([(x1, y1), (x2, y2)], fill=line_color, width=1)
    
    # Add some random dots as noise
    for _ in range(10):
        px = random.randint(0, width-1)
        py = random.randint(0, height-1)
        noise_color = random.choice(colors)
        draw.point((px, py), fill=noise_color)
    
    # Convert to base64
    buffer = io.BytesIO()
    img.save(buffer, format='PNG')
    img_str = base64.b64encode(buffer.getvalue()).decode()
    
    return f"data:image/png;base64,{img_str}"

def create_large_captcha_image(captcha_text, width=160, height=60):
    """Create larger captcha images, suitable for high DPI displays or scenarios requiring clearer display"""
    # Create image
    img = Image.new('RGB', (width, height), color='white')
    draw = ImageDraw.Draw(img)
    
    # Use larger font
    font = None
    font_size = 32
    
    # Define multiple font paths, try in priority order
    font_paths = [
        # Windows fonts
        "arial.ttf",
        "Arial.ttf", 
        "C:/Windows/Fonts/arial.ttf",
        "C:/Windows/Fonts/Arial.ttf",
        # macOS fonts
        "/System/Library/Fonts/Arial.ttf",
        "/System/Library/Fonts/Helvetica.ttc",
        # Linux fonts
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
        # More Linux font paths
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/opentype/noto/NotoSans-Regular.ttf",
    ]
    
    # Try to load font
    for font_path in font_paths:
        try:
            font = ImageFont.truetype(font_path, font_size)
            print(f"Large captcha successfully loaded font: {font_path}")
            break
        except (OSError, IOError):
            continue
    
    # If all fonts fail to load, use default font
    if font is None:
        font = ImageFont.load_default()
        font_size = 11
        print("Large captcha using default font")
    
    # Calculate text position
    try:
        bbox = draw.textbbox((0, 0), captcha_text, font=font)
        text_width = bbox[2] - bbox[0]
        text_height = bbox[3] - bbox[1]
    except:
        try:
            text_width, text_height = draw.textsize(captcha_text, font=font)
        except:
            text_width = len(captcha_text) * (font_size * 0.6)
            text_height = font_size
    
    # Calculate center position
    x = max(0, (width - text_width) // 2)
    y = max(0, (height - text_height) // 2)
    
    # Ensure text doesn't exceed image boundaries
    if x + text_width > width:
        x = width - text_width - 5
    if y + text_height > height:
        y = height - text_height - 5
    
    # Use more vibrant colors
    colors = ['#FF4757', '#2ED573', '#3742FA', '#FF6348', '#FFA502']
    text_color = random.choice(colors)
    
    # Draw text
    draw.text((x, y), captcha_text, fill=text_color, font=font)
    
    # Add interference lines
    for _ in range(3):
        x1 = random.randint(0, width)
        y1 = random.randint(0, height)
        x2 = random.randint(0, width)
        y2 = random.randint(0, height)
        line_color = random.choice(colors)
        # Use lighter colors for interference lines
        if line_color.startswith('#'):
            r = int(line_color[1:3], 16)
            g = int(line_color[3:5], 16)
            b = int(line_color[5:7], 16)
            # Increase brightness
            r = min(255, r + 80)
            g = min(255, g + 80)
            b = min(255, b + 80)
            line_color = f"#{r:02x}{g:02x}{b:02x}"
        
        draw.line([(x1, y1), (x2, y2)], fill=line_color, width=2)
    
    # Add noise points
    for _ in range(15):
        px = random.randint(0, width-1)
        py = random.randint(0, height-1)
        noise_color = random.choice(colors)
        draw.point((px, py), fill=noise_color)
    
    # Convert to base64
    buffer = io.BytesIO()
    img.save(buffer, format='PNG')
    img_str = base64.b64encode(buffer.getvalue()).decode()
    
    return f"data:image/png;base64,{img_str}"

def hash_password(password):
    """Hash password"""
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def check_password(password, hashed):
    """Verify password"""
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

def generate_qr_code(url, save_path=None, size=200):
    """Generate QR code"""
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(url)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    
    # Resize image
    img = img.resize((size, size), Image.Resampling.LANCZOS)
    
    if save_path:
        # Save to file
        img.save(save_path, 'PNG')
        return save_path
    else:
        # Convert to base64
        buffer = io.BytesIO()
        img.save(buffer, format='PNG')
        img_str = base64.b64encode(buffer.getvalue()).decode()
        return f"data:image/png;base64,{img_str}"

def get_user_email_config(user):
    """Get user's effective email configuration"""
    if user.email_preference == 'system':
        # Use system default configuration
        return SystemEmailConfig.get_default()
    elif user.email_preference == 'custom' and user.default_email_config:
        # Use user custom configuration
        return user.default_email_config
    else:
        # Fallback to system default configuration
        return SystemEmailConfig.get_default()

def get_signer_language_preference(signer_email):
    """Get email language preference (based on initiator's language settings)"""
    try:
        from flask_login import current_user
        # Prioritize initiator's (current user's) language settings
        if current_user and not current_user.is_anonymous and hasattr(current_user, 'language') and current_user.language:
            return current_user.language
    except Exception as e:
        print(f"Failed to get initiator language preference: {e}")
    
    # If initiator has no language preference, try to find user's language preference by signer email
    try:
        from models import User
        user = User.query.filter_by(email=signer_email).first()
        if user and user.language:
            return user.language
    except Exception as e:
        print(f"Failed to get signer language preference: {e}")
    
    # Finally use default language
    return 'en'

def send_email_with_config(to_email, subject, body, email_config, attachment_path=None, attachment_name=None):
    """Send email using specified email configuration (supports both old and new configuration formats)"""
    try:
        if not email_config or not email_config.smtp_server:
            return False, "Email configuration incomplete"
        
        # Create email message
        msg = MIMEMultipart('related')
        msg['From'] = f"{email_config.sender_name} <{email_config.sender_email}>"
        msg['To'] = to_email
        msg['Subject'] = subject
        
        # Add HTML content
        msg_alternative = MIMEMultipart('alternative')
        msg.attach(msg_alternative)
        
        html_part = MIMEText(body, 'html', 'utf-8')
        msg_alternative.attach(html_part)
        
        # Add attachment if provided
        if attachment_path and os.path.exists(attachment_path):
            with open(attachment_path, 'rb') as attachment:
                attachment_data = MIMEApplication(attachment.read())
                attachment_data.add_header(
                    'Content-Disposition',
                    'attachment',
                    filename=attachment_name or os.path.basename(attachment_path)
                )
                msg.attach(attachment_data)
        
        # Connect to SMTP server and send
        server = smtplib.SMTP(email_config.smtp_server, email_config.smtp_port)
        if email_config.use_tls:
            server.starttls()
        
        server.login(email_config.smtp_username, email_config.smtp_password)
        server.send_message(msg)
        server.quit()
        
        return True, "Email sent successfully"
        
    except Exception as e:
        return False, f"Email sending failed: {str(e)}"

def send_email(to_email, subject, body, email_config):
    """Send email (maintain backward compatibility)"""
    return send_email_with_config(to_email, subject, body, email_config)

def create_multilingual_signature_email_template(signer_name, document_name, signature_url, sender_name, area_info=None, language='en', assigned_areas=None):
    """Create English signature email template - flat professional design"""
    from datetime import datetime
    
    # Remove file extension, show only filename
    display_name = os.path.splitext(document_name)[0] if document_name else "Document"
    
    # English template - flat professional design
    template = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Document Signature Request</title>
            <style>
                body {{
                    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif;
                    line-height: 1.5;
                    color: #2c3e50;
                    max-width: 600px;
                    margin: 0 auto;
                    padding: 0;
                    background-color: #ffffff;
                }}
                .email-container {{
                    background: #ffffff;
                    padding: 40px 30px;
                }}
                .header {{
                    text-align: center;
                    border-bottom: 2px solid #34495e;
                    padding-bottom: 20px;
                    margin-bottom: 30px;
                }}
                .header h1 {{
                    color: #34495e;
                    margin: 0;
                    font-size: 24px;
                    font-weight: 600;
                    letter-spacing: -0.5px;
                }}
                .content {{
                    margin-bottom: 30px;
                }}
                .greeting {{
                    font-size: 16px;
                    margin-bottom: 20px;
                }}
                .document-info {{
                    background: #f8f9fa;
                    border-left: 4px solid #34495e;
                    padding: 20px;
                    margin: 20px 0;
                }}
                .document-info h3 {{
                    color: #34495e;
                    margin: 0 0 15px 0;
                    font-size: 16px;
                    font-weight: 600;
                }}
                .info-row {{
                    margin: 8px 0;
                    font-size: 14px;
                }}
                .info-label {{
                    font-weight: 600;
                    color: #34495e;
                }}
                .signature-areas {{
                    margin: 20px 0;
                }}
                .signature-areas h4 {{
                    color: #34495e;
                    margin: 0 0 10px 0;
                    font-size: 16px;
                    font-weight: 600;
                }}
                .signature-areas ul {{
                    margin: 10px 0;
                    padding-left: 20px;
                }}
                .signature-areas li {{
                    margin: 5px 0;
                    font-size: 14px;
                }}
                .cta-section {{
                    text-align: center;
                    margin: 30px 0;
                }}
                .button {{
                    display: inline-block;
                    background: #34495e;
                    color: #ffffff !important;
                    padding: 16px 32px;
                    text-decoration: none;
                    font-weight: 600;
                    font-size: 16px;
                    border: none;
                    transition: background-color 0.2s ease;
                }}
                .button:hover {{
                    background: #2c3e50;
                    color: #ffffff !important;
                }}
                .instructions {{
                    background: #f8f9fa;
                    border-left: 4px solid #34495e;
                    padding: 20px;
                    margin: 20px 0;
                }}
                .instructions h4 {{
                    color: #34495e;
                    margin: 0 0 15px 0;
                    font-size: 16px;
                    font-weight: 600;
                }}
                .instructions ul {{
                    margin: 10px 0;
                    padding-left: 20px;
                }}
                .instructions li {{
                    margin: 8px 0;
                    font-size: 14px;
                }}
                .footer {{
                    border-top: 1px solid #e9ecef;
                    padding-top: 20px;
                    margin-top: 30px;
                    font-size: 12px;
                    color: #6c757d;
                    text-align: center;
                }}
            </style>
        </head>
        <body>
            <div class="email-container">
                <div class="header">
                    <h1>Document Signature Request</h1>
                </div>
                
                <div class="content">
                    <div class="greeting">
                        <p>Dear <strong>{signer_name or 'Signer'}</strong>,</p>
                        <p>{sender_name} has requested your electronic signature on the following document:</p>
                    </div>
                    
                    <div class="cta-section">
                        <a href="{signature_url}" class="button">Sign Document</a>
                    </div>
                    
                    <div class="document-info">
                        <h3>Document Information</h3>
                        <div class="info-row">
                            <span class="info-label">Document Name:</span> {display_name}
                        </div>
                        <div class="info-row">
                            <span class="info-label">Initiator:</span> {sender_name}
                        </div>
                        <div class="info-row">
                            <span class="info-label">Request Time:</span> {get_beijing_time_display_en()}
                        </div>
                        {f'<div class="info-row"><span class="info-label">Signature Area:</span> {area_info}</div>' if area_info else ''}
                    </div>
                    
                    {f'''
                    <div class="signature-areas">
                        <h4>Your Signature Areas</h4>
                        <ul>
                            {''.join([f'<li><strong>{area["label"]}</strong> - Page {area["page_num"]}</li>' for area in assigned_areas])}
                        </ul>
                    </div>
                    ''' if assigned_areas and len(assigned_areas) > 1 else ''}
                    
                    <div class="instructions">
                        <h4>Important Notes</h4>
                        <ul>
                            <li>Ensure you are in a secure environment when signing</li>
                            <li>After signing, the document will be automatically saved</li>
                            <li>Contact the document initiator if you have any questions</li>
                        </ul>
                    </div>
                </div>
                
                <div class="footer">
                    <p>This is an automated message from DocSign System. Please do not reply.</p>
                    <p>If you did not expect this email, please ignore it.</p>
                </div>
            </div>
        </body>
        </html>
        """
    
    return template

def create_sequential_signature_email_template(signer_name, document_name, signature_url, sender_name, current_step, total_steps, assigned_areas=None):
    """Create sequential signature English email template - flat professional design"""
    from datetime import datetime
    
    # Remove file extension, show only filename
    display_name = os.path.splitext(document_name)[0] if document_name else "Document"
    
    template = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Sequential Document Signature Request</title>
        <style>
            body {{
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif;
                line-height: 1.5;
                color: #2c3e50;
                max-width: 600px;
                margin: 0 auto;
                padding: 0;
                background-color: #ffffff;
            }}
            .email-container {{
                background: #ffffff;
                padding: 40px 30px;
            }}
            .header {{
                text-align: center;
                border-bottom: 2px solid #34495e;
                padding-bottom: 20px;
                margin-bottom: 30px;
            }}
            .header h1 {{
                color: #34495e;
                margin: 0;
                font-size: 24px;
                font-weight: 600;
                letter-spacing: -0.5px;
            }}
            .content {{
                margin-bottom: 30px;
            }}
            .greeting {{
                font-size: 16px;
                margin-bottom: 20px;
            }}
            .document-info {{
                background: #f8f9fa;
                border-left: 4px solid #34495e;
                padding: 20px;
                margin: 20px 0;
            }}
            .document-info h3 {{
                color: #34495e;
                margin: 0 0 15px 0;
                font-size: 16px;
                font-weight: 600;
            }}
            .info-row {{
                margin: 8px 0;
                font-size: 14px;
            }}
            .info-label {{
                font-weight: 600;
                color: #34495e;
            }}
            .step-info {{
                background: #f8f9fa;
                border-left: 4px solid #e74c3c;
                padding: 20px;
                margin: 20px 0;
            }}
            .step-info h4 {{
                color: #e74c3c;
                margin: 0 0 15px 0;
                font-size: 16px;
                font-weight: 600;
            }}
            .step-details {{
                margin: 10px 0;
                font-size: 14px;
            }}
            .signature-areas {{
                margin: 20px 0;
            }}
            .signature-areas h4 {{
                color: #34495e;
                margin: 0 0 10px 0;
                font-size: 16px;
                font-weight: 600;
            }}
            .signature-areas ul {{
                margin: 10px 0;
                padding-left: 20px;
            }}
            .signature-areas li {{
                margin: 5px 0;
                font-size: 14px;
            }}
            .cta-section {{
                text-align: center;
                margin: 30px 0;
            }}
            .button {{
                display: inline-block;
                background: #34495e;
                color: #ffffff !important;
                padding: 16px 32px;
                text-decoration: none;
                font-weight: 600;
                font-size: 16px;
                border: none;
                transition: background-color 0.2s ease;
            }}
            .button:hover {{
                background: #2c3e50;
                color: #ffffff !important;
            }}
            .instructions {{
                background: #f8f9fa;
                border-left: 4px solid #34495e;
                padding: 20px;
                margin: 20px 0;
            }}
            .instructions h4 {{
                color: #34495e;
                margin: 0 0 15px 0;
                font-size: 16px;
                font-weight: 600;
            }}
            .instructions ul {{
                margin: 10px 0;
                padding-left: 20px;
            }}
            .instructions li {{
                margin: 8px 0;
                font-size: 14px;
            }}
            .footer {{
                border-top: 1px solid #e9ecef;
                padding-top: 20px;
                margin-top: 30px;
                font-size: 12px;
                color: #6c757d;
                text-align: center;
            }}
        </style>
    </head>
    <body>
        <div class="email-container">
            <div class="header">
                <h1>Sequential Document Signature Request</h1>
            </div>
            
            <div class="content">
                <div class="greeting">
                    <p>Dear <strong>{signer_name or 'Signer'}</strong>,</p>
                    <p>{sender_name} has requested your electronic signature on the following document:</p>
                </div>
                
                <div class="cta-section">
                    <a href="{signature_url}" class="button">Sign Document Now</a>
                </div>
                
                <div class="step-info">
                    <h4>Sequential Signature Process</h4>
                    <div class="step-details">
                        <strong>Current Step:</strong> {current_step} of {total_steps}
                    </div>
                    <div class="step-details">
                        <strong>Your Position:</strong> You are the {current_step}{'st' if current_step == 1 else 'nd' if current_step == 2 else 'rd' if current_step == 3 else 'th'} signer in the sequence.
                    </div>
                    <div class="step-details">
                        <strong>Next Steps:</strong> After you complete your signature, the next signer will be automatically notified.
                    </div>
                </div>
                
                <div class="document-info">
                    <h3>Document Information</h3>
                    <div class="info-row">
                        <span class="info-label">Document Name:</span> {display_name}
                    </div>
                    <div class="info-row">
                        <span class="info-label">Initiator:</span> {sender_name}
                    </div>
                    <div class="info-row">
                        <span class="info-label">Request Time:</span> {get_beijing_time_display_en()}
                    </div>
                </div>
                
                {f'''
                <div class="signature-areas">
                    <h4>Your Signature Areas</h4>
                    <ul>
                        {''.join([f'<li><strong>{area["label"]}</strong> - Page {area["page_num"]}</li>' for area in assigned_areas])}
                    </ul>
                </div>
                ''' if assigned_areas and len(assigned_areas) > 1 else ''}
                
                <div class="instructions">
                    <h4>Important Notes</h4>
                    <ul>
                        <li>This is a sequential signature process - please complete your signature promptly</li>
                        <li>The next signer will be notified automatically after you sign</li>
                        <li>Contact the document initiator if you have any questions</li>
                    </ul>
                </div>
            </div>
            
            <div class="footer">
                <p>This is an automated message from DocSign System. Please do not reply.</p>
                <p>If you did not expect this email, please ignore it.</p>
            </div>
        </div>
    </body>
    </html>
    """
    
    return template

def create_signature_email_template(signer_name, document_name, signature_url, sender_name, area_info=None, language='en'):
    """Create signature email template"""
    from datetime import datetime
    
    # Remove file extension, show only filename
    display_name = os.path.splitext(document_name)[0] if document_name else "Document"
    
    template = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Document Signature Request</title>
        <style>
            body {{
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif;
                line-height: 1.5;
                color: #2c3e50;
                max-width: 600px;
                margin: 0 auto;
                padding: 0;
                background-color: #ffffff;
            }}
            .email-container {{
                background: #ffffff;
                padding: 40px 30px;
            }}
            .header {{
                text-align: center;
                border-bottom: 2px solid #34495e;
                padding-bottom: 20px;
                margin-bottom: 30px;
            }}
            .header h1 {{
                color: #34495e;
                margin: 0;
                font-size: 24px;
                font-weight: 600;
                letter-spacing: -0.5px;
            }}
            .content {{
                margin-bottom: 30px;
            }}
            .greeting {{
                font-size: 16px;
                margin-bottom: 20px;
            }}
            .document-info {{
                background: #f8f9fa;
                border-left: 4px solid #34495e;
                padding: 20px;
                margin: 20px 0;
            }}
            .document-info h3 {{
                color: #34495e;
                margin: 0 0 15px 0;
                font-size: 16px;
                font-weight: 600;
            }}
            .info-row {{
                margin: 8px 0;
                font-size: 14px;
            }}
            .info-label {{
                font-weight: 600;
                color: #34495e;
            }}
            .cta-section {{
                text-align: center;
                margin: 30px 0;
            }}
            .button {{
                display: inline-block;
                background: #34495e;
                color: #ffffff !important;
                padding: 16px 32px;
                text-decoration: none;
                font-weight: 600;
                font-size: 16px;
                border: none;
                transition: background-color 0.2s ease;
            }}
            .button:hover {{
                background: #2c3e50;
                color: #ffffff !important;
            }}
            .instructions {{
                background: #f8f9fa;
                border-left: 4px solid #34495e;
                padding: 20px;
                margin: 20px 0;
            }}
            .instructions h4 {{
                color: #34495e;
                margin: 0 0 15px 0;
                font-size: 16px;
                font-weight: 600;
            }}
            .instructions ul {{
                margin: 10px 0;
                padding-left: 20px;
            }}
            .instructions li {{
                margin: 8px 0;
                font-size: 14px;
            }}
            .footer {{
                border-top: 1px solid #e9ecef;
                padding-top: 20px;
                margin-top: 30px;
                font-size: 12px;
                color: #6c757d;
                text-align: center;
            }}
        </style>
    </head>
    <body>
        <div class="email-container">
            <div class="header">
                <h1>Document Signature Request</h1>
            </div>
            
            <div class="content">
                <div class="greeting">
                    <p>Dear <strong>{signer_name or 'Signer'}</strong>,</p>
                    <p>{sender_name} has requested your electronic signature on the following document:</p>
                </div>
                
                <div class="cta-section">
                    <a href="{signature_url}" class="button">Sign Document</a>
                </div>
                
                <div class="document-info">
                    <h3>Document Information</h3>
                    <div class="info-row">
                        <span class="info-label">Document Name:</span> {display_name}
                    </div>
                    <div class="info-row">
                        <span class="info-label">Initiator:</span> {sender_name}
                    </div>
                    <div class="info-row">
                        <span class="info-label">Request Time:</span> {get_beijing_time_display_en()}
                    </div>
                    {f'<div class="info-row"><span class="info-label">Signature Area:</span> {area_info}</div>' if area_info else ''}
                </div>
                
                <div class="instructions">
                    <h4>Important Notes</h4>
                    <ul>
                        <li>Ensure you are in a secure environment when signing</li>
                        <li>After signing, the document will be automatically saved</li>
                        <li>Contact the document initiator if you have any questions</li>
                    </ul>
                </div>
            </div>
            
            <div class="footer">
                <p>This is an automated message from DocSign System. Please do not reply.</p>
                <p>If you did not expect this email, please ignore it.</p>
            </div>
        </div>
    </body>
    </html>
    """
    
    return template

def validate_captcha(user_captcha):
    """Validate captcha（一次性消费：无论成败，验证码立即失效，必须刷新）

    修复：原实现失败时不失效，配合无速率限制可重放同一验证码无限次
    猜测密码 → 暴力破解。所有失败分支都会重新渲染页面并重新生成验证码，
    不影响正常流程。
    """
    stored_captcha = session.pop('captcha', None)
    if not stored_captcha:
        return False
    
    # Captcha is case-insensitive, but this is a numeric captcha
    return user_captcha == stored_captcha

def convert_area_percent_to_pdf_rect(page, x_percent, y_percent, width_percent, height_percent):
    """
    将前端百分比坐标（基于预览图，即 page.rect 显示坐标系）转换为 PDF 插入矩形。
    预览图与 page.rect 一致，保证所见即所得。
    """
    import fitz

    pw = page.rect.width
    ph = page.rect.height
    display_rect = fitz.Rect(
        (x_percent / 100) * pw,
        (y_percent / 100) * ph,
        ((x_percent + width_percent) / 100) * pw,
        ((y_percent + height_percent) / 100) * ph,
    )
    if page.rotation == 0:
        insert_rect = display_rect
    else:
        insert_rect = display_rect * page.derotation_matrix
    return insert_rect.x0, insert_rect.y0, insert_rect.width, insert_rect.height


def normalize_pdf_pages(pdf_path):
    """上传时将页面旋转烘焙进内容，统一 rotation=0，避免坐标系混乱"""
    import fitz
    import tempfile
    import shutil

    doc = fitz.open(pdf_path)
    if not any(page.rotation != 0 for page in doc):
        doc.close()
        return

    for page in doc:
        if page.rotation != 0:
            page.remove_rotation()

    pdf_dir = os.path.dirname(os.path.abspath(pdf_path)) or '.'
    fd, tmp_path = tempfile.mkstemp(suffix='.pdf', dir=pdf_dir)
    os.close(fd)
    try:
        save_pdf_optimized(doc, tmp_path)
        doc.close()
        shutil.move(tmp_path, pdf_path)
    except Exception:
        doc.close()
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise

def rotate_pdf_pages(pdf_path, page_nums, degrees):
    """
    旋转 PDF 指定页面（修改页面旋转元数据）
    page_nums: 页码列表（0-based）
    degrees: 旋转角度，90=顺时针，-90=逆时针，180=翻转
    返回: {page_num: new_rotation}
    """
    import fitz
    import tempfile
    import shutil

    doc = fitz.open(pdf_path)
    result = {}
    for page_num in page_nums:
        if page_num < 0 or page_num >= len(doc):
            continue
        page = doc[page_num]
        page.set_rotation((page.rotation + degrees) % 360)
        page.remove_rotation()
        result[page_num] = 0

    # 全量保存不能直接覆盖原文件，需先写入临时文件再替换
    pdf_dir = os.path.dirname(os.path.abspath(pdf_path)) or '.'
    fd, tmp_path = tempfile.mkstemp(suffix='.pdf', dir=pdf_dir)
    os.close(fd)
    try:
        save_pdf_optimized(doc, tmp_path)
        doc.close()
        shutil.move(tmp_path, pdf_path)
    except Exception:
        doc.close()
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise

    return result

def save_pdf_optimized(doc, output_path):
    """保存 PDF 并启用压缩，减小文件体积"""
    doc.save(
        output_path,
        garbage=4,
        deflate=True,
        deflate_images=True,
        deflate_fonts=True,
        clean=True,
    )

def _find_rgba_content_bbox(image):
    """获取非透明像素边界"""
    if image.mode != 'RGBA':
        image = image.convert('RGBA')
    return image.split()[3].getbbox()

def prepare_signature_image_for_pdf(image, max_edge_px=1200):
    """
    裁剪透明空白区域并压缩签名图片，避免整页 PNG 嵌入导致 PDF 膨胀。
    返回 (image_bytes, crop_box)，crop_box 为 (left, top, right, bottom, orig_w, orig_h)。
    """
    import io
    from PIL import Image

    if image.mode != 'RGBA':
        image = image.convert('RGBA')

    bbox = _find_rgba_content_bbox(image)
    if not bbox:
        return None, None

    orig_w, orig_h = image.size
    padding = max(2, int(min(orig_w, orig_h) * 0.004))
    left = max(0, bbox[0] - padding)
    top = max(0, bbox[1] - padding)
    right = min(orig_w, bbox[2] + padding)
    bottom = min(orig_h, bbox[3] + padding)

    cropped = image.crop((left, top, right, bottom))
    cw, ch = cropped.size
    max_edge = max(cw, ch)
    if max_edge > max_edge_px:
        scale = max_edge_px / max_edge
        cropped = cropped.resize(
            (max(1, int(cw * scale)), max(1, int(ch * scale))),
            Image.Resampling.LANCZOS
        )

    buf = io.BytesIO()
    cropped.save(buf, format='PNG', optimize=True, compress_level=9)
    crop_box = (left, top, right, bottom, orig_w, orig_h)
    return buf.getvalue(), crop_box

def insert_image_signature_on_pdf_page(page, signature_data, pdf_x, pdf_y, pdf_width, pdf_height):
    """将 draw / free_page 类型的手写图层插入 PDF 页面"""
    import base64
    import io
    import fitz
    from PIL import Image

    if signature_data.get('type') not in ('draw', 'free_page'):
        return False

    image_data = signature_data.get('data', '')
    if not image_data:
        return False

    if image_data.startswith('data:image/png;base64,'):
        image_data = image_data.split(',', 1)[1]
    elif image_data.startswith('data:image/jpeg;base64,'):
        image_data = image_data.split(',', 1)[1]

    image_bytes = base64.b64decode(image_data)
    image = Image.open(io.BytesIO(image_bytes))

    prepared_bytes, crop_box = prepare_signature_image_for_pdf(image)
    if not prepared_bytes:
        return False

    if crop_box:
        left, top, right, bottom, orig_w, orig_h = crop_box
        crop_x_frac = left / orig_w
        crop_y_frac = top / orig_h
        crop_w_frac = (right - left) / orig_w
        crop_h_frac = (bottom - top) / orig_h

        insert_x = pdf_x + crop_x_frac * pdf_width
        insert_y = pdf_y + crop_y_frac * pdf_height
        insert_w = crop_w_frac * pdf_width
        insert_h = crop_h_frac * pdf_height
    else:
        insert_x, insert_y, insert_w, insert_h = pdf_x, pdf_y, pdf_width, pdf_height

    rect = fitz.Rect(insert_x, insert_y, insert_x + insert_w, insert_y + insert_h)
    page.insert_image(rect, stream=prepared_bytes, overlay=True)
    return True

def merge_partial_signatures(session_id, output_path=None):
    """Merge partially signed documents"""
    try:
        from models import SignatureSession, Signature, SignatureArea
        import fitz  # PyMuPDF
        from PIL import Image
        import io
        import os
        import json
        import base64
        
        # Get signature session
        signature_session = SignatureSession.query.filter_by(id=session_id).first()
        if not signature_session:
            raise Exception("Signature session does not exist")
        
        # Build rotation map from stored pages info
        rotation_map = {}
        for page_info in signature_session.pages:
            rotation_map[page_info['page_num']] = page_info.get('rotation', 0)

        # Get original PDF file path
        original_pdf_path = os.path.join('uploads', signature_session.unique_filename)
        if not os.path.exists(original_pdf_path):
            print(f"Original PDF file does not exist: {original_pdf_path}")
            raise Exception("Original PDF file does not exist")
        
        # Open original PDF
        doc = fitz.open(original_pdf_path)
        
        # Get all signed areas
        signed_signatures = Signature.query.filter_by(session_id=session_id).all()
        
        if not signed_signatures:
            raise Exception("No signed areas found")
        
        print(f"Found {len(signed_signatures)} signed areas")
        
        # Group signatures by page
        page_signatures = {}
        for signature in signed_signatures:
            # Get signature area information
            area = SignatureArea.query.filter_by(id=signature.area_id).first()
            if not area:
                continue
                
            page_num = area.page_num
            if page_num not in page_signatures:
                page_signatures[page_num] = []
            
            page_signatures[page_num].append({
                'signature': signature,
                'area': area
            })
        
        # Add signatures to each page
        for page_num, signatures in page_signatures.items():
            if page_num >= len(doc):
                continue
                
            page = doc[page_num]
            print(f"Processing page {page_num + 1}, {len(signatures)} signatures")
            
            for sig_info in signatures:
                signature = sig_info['signature']
                area = sig_info['area']
                
                print(f"  - Processing signature: {signature.signer_name} in area {area.label or 'Unnamed'} (ID: {area.id})")
                print(f"  - Area coordinates: x={area.x:.1f}%, y={area.y:.1f}%, w={area.width:.1f}%, h={area.height:.1f}%")
                
                try:
                    # Decode signature data (JSON format)
                    signature_data = json.loads(signature.signature_data)
                    
                    if signature_data['type'] in ('draw', 'free_page'):
                        pdf_page_rect = page.rect
                        pdf_x, pdf_y, pdf_width, pdf_height = convert_area_percent_to_pdf_rect(
                            page, area.x, area.y, area.width, area.height
                        )
                        if insert_image_signature_on_pdf_page(
                            page, signature_data, pdf_x, pdf_y, pdf_width, pdf_height
                        ):
                            print(f"  - Added signature: {signature.signer_name} in area {area.label or 'Unnamed'}")
                        continue
                    elif signature_data['type'] == 'date':
                        # Process date signature
                        date_text = signature_data['display']
                        
                        # Get PDF page dimensions
                        pdf_x, pdf_y, pdf_width, pdf_height = convert_area_percent_to_pdf_rect(
                            page, area.x, area.y, area.width, area.height
                        )
                        
                        # Fixed font size of 10pt
                        font_size = 10
                        
                        # Calculate precise center position for text
                        # Horizontal centering: consider text width
                        text_width = len(date_text) * font_size * 0.6  # Estimate text width
                        text_x = pdf_x + (pdf_width - text_width) / 2
                        
                        # Vertical centering: consider font height
                        text_height = font_size * 1.2  # Estimate text height
                        text_y = pdf_y + (pdf_height - text_height) / 2 + text_height * 0.8  # Fine-tune vertical position
                        
                        page.insert_text(
                            (text_x, text_y),  # Use centered coordinates
                            date_text,
                            fontsize=font_size,
                            color=(0.4, 0.4, 0.4),  # Dark gray
                            fontname="Times-Italic"  # Italic Times New Roman
                        )
                        
                        print(f"  - Added date signature: {signature.signer_name} - {date_text} centered position: ({text_x:.1f}, {text_y:.1f})")
                        continue
                    else:
                        print(f"  - Unknown signature type: {signature_data.get('type', 'unknown')}")
                        continue
                    
                except Exception as e:
                    print(f"  - Failed to add signature: {e}")
                    continue
        
        # Generate output filename
        if not output_path:
            timestamp = get_beijing_timestamp()
            output_filename = f"partial_signed_{session_id}_{timestamp}.pdf"
            output_path = os.path.join('output', session_id, output_filename)
        
        # Ensure output directory exists
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        # Save merged PDF
        save_pdf_optimized(doc, output_path)
        doc.close()
        
        print(f"Partially signed document saved to: {output_path}")
        return output_path
        
    except Exception as e:
        print(f"Failed to merge partially signed documents: {e}")
        raise e

def create_signature_completion_email_template(initiator_name, document_name, signer_name, completion_time, signature_type, total_signers=None, completed_signers=None, attachment_attached=True):
    """Create signature completion notification email template - flat professional design"""
    from datetime import datetime
    
    # Remove file extension, show only filename
    display_name = os.path.splitext(document_name)[0] if document_name else "Document"
    
    # Determine completion message based on signature type
    if signature_type == 'single':
        completion_message = f"<strong>{signer_name}</strong> has successfully completed the signature on your document."
    elif signature_type == 'distribute':
        completion_message = f"<strong>{signer_name}</strong> has successfully completed their signature on your document."
    elif signature_type == 'collaborative':
        if completed_signers and total_signers:
            completion_message = f"All <strong>{total_signers}</strong> signers have completed the collaborative signature process."
        else:
            completion_message = f"<strong>{signer_name}</strong> has completed their part of the collaborative signature."
    elif signature_type == 'sequential':
        if completed_signers and total_signers:
            completion_message = f"All <strong>{total_signers}</strong> signers have completed the sequential signature process."
        else:
            completion_message = f"<strong>{signer_name}</strong> has completed their step in the sequential signature process."
    else:
        completion_message = f"<strong>{signer_name}</strong> has successfully completed the signature on your document."
    
    # Progress information for multi-signer types
    progress_info = ""
    if signature_type in ['collaborative', 'sequential'] and completed_signers and total_signers:
        progress_info = f"""
        <div class="progress-info">
            <h4>Signature Progress</h4>
            <div class="progress-details">
                <strong>Completed:</strong> {completed_signers} of {total_signers} signers
            </div>
            <div class="progress-details">
                <strong>Status:</strong> {'Fully Completed' if completed_signers == total_signers else 'In Progress'}
            </div>
        </div>
        """
    
    # 附件说明：PDF 生成失败时不再谎称"已附上"（修复误导性通知）
    if attachment_attached:
        attachment_info = """
        <div class="attachment-info">
            <h4>📎 Document Attachment</h4>
            <p>The completed and signed PDF document is attached to this email for your records.</p>
        </div>
        """
    else:
        attachment_info = """
        <div class="attachment-info">
            <h4>📎 Document Attachment</h4>
            <p>The signed PDF could not be generated automatically. Please view and download it from the session status page.</p>
        </div>
        """
    
    template = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Signature Completion Notification</title>
        <style>
            body {{
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif;
                line-height: 1.5;
                color: #2c3e50;
                max-width: 600px;
                margin: 0 auto;
                padding: 0;
                background-color: #ffffff;
            }}
            .email-container {{
                background: #ffffff;
                padding: 40px 30px;
            }}
            .header {{
                text-align: center;
                border-bottom: 2px solid #28a745;
                padding-bottom: 20px;
                margin-bottom: 30px;
            }}
            .header h1 {{
                color: #28a745;
                margin: 0;
                font-size: 24px;
                font-weight: 600;
                letter-spacing: -0.5px;
            }}
            .success-icon {{
                font-size: 48px;
                color: #28a745;
                margin-bottom: 15px;
            }}
            .content {{
                margin-bottom: 30px;
            }}
            .greeting {{
                font-size: 16px;
                margin-bottom: 20px;
            }}
            .completion-message {{
                background: #d4edda;
                border-left: 4px solid #28a745;
                padding: 20px;
                margin: 20px 0;
                border-radius: 4px;
            }}
            .completion-message h3 {{
                color: #155724;
                margin: 0 0 15px 0;
                font-size: 18px;
                font-weight: 600;
            }}
            .document-info {{
                background: #f8f9fa;
                border-left: 4px solid #34495e;
                padding: 20px;
                margin: 20px 0;
            }}
            .document-info h3 {{
                color: #34495e;
                margin: 0 0 15px 0;
                font-size: 16px;
                font-weight: 600;
            }}
            .info-row {{
                margin: 8px 0;
                font-size: 14px;
            }}
            .info-label {{
                font-weight: 600;
                color: #34495e;
            }}
            .progress-info {{
                background: #e3f2fd;
                border-left: 4px solid #2196f3;
                padding: 20px;
                margin: 20px 0;
            }}
            .progress-info h4 {{
                color: #1976d2;
                margin: 0 0 15px 0;
                font-size: 16px;
                font-weight: 600;
            }}
            .progress-details {{
                margin: 8px 0;
                font-size: 14px;
            }}
            .attachment-info {{
                background: #fff3cd;
                border-left: 4px solid #ffc107;
                padding: 20px;
                margin: 20px 0;
            }}
            .attachment-info h4 {{
                color: #856404;
                margin: 0 0 15px 0;
                font-size: 16px;
                font-weight: 600;
            }}
            .footer {{
                border-top: 1px solid #e9ecef;
                padding-top: 20px;
                margin-top: 30px;
                font-size: 12px;
                color: #6c757d;
                text-align: center;
            }}
        </style>
    </head>
    <body>
        <div class="email-container">
            <div class="header">
                <div class="success-icon">✓</div>
                <h1>Signature Completion Notification</h1>
            </div>
            
            <div class="content">
                <div class="greeting">
                    <p>Dear <strong>{initiator_name}</strong>,</p>
                </div>
                
                <div class="completion-message">
                    <h3>Signature Completed Successfully</h3>
                    <p>{completion_message}</p>
                </div>
                
                <div class="document-info">
                    <h3>Document Information</h3>
                    <div class="info-row">
                        <span class="info-label">Document:</span> {display_name}
                    </div>
                    <div class="info-row">
                        <span class="info-label">Completed by:</span> {signer_name}
                    </div>
                    <div class="info-row">
                        <span class="info-label">Completion Time:</span> {completion_time}
                    </div>
                    <div class="info-row">
                        <span class="info-label">Signature Type:</span> {signature_type.title()}
                    </div>
                </div>
                
                {progress_info}
                
                {attachment_info}
            </div>
            
            <div class="footer">
                <p>This is an automated notification from TPC Docs-Sign System.</p>
                <p>If you have any questions, please contact our support team.</p>
            </div>
        </div>
    </body>
    </html>
    """
    
    return template

def generate_signed_pdf_for_email(session_id, signer_filter=None):
    """Generate signed PDF for email attachment"""
    try:
        import fitz  # PyMuPDF
        from PIL import Image
        import io
        import base64
        import json
        import time
        from models import SignatureSession, Signature, SignatureArea
        
        print(f"Generating PDF for email attachment - session: {session_id}, signer: {signer_filter}")
        
        signature_session = SignatureSession.query.filter_by(id=session_id).first()
        if not signature_session:
            print(f"Signature session not found: {session_id}")
            return None

        if not signer_filter:
            return merge_partial_signatures(session_id)
        
        # 页面旋转信息
        rotation_map = {}
        for page_info in signature_session.pages:
            rotation_map[page_info['page_num']] = page_info.get('rotation', 0)

        # 查找原始PDF文件
        original_pdf_path = os.path.join('uploads', signature_session.unique_filename)
        if not os.path.exists(original_pdf_path):
            print(f"原始PDF文件不存在: {original_pdf_path}")
            return None
            
        print(f"生成邮件附件PDF，原始文件: {original_pdf_path}")
        doc = fitz.open(original_pdf_path)
        
        # 获取签名和签名区域
        signatures_query = Signature.query.filter_by(session_id=session_id)
        if signer_filter:
            signatures_query = signatures_query.filter_by(signer_name=signer_filter)
        
        signatures = signatures_query.all()
        signature_areas = SignatureArea.query.filter_by(session_id=session_id).all()
        
        # 创建区域ID到签名的映射
        area_signatures = {sig.area_id: sig for sig in signatures}
        
        # 处理每个签名区域（单条失败隔离：一条坏数据不再让整个附件生成失败）
        for area in signature_areas:
            if area.id not in area_signatures:
                continue
            if area.page_num >= len(doc):
                print(f"  - 区域页码越界，跳过: page {area.page_num}")
                continue
            
            try:
                signature = area_signatures[area.id]
                signature_data = json.loads(signature.signature_data)
                
                # 获取对应页面
                page = doc[area.page_num]
                pdf_x, pdf_y, pdf_width, pdf_height = convert_area_percent_to_pdf_rect(
                    page, area.x, area.y, area.width, area.height
                )
                
                if signature_data['type'] in ('draw', 'free_page'):
                    if insert_image_signature_on_pdf_page(
                        page, signature_data, pdf_x, pdf_y, pdf_width, pdf_height
                    ):
                        print(f"  - 已插入签名图层: page {area.page_num}, type={signature_data['type']}")
                    
                elif signature_data['type'] == 'date':
                    # 处理日期签名
                    date_text = signature_data['display']
                    
                    # 固定字体大小为10号
                    font_size = 10
                    
                    # 计算文本的精确居中位置
                    text_width = len(date_text) * font_size * 0.6
                    text_x = pdf_x + (pdf_width - text_width) / 2
                    text_height = font_size * 1.2
                    text_y = pdf_y + (pdf_height - text_height) / 2 + text_height * 0.8
                    
                    page.insert_text(
                        (text_x, text_y),
                        date_text,
                        fontsize=font_size,
                        color=(0.4, 0.4, 0.4),
                        fontname="Times-Italic"
                    )
            except Exception as e:
                print(f"  - 处理签名失败，已跳过: {e}")
                continue
        
        # 生成邮件附件PDF文件名
        import uuid as _uuid
        timestamp = f"{int(time.time())}_{_uuid.uuid4().hex[:8]}"  # 加随机后缀，防同秒并发覆盖
        if signer_filter:
            email_filename = f"{session_id}_email_attachment_{signer_filter}_{timestamp}.pdf"
        else:
            email_filename = f"{session_id}_email_attachment_{timestamp}.pdf"
        
        email_pdf_path = os.path.join('output', session_id, email_filename)
        
        # 确保输出目录存在
        os.makedirs(os.path.dirname(email_pdf_path), exist_ok=True)
        
        # 保存PDF
        save_pdf_optimized(doc, email_pdf_path)
        doc.close()
        
        print(f"邮件附件PDF已生成: {email_pdf_path}")
        return email_pdf_path
        
    except Exception as e:
        print(f"生成邮件附件PDF失败: {e}")
        import traceback
        traceback.print_exc()
        return None

def send_signature_completion_notification(session_id, signer_name, signature_type, email_config=None):
    """Send signature completion notification email to initiator"""
    try:
        from models import SignatureSession, User, DistributionRecord, Signature
        
        print(f"Starting signature completion notification for session: {session_id}")
        
        # 获取签名会话信息
        signature_session = SignatureSession.query.filter_by(id=session_id).first()
        if not signature_session:
            print(f"Signature session not found: {session_id}")
            return False
        
        print(f"Found signature session: {signature_session.session_name}")
        
        # 获取发起人信息
        initiator = User.query.get(signature_session.user_id)
        if not initiator or not initiator.email:
            print(f"Initiator not found or no email: {signature_session.user_id}")
            return False
        
        print(f"Found initiator: {initiator.username} ({initiator.email})")
        
        # 获取邮件配置
        if not email_config:
            email_config = get_user_email_config(initiator)
            if not email_config:
                email_config = SystemEmailConfig.get_default()
        
        if not email_config:
            print("No email configuration available")
            return False
        
        print(f"Using email config: {email_config.sender_name} <{email_config.sender_email}>")
        
        # 获取文档名称和完成时间
        from timezone_utils import get_beijing_datetime_str
        
        # 获取文档显示名称（复制app.py中的逻辑）
        def get_document_display_name(signature_session):
            """获取文档的显示名称"""
            if not signature_session:
                return "文档"
            
            # 如果filename是"pdf"，尝试从unique_filename中提取
            if signature_session.filename == 'pdf' and signature_session.unique_filename:
                # unique_filename格式: session_id_原始文件名
                parts = signature_session.unique_filename.split('_', 1)
                if len(parts) > 1:
                    # 获取原始文件名部分，去掉扩展名
                    original_name = os.path.splitext(parts[1])[0]
                    if original_name and original_name != 'pdf':
                        return original_name
            
            # 如果filename不是"pdf"，直接使用
            if signature_session.filename and signature_session.filename != 'pdf':
                return os.path.splitext(signature_session.filename)[0]
            
            # 最后的回退选项
            return signature_session.session_name or "文档"
        
        document_name = get_document_display_name(signature_session)
        completion_time = get_beijing_datetime_str()
        
        # 计算签名进度信息
        total_signers = None
        completed_signers = None
        
        if signature_type in ['collaborative', 'sequential']:
            # 获取总签名人数
            if signature_type == 'collaborative':
                total_signers = len(signature_session.distributions)
            elif signature_type == 'sequential':
                total_signers = len(signature_session.distributions)
            
            # 获取已完成签名人数（统计不同的签名人数量）
            from models import db
            completed_signers = db.session.query(Signature.signer_name).filter_by(session_id=session_id).distinct().count()
        
        # 生成带签名的PDF作为附件
        # 对于协作签名和顺序签名，应该包含所有人的签名，不传入signer_filter
        if signature_type in ['collaborative', 'sequential']:
            pdf_attachment_path = generate_signed_pdf_for_email(session_id, None)
        else:
            pdf_attachment_path = generate_signed_pdf_for_email(session_id, signer_name)
        
        # 创建邮件模板（附件生成失败时如实说明，不再谎称"已附上"）
        email_body = create_signature_completion_email_template(
            initiator_name=initiator.display_name or initiator.username,
            document_name=document_name,
            signer_name=signer_name,
            completion_time=completion_time,
            signature_type=signature_type,
            total_signers=total_signers,
            completed_signers=completed_signers,
            attachment_attached=bool(pdf_attachment_path)
        )
        
        # 创建邮件主题
        subject = f"Signature Completed - {document_name}"
        
        # 生成附件文件名
        if signature_type in ['collaborative', 'sequential']:
            attachment_name = f"{document_name}_all_signatures_completed.pdf"
        else:
            attachment_name = f"{document_name}_{signer_name}_signed.pdf"
        
        # 发送邮件
        print(f"Attempting to send email to: {initiator.email}")
        print(f"Subject: {subject}")
        print(f"PDF attachment: {pdf_attachment_path}")
        
        success, message = send_email_with_config(
            to_email=initiator.email,
            subject=subject,
            body=email_body,
            email_config=email_config,
            attachment_path=pdf_attachment_path,
            attachment_name=attachment_name
        )
        
        if success:
            print(f"✅ Signature completion notification sent successfully to {initiator.email}")
        else:
            print(f"❌ Failed to send signature completion notification: {message}")
        
        return success
        
    except Exception as e:
        print(f"Error sending signature completion notification: {e}")
        import traceback
        traceback.print_exc()
        return False

def generate_my_signature_pdf(session_id, area_id, user_email):
    """生成只包含用户自己签名的PDF"""
    try:
        import fitz  # PyMuPDF
        from PIL import Image
        import io
        import base64
        import json
        import time
        from models import SignatureSession, Signature, SignatureArea, DistributionRecord, db
        
        print(f"Generating my signature PDF - session: {session_id}, area: {area_id}, user: {user_email}")
        
        signature_session = SignatureSession.query.filter_by(id=session_id).first()
        if not signature_session:
            print(f"Signature session not found: {session_id}")
            return None
        
        # 查找原始PDF文件
        original_pdf_path = os.path.join('uploads', signature_session.unique_filename)
        if not os.path.exists(original_pdf_path):
            print(f"原始PDF文件不存在: {original_pdf_path}")
            return None
            
        print(f"生成我的签名PDF，原始文件: {original_pdf_path}")
        doc = fitz.open(original_pdf_path)
        
        # 创建旋转角度映射
        rotation_map = {}
        for page_info in signature_session.pages:
            rotation_map[page_info['page_num']] = page_info.get('rotation', 0)
        
        # 获取用户在这个区域的签名
        # 支持多种签名类型：single（无DistributionRecord）、distribute/collaborative/sequential（有DistributionRecord）
        signature = None
        
        if signature_session.signature_type == 'single':
            # 单人签名：直接查询Signature，验证session的signer_email
            signature = Signature.query.filter_by(
                session_id=session_id,
                area_id=area_id
            ).first()
            
            if signature and signature_session.signer_email != user_email:
                print(f"Single signature email mismatch: session={signature_session.signer_email}, user={user_email}")
                signature = None
        else:
            # 其他类型（distribute, collaborative, sequential）：通过DistributionRecord查询
            signature = db.session.query(Signature).join(
                DistributionRecord, Signature.distribution_id == DistributionRecord.id
            ).filter(
                Signature.session_id == session_id,
                Signature.area_id == area_id,
                DistributionRecord.signer_email == user_email
            ).first()
        
        if not signature:
            print(f"User signature not found - session: {session_id}, area: {area_id}, user: {user_email}, type: {signature_session.signature_type}")
            return None
        
        # 获取签名区域
        area = SignatureArea.query.get(area_id)
        if not area:
            print(f"Signature area not found: {area_id}")
            return None
        
        # 获取对应页面
        page = doc[area.page_num]
        pdf_x, pdf_y, pdf_width, pdf_height = convert_area_percent_to_pdf_rect(
            page, area.x, area.y, area.width, area.height
        )
        
        # 创建矩形区域
        rect = fitz.Rect(pdf_x, pdf_y, pdf_x + pdf_width, pdf_y + pdf_height)
        
        # 解析签名数据
        signature_data = json.loads(signature.signature_data)
        
        if signature_data['type'] in ('draw', 'free_page'):
            insert_image_signature_on_pdf_page(
                page, signature_data, pdf_x, pdf_y, pdf_width, pdf_height
            )
            
        elif signature_data['type'] == 'date':
            # 处理日期签名
            date_text = signature_data['display']
            
            # 固定字体大小为10号
            font_size = 10
            
            # 计算文本的精确居中位置
            text_width = len(date_text) * font_size * 0.6
            text_x = pdf_x + (pdf_width - text_width) / 2
            text_height = font_size * 1.2
            text_y = pdf_y + (pdf_height - text_height) / 2 + text_height * 0.8
            
            page.insert_text(
                (text_x, text_y),
                date_text,
                fontsize=font_size,
                color=(0.4, 0.4, 0.4),
                fontname="Times-Italic"
            )
        
        # 生成PDF文件名
        timestamp = int(time.time())
        my_signature_filename = f"{session_id}_my_signature_{area_id}_{timestamp}.pdf"
        my_signature_pdf_path = os.path.join('output', session_id, my_signature_filename)
        
        # 确保输出目录存在
        os.makedirs(os.path.dirname(my_signature_pdf_path), exist_ok=True)
        
        # 保存PDF
        save_pdf_optimized(doc, my_signature_pdf_path)
        doc.close()
        
        print(f"我的签名PDF已生成: {my_signature_pdf_path}")
        return my_signature_pdf_path
        
    except Exception as e:
        print(f"生成我的签名PDF失败: {e}")
        import traceback
        traceback.print_exc()
        return None

def clear_captcha():
    """Clear captcha from session"""
    session.pop('captcha', None)

def is_valid_email(email):
    """Simple email format validation"""
    import re
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None 
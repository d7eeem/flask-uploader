from flask import Flask, request, jsonify, send_from_directory, abort, session, redirect, url_for
from werkzeug.utils import secure_filename
from functools import wraps
import os
import uuid
import logging
from datetime import datetime, timedelta

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('upload_server.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

app = Flask(__name__)

# Configuration - can be overridden by environment variables
UPLOAD_DIR = os.getenv('UPLOAD_DIR', 'uploads')
MAX_FILE_SIZE = int(os.getenv('MAX_FILE_SIZE', 16 * 1024 * 1024))  # 16 MB
HOST = os.getenv('FLASK_HOST', '0.0.0.0')
PORT = int(os.getenv('FLASK_PORT', 8080))
DEBUG = os.getenv('FLASK_DEBUG', 'False').lower() == 'true'

# Simple authentication configuration from .env
AUTH_USERNAME = os.getenv('AUTH_USERNAME', 'admin')
AUTH_PASSWORD = os.getenv('AUTH_PASSWORD', 'admin123')
API_TOKEN = os.getenv('API_TOKEN', 'your-secret-api-token-change-this')

# Secret key for sessions
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'change-this-secret-key-in-production')
app.config['MAX_CONTENT_LENGTH'] = MAX_FILE_SIZE
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=24)

ALLOWED_EXTENSIONS = {
    'txt', 'md', 'json', 'log', 'csv', 'html', 'pdf', 'png', 'jpg', 'jpeg',
    'gif', 'svg', 'doc', 'docx', 'xlsx', 'pptx', 'mp4', 'mov', 'webm',
    'avi', 'zip', 'rar', 'tar', 'gz', 'ipa'
}

ALLOWED_MIMETYPES = {
    'text/plain', 'text/markdown', 'application/json', 'text/csv', 'text/html',
    'application/pdf', 'image/png', 'image/jpeg', 'image/gif', 'image/svg+xml',
    'application/msword', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    'video/mp4', 'video/quicktime', 'video/webm', 'video/x-msvideo',
    'application/zip', 'application/x-rar-compressed', 'application/x-tar',
    'application/gzip', 'application/octet-stream'
}

# Ensure the upload directory exists
base_dir = os.path.dirname(os.path.abspath(__file__))
upload_path = os.path.join(base_dir, UPLOAD_DIR)
os.makedirs(upload_path, exist_ok=True)

def allowed_file(filename):
    """Checks if the file extension is allowed."""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def generate_unique_filename(original_filename):
    """Generate a unique filename using a UUID suffix to prevent overwrites."""
    base, ext = os.path.splitext(secure_filename(original_filename))
    return f"{base}_{uuid.uuid4().hex[:8]}{ext}"

def format_file_size(size_bytes):
    """Convert bytes to human readable format"""
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024.0:
            return f"{size_bytes:.2f} {unit}"
        size_bytes /= 1024.0
    return f"{size_bytes:.2f} TB"

def check_token_auth():
    """Check if request has valid API token in Authorization header."""
    auth_header = request.headers.get('Authorization', '')
    if auth_header.startswith('Bearer '):
        token = auth_header.split(' ', 1)[1]
        return token == API_TOKEN
    return False

def login_required(f):
    """Decorator to require authentication for routes (supports both session and token)."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # Check token authentication first
        if check_token_auth():
            return f(*args, **kwargs)
        
        # Fall back to session authentication
        if 'logged_in' not in session:
            if request.accept_mimetypes.accept_html:
                return redirect(url_for('login', next=request.url))
            else:
                return jsonify({'error': 'Authentication required. Use session login or provide Authorization header with Bearer token.'}), 401
        return f(*args, **kwargs)
    return decorated_function

@app.before_request
def log_request():
    """Log incoming requests."""
    logger.info(f"{request.method} {request.path} from {request.remote_addr}")

@app.after_request
def add_security_headers(response):
    """Adds standard security headers to all responses."""
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    logger.debug(f"Response: {response.status_code}")
    return response

@app.errorhandler(413)
def too_large(e):
    """Custom error handler for HTTP 413 Payload Too Large."""
    logger.warning("File upload rejected: too large")
    return jsonify({'error': f'File too large. Maximum size is {MAX_FILE_SIZE // (1024*1024)}MB'}), 413

@app.errorhandler(404)
def not_found(e):
    """Custom 404 handler."""
    return jsonify({'error': 'Resource not found'}), 404

@app.errorhandler(500)
def internal_error(e):
    """Custom 500 handler."""
    logger.error(f"Internal server error: {e}")
    return jsonify({'error': 'Internal server error'}), 500

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Login page and authentication handler."""
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        
        if username == AUTH_USERNAME and password == AUTH_PASSWORD:
            session['logged_in'] = True
            session.permanent = True
            logger.info(f"Successful login from {request.remote_addr}")
            
            next_page = request.args.get('next')
            if next_page:
                return redirect(next_page)
            return redirect(url_for('list_files'))
        else:
            logger.warning(f"Failed login attempt from {request.remote_addr}")
            return """
            <!DOCTYPE html>
            <html>
            <head>
                <title>Login Failed</title>
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <style>
                    body { font-family: "Fira Code", monospace; margin: 20px; text-align: center; }
                    .error { color: #d32f2f; margin: 20px; }
                </style>
            </head>
            <body>
                <h1>Login Failed</h1>
                <p class="error">Invalid username or password</p>
                <a href="/login">Try Again</a>
            </body>
            </html>
            """, 401
    
    # GET request - show login form
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Login - File Upload Server</title>
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
            body { 
                font-family: "Fira Code", monospace; 
                margin: 20px; 
                display: flex; 
                justify-content: center; 
                align-items: center; 
                min-height: 100vh;
                background-color: #f5f5f5;
            }
            .login-container {
                background: white;
                padding: 40px;
                border-radius: 8px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                width: 100%;
                max-width: 400px;
            }
            h1 { color: #333; margin-bottom: 30px; text-align: center; }
            .form-group { margin-bottom: 20px; }
            label { display: block; margin-bottom: 5px; color: #555; font-weight: bold; }
            input[type="text"], input[type="password"] {
                width: 100%;
                padding: 10px;
                border: 2px solid #ddd;
                border-radius: 4px;
                font-size: 14px;
                font-family: inherit;
                box-sizing: border-box;
            }
            input:focus {
                outline: none;
                border-color: #007bff;
            }
            button {
                width: 100%;
                padding: 12px;
                background-color: #28a745;
                color: white;
                border: none;
                border-radius: 4px;
                font-size: 16px;
                cursor: pointer;
                transition: background-color 0.2s;
            }
            button:hover { background-color: #218838; }
            .back-link {
                text-align: center;
                margin-top: 20px;
            }
            .back-link a {
                color: #007bff;
                text-decoration: none;
            }
        </style>
    </head>
    <body>
        <div class="login-container">
            <h1>🔒 Login</h1>
            <form method="POST" action="/login">
                <div class="form-group">
                    <label for="username">Username:</label>
                    <input type="text" id="username" name="username" required autofocus>
                </div>
                <div class="form-group">
                    <label for="password">Password:</label>
                    <input type="password" id="password" name="password" required>
                </div>
                <button type="submit">Login</button>
            </form>
            <div class="back-link">
                <a href="/">← Back to Home</a>
            </div>
        </div>
    </body>
    </html>
    """

@app.route('/logout')
def logout():
    """Logout handler."""
    session.pop('logged_in', None)
    logger.info(f"User logged out from {request.remote_addr}")
    return redirect(url_for('index'))

@app.route('/')
def index():
    """Simple status page with API documentation."""
    max_mb = MAX_FILE_SIZE // (1024 * 1024)
    allowed_list_str = ', '.join(sorted(ALLOWED_EXTENSIONS))
    
    # Check if user is logged in
    is_logged_in = 'logged_in' in session
    auth_status = "✓ Authenticated" if is_logged_in else "Not authenticated"
    view_files_button = """<a href="/files" class="view-files">View All Files</a>""" if is_logged_in else """<a href="/login" class="view-files">Login to View Files</a>"""

    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>File Upload Server</title>
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
            body {{ 
                font-family: "Fira Code", monospace; 
                margin: 20px; 
                max-width: 800px; 
                background-color: white; 
                color: #333; 
                transition: background-color 0.3s, color 0.3s; 
            }}
            h1 {{ color: #333; }}
            .upload-section {{ 
                background-color: #f5f5f5; 
                padding: 20px; 
                border-radius: 8px; 
                margin: 20px 0; 
                border: 1px solid #ddd;
                transition: background-color 0.3s, border-color 0.3s;
            }}
            .auth-status {{
                position: absolute;
                top: 60px;
                right: 20px;
                padding: 8px 15px;
                background-color: {"#28a745" if is_logged_in else "#6c757d"};
                color: white;
                border-radius: 4px;
                font-size: 14px;
            }}
            .logout-btn {{
                position: absolute;
                top: 100px;
                right: 20px;
                padding: 8px 15px;
                background-color: #dc3545;
                color: white;
                border: none;
                border-radius: 4px;
                cursor: pointer;
                text-decoration: none;
                display: inline-block;
            }}
            .logout-btn:hover {{ background-color: #c82333; }}
            .upload-form {{ margin: 15px 0; }}
            input[type="file"] {{ 
                padding: 10px; 
                border: 2px solid #ddd; 
                border-radius: 4px; 
                margin-right: 10px;
                display: block;
                margin-bottom: 10px;
                background-color: white;
                color: #333;
                font-family: inherit;
            }}
            button {{ 
                padding: 10px 20px; 
                background-color: #28a745; 
                color: white; 
                border: none; 
                border-radius: 4px; 
                cursor: pointer; 
                font-size: 14px;
                transition: background-color 0.2s;
            }}
            button:hover {{ background-color: #218838; }}
            button:disabled {{ background-color: #ccc; cursor: not-allowed; }}
            .status {{ margin-top: 10px; padding: 10px; border-radius: 4px; }}
            .success {{ background-color: #d4edda; color: #155724; }}
            .error {{ background-color: #f8d7da; color: #721c24; }}
            ul {{ line-height: 1.8; }}
            .view-files {{ 
                display: inline-block; 
                margin-top: 10px; 
                padding: 10px 20px; 
                background-color: #007bff; 
                color: white; 
                text-decoration: none; 
                border-radius: 4px; 
                transition: background-color 0.2s;
            }}
            .view-files:hover {{ background-color: #0056b3; }}
            .file-list {{ 
                margin-top: 10px; 
                color: #666; 
                font-size: 14px;
            }}
            .api-token {{
                background-color: #fff3cd;
                border: 1px solid #ffc107;
                padding: 15px;
                border-radius: 4px;
                margin: 20px 0;
            }}
            .api-token code {{
                background-color: #f8f9fa;
                padding: 2px 6px;
                border-radius: 3px;
                font-family: "Fira Code", monospace;
            }}
            body.dark-mode {{ 
                background-color: #1a1a1a; 
                color: #e0e0e0; 
            }}
            .dark-mode h1, .dark-mode h2 {{ color: #ffffff; }}
            .dark-mode .upload-section {{ 
                background-color: #2a2a2a; 
                border-color: #444; 
            }}
            .dark-mode input[type="file"] {{ 
                background-color: #333; 
                color: #e0e0e0;
                border-color: #555;
            }}
            .dark-mode button {{ background-color: #1e88e5; }}
            .dark-mode button:hover {{ background-color: #1565c0; }}
            .dark-mode .view-files {{ background-color: #43a047; }}
            .dark-mode .view-files:hover {{ background-color: #2e7d32; }}
            .dark-mode .status.success {{ background-color: #388e3c; color: #c8e6c9; }}
            .dark-mode .status.error {{ background-color: #d32f2f; color: #ffcdd2; }}
            .dark-mode .file-list {{ color: #b0b0b0; }}
            .dark-mode .api-token {{
                background-color: #3a3a2a;
                border-color: #6c5d00;
            }}
            .dark-mode .api-token code {{
                background-color: #2a2a2a;
            }}
            #darkModeToggle {{
                position: absolute;
                top: 20px;
                right: 20px;
                padding: 8px 15px;
                background-color: #6c757d;
                color: white;
                border: none;
                border-radius: 4px;
                cursor: pointer;
                transition: background-color 0.2s;
            }}
            #darkModeToggle:hover {{ background-color: #5a6268; }}
        </style>
        <script>
            function updateToggleButtonText() {{
                const body = document.body;
                const toggleBtn = document.getElementById('darkModeToggle');
                if (toggleBtn) {{
                    if (body.classList.contains('dark-mode')) {{
                        toggleBtn.textContent = 'Light Mode ☀️';
                    }} else {{
                        toggleBtn.textContent = 'Dark Mode 🌙';
                    }}
                }}
            }}

            function toggleDarkMode() {{
                const body = document.body;
                body.classList.toggle('dark-mode');
                if (body.classList.contains('dark-mode')) {{
                    localStorage.setItem('theme', 'dark');
                }} else {{
                    localStorage.setItem('theme', 'light');
                }}
                updateToggleButtonText();
            }}

            document.addEventListener('DOMContentLoaded', function() {{
                if (localStorage.getItem('theme') === 'dark') {{
                    document.body.classList.add('dark-mode');
                }}
                updateToggleButtonText();
            }});
            
            async function uploadFiles(event) {{
                event.preventDefault();
                
                const fileInput = document.getElementById('fileInput');
                const uploadBtn = document.getElementById('uploadBtn');
                const statusDiv = document.getElementById('status');
                
                if (!fileInput.files.length) {{
                    statusDiv.innerHTML = '<div class="status error">Please select at least one file</div>';
                    return;
                }}
                
                uploadBtn.disabled = true;
                uploadBtn.textContent = 'Uploading...';
                statusDiv.innerHTML = '';
                
                const results = [];
                let successCount = 0;
                let errorCount = 0;
                
                for (let i = 0; i < fileInput.files.length; i++) {{
                    const file = fileInput.files[i];
                    const formData = new FormData();
                    formData.append('file', file);
                    
                    try {{
                        const response = await fetch('/upload', {{
                            method: 'POST',
                            body: formData
                        }});
                        
                        const data = await response.json();
                        
                        if (response.ok) {{
                            results.push(`✓ ${{file.name}} uploaded successfully`);
                            successCount++;
                        }} else {{
                            results.push(`✗ ${{file.name}}: ${{data.error}}`);
                            errorCount++;
                        }}
                    }} catch (error) {{
                        results.push(`✗ ${{file.name}}: ${{error.message}}`);
                        errorCount++;
                    }}
                }}
                
                const resultClass = errorCount === 0 ? 'success' : (successCount === 0 ? 'error' : 'success');
                statusDiv.innerHTML = `<div class="status ${{resultClass}}">
                    <strong>Upload complete: ${{successCount}} succeeded, ${{errorCount}} failed</strong>
                    <div class="file-list">${{results.join('<br>')}}</div>
                </div>`;
                
                fileInput.value = '';
                uploadBtn.disabled = false;
                uploadBtn.textContent = 'Upload';
            }}
        </script>
    </head>
    <body>
        <button id="darkModeToggle" onclick="toggleDarkMode()">Dark Mode 🌙</button>
        <div class="auth-status">{auth_status}</div>
        {"<a href='/logout' class='logout-btn'>Logout</a>" if is_logged_in else ""}
        
        <h1>Simple HTTP Upload and View Server</h1>
        
        <div class="upload-section">
            <h2>Upload Files</h2>
            <form class="upload-form" onsubmit="uploadFiles(event)">
                <input type="file" id="fileInput" accept=".txt,.md,.json,.log,.csv,.html,.pdf,.png,.jpg,.jpeg,.gif,.svg,.doc,.docx,.xlsx,.pptx,.mp4,.mov,.webm,.avi,.zip,.rar,.tar,.gz,.ipa" multiple required>
                <button type="submit" id="uploadBtn">Upload</button>
            </form>
            <div id="status"></div>
            {view_files_button}
        </div>

        <div class="api-token">
            <h3>🔑 API Token Authentication</h3>
            <p>For programmatic access, use the API token:</p>
            <code>curl -H "Authorization: Bearer YOUR_API_TOKEN" http://localhost:{PORT}/files</code>
            <p style="margin-top: 10px; font-size: 12px; color: #666;">Set <strong>API_TOKEN</strong> in your .env file</p>
        </div>
        
        <h2>API Endpoints:</h2>
        <ul>
            <li><strong>POST /login</strong> - Authenticate to access protected endpoints (web UI)</li>
            <li><strong>GET /logout</strong> - Logout from the system</li>
            <li><strong>POST /upload</strong> - Upload a file</li>
            <li><strong>GET /files/&lt;filename&gt;</strong> - View/download a file (requires auth)</li>
            <li><strong>GET /files</strong> - List all uploaded files (requires auth - supports token or session)</li>
            <li><strong>DELETE /files/&lt;filename&gt;</strong> - Delete a file (requires auth)</li>
            <li><strong>POST /delete-multiple</strong> - Delete multiple files (requires auth)</li>
            <li><strong>GET /health</strong> - Check server health</li>
        </ul>
        <p><strong>Maximum file size:</strong> {max_mb}MB</p>
        <p><strong>Allowed types:</strong> {allowed_list_str}</p>
    </body>
    </html>
    """

@app.route('/upload', methods=['POST'])
def upload_file():
    """Handles file upload via POST request."""
    if 'file' not in request.files:
        logger.warning("Upload rejected: no file field in request")
        return jsonify({'error': 'No file field in request'}), 400

    f = request.files['file']

    if f.filename == '':
        logger.warning("Upload rejected: no file selected")
        return jsonify({'error': 'No file selected'}), 400

    if not allowed_file(f.filename):
        logger.warning(f"Upload rejected: file type not allowed - {f.filename}")
        return jsonify({'error': 'File type not allowed'}), 400

    if f.content_type not in ALLOWED_MIMETYPES:
        logger.warning(f"Upload rejected: MIME type not allowed - {f.content_type}")
        return jsonify({'error': f'MIME type not allowed: {f.content_type}'}), 400

    unique_filename = generate_unique_filename(f.filename)
    save_path = os.path.join(upload_path, unique_filename)

    try:
        f.save(save_path)
        file_size = os.path.getsize(save_path)
        logger.info(f"File uploaded successfully: {unique_filename} ({file_size} bytes)")
        
        return jsonify({
            'status': 'success',
            'message': f'{unique_filename} uploaded successfully.',
            'filename': unique_filename,
            'original_filename': f.filename,
            'size': file_size,
            'path': f'/files/{unique_filename}'
        }), 201

    except Exception as e:
        logger.error(f"Error saving file: {e}", exc_info=True)
        return jsonify({'error': 'Server error during file save'}), 500

@app.route('/files', methods=['GET'])
@login_required
def list_files():
    """List all uploaded files. Requires authentication (session or token)."""
    try:
        files = []
        for filename in os.listdir(upload_path):
            file_path = os.path.join(upload_path, filename)
            if os.path.isfile(file_path) and not filename.startswith('.'):
                stat = os.stat(file_path)
                file_url = f'/files/{filename}'
                files.append({
                    'filename': filename,
                    'size': stat.st_size,
                    'uploaded': datetime.fromtimestamp(stat.st_mtime).isoformat(),
                    'url': file_url 
                })
        
        logger.info(f"Listed {len(files)} files")

        if request.accept_mimetypes.accept_html and 'logged_in' in session:
            html_list = "<ul style='list-style: none; padding: 0;'>"
            for f in files:
                html_list += f"""
                <li style='margin: 10px 0; padding: 10px; border: 1px solid #ddd; border-radius: 4px;'>
                    <input type="checkbox" class="file-checkbox" value="{f['filename']}" style="margin-right: 10px;">
                    <a href='{f['url']}' style='text-decoration: none; color: #0066cc; font-weight: bold;'>{f['filename']}</a>
                    <span style='color: #666; margin-left: 10px;'>(Size: {format_file_size(f['size'])}, Uploaded: {f['uploaded']})</span>                    <button onclick="deleteFile('{f['filename']}')" style='margin-left: 10px; padding: 5px 10px; background-color: #dc3545; color: white; border: none; border-radius: 4px; cursor: pointer;'>Delete</button>
                </li>
                """
            html_list += "</ul>"
            
            html_response = f"""
            <!DOCTYPE html>
            <html>
            <head>
                <title>Uploaded Files</title>
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <style>
                    body {{ 
                        font-family: "Fira Code", monospace; 
                        margin: 20px; 
                    }}
                    h1 {{ color: #333; }}
                    button:hover {{ background-color: #c82333; }}
                    .bulk-actions {{ 
                        margin: 20px 0; 
                        padding: 15px; 
                        background-color: #f8f9fa; 
                        border-radius: 4px; 
                    }}
                    .bulk-actions button {{ 
                        margin-right: 10px; 
                        padding: 8px 16px; 
                    }}
                    #deleteSelectedBtn {{ background-color: #dc3545; }}
                    #deleteSelectedBtn:hover {{ background-color: #c82333; }}
                    #selectAllBtn {{ background-color: #6c757d; }}
                    #selectAllBtn:hover {{ background-color: #5a6268; }}
                    .status {{ 
                        margin-top: 10px; 
                        padding: 10px; 
                        border-radius: 4px; 
                    }}
                    .success {{ background-color: #d4edda; color: #155724; }}
                    .error {{ background-color: #f8d7da; color: #721c24; }}
                    body.dark-mode {{ 
                        background-color: #1a1a1a; 
                        color: #e0e0e0; 
                    }}
                    .dark-mode h1 {{ color: #ffffff; }}
                    .dark-mode .bulk-actions {{ 
                        background-color: #2a2a2a; 
                    }}
                    .dark-mode li {{
                        border-color: #444 !important;
                        background-color: #1e1e1e;
                    }}
                    .dark-mode a {{
                        color: #64b5f6 !important;
                    }}
                    .dark-mode span {{
                        color: #a0a0a0 !important;
                    }}
                </style>
                <script>
                    document.addEventListener('DOMContentLoaded', function() {{
                        if (localStorage.getItem('theme') === 'dark') {{
                            document.body.classList.add('dark-mode');
                        }}
                        
                        document.querySelectorAll('.file-checkbox').forEach(function(cb) {{
                            cb.addEventListener('change', updateDeleteButton);
                        }});
                        updateDeleteButton();
                    }});

                    function deleteFile(filename) {{
                        if (!confirm('Are you sure you want to delete ' + filename + '?')) {{
                            return;
                        }}
                        
                        fetch('/files/' + encodeURIComponent(filename), {{
                            method: 'DELETE'
                        }})
                        .then(response => response.json())
                        .then(data => {{
                            console.log(data);
                            location.reload();
                        }})
                        .catch(error => {{
                            console.error('Error deleting file: ' + error);
                        }});
                    }}
                    
                    function selectAll() {{
                        const checkboxes = document.querySelectorAll('.file-checkbox');
                        const allChecked = Array.from(checkboxes).every(cb => cb.checked);
                        checkboxes.forEach(cb => cb.checked = !allChecked);
                        updateDeleteButton();
                    }}
                    
                    function updateDeleteButton() {{
                        const checkedBoxes = document.querySelectorAll('.file-checkbox:checked');
                        const deleteBtn = document.getElementById('deleteSelectedBtn');
                        deleteBtn.disabled = checkedBoxes.length === 0;
                        deleteBtn.textContent = checkedBoxes.length > 0 
                            ? 'Delete Selected (' + checkedBoxes.length + ')' 
                            : 'Delete Selected';
                    }}
                    
                    async function deleteSelected() {{
                        const checkedBoxes = document.querySelectorAll('.file-checkbox:checked');
                        const filenames = Array.from(checkedBoxes).map(cb => cb.value);
                        
                        if (filenames.length === 0) {{
                            return;
                        }}
                        
                        if (!confirm('Are you sure you want to delete ' + filenames.length + ' file(s)?')) {{
                            return;
                        }}
                        
                        const statusDiv = document.getElementById('status');
                        statusDiv.innerHTML = '<div class="status">Deleting files...</div>';
                        
                        try {{
                            const response = await fetch('/delete-multiple', {{
                                method: 'POST',
                                headers: {{
                                    'Content-Type': 'application/json'
                                }},
                                body: JSON.stringify({{ filenames: filenames }})
                            }});
                            
                            const data = await response.json();
                            
                            if (data.status === 'success') {{
                                statusDiv.innerHTML = '<div class="status success">✓ Successfully deleted ' + data.deleted + ' file(s)</div>';
                                setTimeout(function() {{ location.reload(); }}, 1000);
                            }} else {{
                                statusDiv.innerHTML = '<div class="status error">✗ Error: ' + data.error + '</div>';
                            }}
                        }} catch (error) {{
                            statusDiv.innerHTML = '<div class="status error">✗ Error deleting files: ' + error.message + '</div>';
                        }}
                    }}
                </script>
            </head>
            <body>
                <h1>Uploaded Files</h1>
                <p>Total files: {len(files)}</p>
                
                <div class="bulk-actions">
                    <button id="selectAllBtn" onclick="selectAll()">Select All / None</button>
                    <button id="deleteSelectedBtn" onclick="deleteSelected()" disabled>Delete Selected</button>
                </div>
                
                <div id="status"></div>
                
                {html_list}
                <hr>
                <p><a href="/"> Back to Home</a> | <a href="/logout">Logout</a></p>
            </body>
            </html>
            """
            return html_response, 200, {'Content-Type': 'text/html'}

        return jsonify({
            'status': 'success',
            'count': len(files),
            'files': files
        }), 200
        
    except Exception as e:
        logger.error(f"Error listing files: {e}", exc_info=True)
        return jsonify({'error': 'Could not list files'}), 500


@app.route('/files/<filename>', methods=['GET'])
@login_required
def get_file(filename):
    """Safely serves files from the upload directory. Requires authentication."""
    try:
        safe_filename = secure_filename(filename)
        logger.info(f"Serving file: {safe_filename}")
        return send_from_directory(upload_path, safe_filename)
    except FileNotFoundError:
        logger.warning(f"File not found: {filename}")
        abort(404)
    except Exception as e:
        logger.error(f"Error serving file: {e}", exc_info=True)
        abort(500)

@app.route('/files/<filename>', methods=['DELETE'])
@login_required
def delete_file(filename):
    """Delete a file from the upload directory. Requires authentication."""
    try:
        safe_filename = secure_filename(filename)
        file_path = os.path.join(upload_path, safe_filename)
        
        if not os.path.exists(file_path):
            logger.warning(f"Delete failed: file not found - {safe_filename}")
            return jsonify({'error': 'File not found'}), 404
        
        os.remove(file_path)
        logger.info(f"File deleted successfully: {safe_filename}")
        return jsonify({
            'status': 'success',
            'message': f'{safe_filename} deleted successfully'
        }), 200
        
    except Exception as e:
        logger.error(f"Error deleting file: {e}", exc_info=True)
        return jsonify({'error': 'Could not delete file'}), 500

@app.route('/delete-multiple', methods=['POST'])
@login_required
def delete_multiple_files():
    """Delete multiple files from the upload directory. Requires authentication."""
    try:
        data = request.get_json()
        if not data or 'filenames' not in data:
            return jsonify({'error': 'No filenames provided'}), 400
        
        filenames = data['filenames']
        if not isinstance(filenames, list):
            return jsonify({'error': 'filenames must be a list'}), 400
        
        deleted_count = 0
        errors = []
        
        for filename in filenames:
            try:
                safe_filename = secure_filename(filename)
                file_path = os.path.join(upload_path, safe_filename)
                
                if os.path.exists(file_path):
                    os.remove(file_path)
                    deleted_count += 1
                    logger.info(f"File deleted: {safe_filename}")
                else:
                    errors.append(f"{filename}: not found")
            except Exception as e:
                errors.append(f"{filename}: {str(e)}")
                logger.error(f"Error deleting {filename}: {e}")
        
        response = {
            'status': 'success',
            'deleted': deleted_count,
            'total': len(filenames)
        }
        
        if errors:
            response['errors'] = errors
        
        return jsonify(response), 200
        
    except Exception as e:
        logger.error(f"Error in delete_multiple: {e}", exc_info=True)
        return jsonify({'error': 'Could not delete files'}), 500

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint for monitoring."""
    try:
        test_file = os.path.join(upload_path, '.health_check')
        with open(test_file, 'w') as f:
            f.write('ok')
        os.remove(test_file)
        
        return jsonify({
            'status': 'healthy',
            'upload_dir': upload_path,
            'max_file_size': f'{MAX_FILE_SIZE // (1024*1024)}MB'
        }), 200
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        return jsonify({'status': 'unhealthy', 'error': str(e)}), 500

if __name__ == '__main__':
    logger.info(f"Upload directory: {upload_path}")
    logger.info(f"Max file size: {MAX_FILE_SIZE // (1024*1024)}MB")
    logger.info(f"Starting server on {HOST}:{PORT} (debug={DEBUG})")
    logger.info(f"Authentication enabled - Username: {AUTH_USERNAME}")
    if AUTH_PASSWORD == 'admin123':
        logger.warning("WARNING: Using default password! Please set AUTH_PASSWORD in .env file")
    if API_TOKEN == 'your-secret-api-token-change-this':
        logger.warning("WARNING: Using default API token! Please set API_TOKEN in .env file")
    app.run(host=HOST, port=PORT, debug=DEBUG)
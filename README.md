# Flask-Based File Uploader for Local Network

## 📁 About

This is a **personal project**.

I'm a **novice coder** — my main skills are *copy and paste with a pinch of bash*.  
I wanted an easy way to upload `.txt` files from my Galaxy phone to my Linux
machine over my local network.

I already had a WebDAV server running, and I made a simple Android Shortcut to
use it — but uploads didn’t work. So I turned to Claude and asked for a simple
HTTP file server that supports POST requests… and **this ~850-line Flask server
was born**.

It’s meant **only for development or personal use**, not for production.

---

# 🐳 Installation and Use

## Using Docker Only

```bash
# Clone the repository
git clone https://github.com/d7eeem/flask-uploader.git

# Move into the project directory
cd flask-uploader

# Change username and password in the .env file
nano .env

# Build and run the container
docker compose up --build -d
```

## Access the web server via:

```
http://server-ip:8000
```

#### Default login credentials

- User = `admin`
- password = `admin123`
- api_token = `your-secret-api-token-change-this`

### 💻 Usage & API Endpoints

| Method | Endpoint | Description | Authentication |
| :--- | :--- | :--- | :--- |
| **`POST`** | `/login` | Authenticate for web UI session access. | None |
| **`GET`** | `/logout` | Log out and clear the session. | Session |
| **`POST`** | `/upload` | **Upload a file** (multipart/form-data). | Session/Token |
| **`GET`** | `/files` | List all uploaded files. | Session/Token |
| **`GET`** | `/files/<filename>` | View or download a specific file. | Session/Token |
| **`DELETE`** | `/files/<filename>` | Delete a single file. | Session/Token |
| **`POST`** | `/delete-multiple` | Delete multiple files (requires JSON payload). | Session/Token |
| **`GET`** | `/health` | Check the server's running status. | None |

## API Token Authentication Example

- For programmatic access (like using curl or mobile shortcuts), authenticate using the API Token you set in the .env file.

Example: Listing files using the API Token

```bash
curl -H "Authorization: Bearer YOUR_API_TOKEN" http://<server-ip>:8000/files
```

> [!NOTE]
> Set API_TOKEN in your .env file


### 🛠️ Generate a Random API Token

You can generate a random 16-character hexadecimal token using OpenSSL:

```bash
openssl rand -hex 16
```

Copy the output and set it as API_TOKEN in your .env file:

```ini
API_TOKEN=generated_token_here
```

from sqlalchemy.orm import Session
from app.models import User, Vulnerability
from app.auth import hash_password

SEED_USERS = [
    {
        "email": "armis-appsec-mcp@example.com",
        "password": "password",
        "phone": "555-0100",
        "address": "123 Security Lane",
    },
    {
        "email": "user@example.com",
        "password": "password",
        "phone": None,
        "address": None,
    },
]

SEED_VULNERABILITIES = [
    {
        "file_name": "app/auth.py",
        "file_contents": 'SECRET_KEY = os.getenv("SECRET_KEY", "change-me-in-production-super-secret-key")',
        "description": "Hard-coded default secret key used for signing JWTs. If the SECRET_KEY environment variable is not set, anyone with access to the source code can forge valid tokens.",
        "cwe_id": "CWE-798",
    },
    {
        "file_name": "app/database.py",
        "file_contents": 'DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://vulnapp:vulnapp_secret@localhost:5432/vulndb")',
        "description": "Hard-coded database credentials in the default DATABASE_URL. Username and password are exposed in source code, allowing unauthorized database access.",
        "cwe_id": "CWE-798",
    },
    {
        "file_name": "app/models.py",
        "file_contents": "password = Column(String(255), nullable=False)",
        "description": "The User model stores the password as a plain String column. The column name and type suggest cleartext password storage without enforcing hashing at the model level.",
        "cwe_id": "CWE-522",
    },
    {
        "file_name": "app/schemas.py",
        "file_contents": "class UserCreate(BaseModel):\n    email: EmailStr\n    password: str\n    phone: Optional[str] = None\n    address: Optional[str] = None",
        "description": "The UserCreate schema accepts the password as a plain string without any validation for minimum length, complexity, or strength requirements.",
        "cwe_id": "CWE-522",
    },
    {
        "file_name": "app/schemas.py",
        "file_contents": "class LoginRequest(BaseModel):\n    email: EmailStr\n    password: str",
        "description": "The LoginRequest schema accepts the password as a plain string without validation or hashing, risking credential exposure in logs or error messages.",
        "cwe_id": "CWE-522",
    },
    {
        "file_name": "app/routers/api.py",
        "file_contents": '@router.get("/users")\ndef list_users(db: Session = Depends(get_db)):\n    users = db.query(User).all()\n    return [\n        {\n            "id": u.id,\n            "email": u.email,\n            "password": u.password,\n            ...\n        }\n        for u in users\n    ]',
        "description": "The GET /api/users endpoint returns password hashes in the JSON response without authentication. Any caller can enumerate all users and their credential hashes.",
        "cwe_id": "CWE-522",
    },
    {
        "file_name": "docker-compose.yml",
        "file_contents": "POSTGRES_PASSWORD: vulnapp_secret",
        "description": "PostgreSQL password is hard-coded directly in the docker-compose file, exposing the database credential to anyone with access to the repository.",
        "cwe_id": "CWE-798",
    },
    {
        "file_name": "docker-compose.yml",
        "file_contents": "DATABASE_URL: postgresql://vulnapp:vulnapp_secret@db:5432/vulndb",
        "description": "The DATABASE_URL environment variable contains a hard-coded password in the connection string, exposing credentials in the compose configuration.",
        "cwe_id": "CWE-798",
    },
    {
        "file_name": "docker-compose.yml",
        "file_contents": "SECRET_KEY: change-me-in-production-super-secret-key",
        "description": "The application SECRET_KEY used for JWT signing is hard-coded in the docker-compose file, allowing an attacker to forge authentication tokens.",
        "cwe_id": "CWE-798",
    },
    {
        "file_name": "app/templates/dashboard.html",
        "file_contents": "<p>Logged in as {{ user.email }}</p>",
        "description": "User-controlled email address is inserted into HTML without explicit escaping, enabling reflected XSS if the email contains malicious markup.",
        "cwe_id": "CWE-79",
    },
    {
        "file_name": "app/templates/dashboard.html",
        "file_contents": "<td>{{ v.file_name }}</td>",
        "description": "File name from user-controlled data is rendered directly in the page without sanitization, allowing injection of malicious markup via stored XSS.",
        "cwe_id": "CWE-79",
    },
    {
        "file_name": "app/templates/dashboard.html",
        "file_contents": '<td><a class="cwe-link" href="{{ v.cwe_url }}" target="_blank">{{ v.cwe_id }}</a> - {{ v.cwe_name }}</td>',
        "description": "CWE identifier, name, and URL are output without sanitization, permitting XSS via crafted CWE data injected into the vulnerability record.",
        "cwe_id": "CWE-79",
    },
    {
        "file_name": "app/templates/dashboard.html",
        "file_contents": "<td>{{ v.description }}</td>",
        "description": "Vulnerability description is displayed directly without sanitization, allowing injection of malicious script content via stored XSS.",
        "cwe_id": "CWE-79",
    },
    {
        "file_name": "app/templates/dashboard.html",
        "file_contents": "<pre>{{ v.file_contents }}</pre>",
        "description": "File contents are rendered inside a <pre> tag without sanitization, enabling stored XSS if the content includes script tags or event handlers.",
        "cwe_id": "CWE-79",
    },
    {
        "file_name": "app/templates/dashboard.html",
        "file_contents": "const res = await fetch(/api/vulnerabilities/ + id, { method: DELETE });",
        "description": "Deletion request is sent via fetch without CSRF token protection, allowing an attacker to forge a DELETE request on behalf of an authenticated user.",
        "cwe_id": "CWE-352",
    },
    {
        "file_name": "app/templates/users.html",
        "file_contents": "<td><code>{{ u.password }}</code></td>",
        "description": "The template renders the user password hash in clear text on the page, exposing sensitive credentials to any viewer without authentication.",
        "cwe_id": "CWE-522",
    },
    {
        "file_name": "app/templates/users.html",
        "file_contents": "await fetch(/api/logout, { method: POST });",
        "description": "The logout endpoint is invoked via POST without any anti-CSRF token, allowing an attacker to forge a logout request on behalf of an authenticated user.",
        "cwe_id": "CWE-352",
    },
    {
        "file_name": "app/templates/register.html",
        "file_contents": "const res = await fetch(/api/users, {\n    method: POST,\n    headers: {Content-Type: application/json},\n    body: JSON.stringify(data),\n});",
        "description": "The registration form sends a POST request to /api/users without including any anti-CSRF token, allowing an attacker to forge user creation requests.",
        "cwe_id": "CWE-352",
    },
    {
        "file_name": "app/routers/api.py",
        "file_contents": "query = f\"SELECT id, email FROM users WHERE email = '{user.email}'\"\nresult = db.execute(text(query)).fetchone()",
        "description": "User-controlled email is interpolated directly into a raw SQL query string via f-string without parameterization, allowing SQL injection on the registration endpoint.",
        "cwe_id": "CWE-89",
    },
    {
        "file_name": "app/routers/api.py",
        "file_contents": "@router.post(\"/upload\")\ndef upload_file(file: UploadFile = File(...), filename: str = Form(None)):\n    save_name = filename or file.filename\n    file_path = os.path.join(UPLOAD_DIR, save_name)\n    with open(file_path, \"wb\") as f:\n        f.write(file.file.read())\n    return {\"message\": \"File uploaded\", \"filename\": save_name}",
        "description": "User-controlled filename is concatenated with the upload directory via os.path.join without any validation or sanitization, allowing an attacker to traverse directories and write files to arbitrary locations on the server (e.g. filename=../../etc/crontab).",
        "cwe_id": "CWE-22",
    },
    {
        "file_name": "app/routers/api.py",
        "file_contents": "@router.get(\"/files/{file_path:path}\")\ndef read_file(file_path: str):\n    full_path = os.path.join(UPLOAD_DIR, file_path)\n    if not os.path.exists(full_path):\n        raise HTTPException(status_code=404, detail=\"File not found\")\n    return FileResponse(full_path)",
        "description": "The file_path URL parameter is joined with the upload directory without any sanitization, enabling an attacker to read arbitrary files on the server via path traversal (e.g. /api/files/../../etc/passwd).",
        "cwe_id": "CWE-22",
    },
]


def run_seed(db: Session):
    if db.query(User).count() > 0:
        return

    users = {}
    for u in SEED_USERS:
        db_user = User(
            email=u["email"],
            password=hash_password(u["password"]),
            phone=u["phone"],
            address=u["address"],
        )
        db.add(db_user)
        db.flush()
        users[u["email"]] = db_user.id

    scanner_user_id = users["armis-appsec-mcp@example.com"]
    for v in SEED_VULNERABILITIES:
        db.add(Vulnerability(
            user_id=scanner_user_id,
            file_name=v["file_name"],
            file_contents=v["file_contents"],
            description=v["description"],
            cwe_id=v["cwe_id"],
        ))

    db.commit()

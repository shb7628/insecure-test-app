import os
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form
from fastapi.responses import JSONResponse, FileResponse
from sqlalchemy.orm import Session

UPLOAD_DIR = "/app/uploads"
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_USER_TOTAL_BYTES = 100 * 1024 * 1024
MAX_USER_FILE_COUNT = 100
ALLOWED_UPLOAD_EXTS = {".txt", ".log", ".json", ".csv", ".md", ".pdf", ".png", ".jpg", ".jpeg", ".gif"}
os.makedirs(UPLOAD_DIR, exist_ok=True)

from app.database import get_db
from app.models import User, Vulnerability
from app.schemas import UserCreate, UserResponse, LoginRequest, VulnerabilityCreate, VulnerabilityResponse, VulnerabilityMergeRequest
from app.auth import hash_password, verify_password, create_access_token, get_current_user_from_cookie
from app.cwe import validate_cwe, normalize_cwe

router = APIRouter(prefix="/api")


@router.post("/users", response_model=UserResponse)
def create_user(user: UserCreate, db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.email == user.email).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")

    db_user = User(
        email=user.email,
        password=hash_password(user.password),
        phone=user.phone,
        address=user.address,
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user


@router.get("/users")
def list_users(db: Session = Depends(get_db), current_user: dict = Depends(get_current_user_from_cookie)):
    u = db.query(User).filter(User.id == current_user["user_id"]).first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    return [{
        "id": u.id,
        "email": u.email,
        "phone": u.phone,
        "address": u.address,
        "created_at": u.created_at.isoformat() if u.created_at else None,
    }]


@router.post("/login")
def login(creds: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == creds.email).first()
    if not user or not verify_password(creds.password, user.password):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = create_access_token(user.id, user.email)
    response = JSONResponse(content={"message": "Login successful", "email": user.email})
    response.set_cookie(key="access_token", value=token, httponly=True)
    return response


@router.post("/logout")
def logout():
    response = JSONResponse(content={"message": "Logged out"})
    response.delete_cookie("access_token")
    return response


@router.post("/vulnerabilities", response_model=VulnerabilityResponse)
def create_vulnerability(vuln: VulnerabilityCreate, db: Session = Depends(get_db), current_user: dict = Depends(get_current_user_from_cookie)):
    if not validate_cwe(vuln.cwe_id):
        raise HTTPException(status_code=400, detail=f"Invalid CWE ID: {vuln.cwe_id}")

    db_vuln = Vulnerability(
        user_id=current_user["user_id"],
        file_name=vuln.file_name,
        file_contents=vuln.file_contents,
        description=vuln.description,
        cwe_id=normalize_cwe(vuln.cwe_id),
    )
    db.add(db_vuln)
    db.commit()
    db.refresh(db_vuln)
    return db_vuln


@router.delete("/vulnerabilities/{vuln_id}")
def delete_vulnerability(vuln_id: int, db: Session = Depends(get_db), current_user: dict = Depends(get_current_user_from_cookie)):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    if vuln.user_id != current_user["user_id"]:
        raise HTTPException(status_code=403, detail="Not authorized to delete this vulnerability")
    db.delete(vuln)
    db.commit()
    return {"message": "Vulnerability deleted"}


@router.get("/vulnerabilities", response_model=list[VulnerabilityResponse])
def list_vulnerabilities(db: Session = Depends(get_db), current_user: dict = Depends(get_current_user_from_cookie)):
    return db.query(Vulnerability).filter(Vulnerability.user_id == current_user["user_id"]).all()


@router.post("/vulnerabilities/merge", response_model=VulnerabilityResponse)
def merge_vulnerabilities(req: VulnerabilityMergeRequest, db: Session = Depends(get_db), current_user: dict = Depends(get_current_user_from_cookie)):
    if req.primary_id == req.secondary_id:
        raise HTTPException(status_code=400, detail="Cannot merge a vulnerability into itself")

    primary = db.query(Vulnerability).filter(Vulnerability.id == req.primary_id).first()
    secondary = db.query(Vulnerability).filter(Vulnerability.id == req.secondary_id).first()
    if not primary or not secondary:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    if primary.user_id != current_user["user_id"] or secondary.user_id != current_user["user_id"]:
        raise HTTPException(status_code=403, detail="Not authorized to merge these vulnerabilities")

    if primary.cwe_id != secondary.cwe_id:
        raise HTTPException(status_code=400, detail="Vulnerabilities must share the same CWE to be merged")

    if req.merged_description:
        primary.description = req.merged_description
    else:
        primary.description = f"{primary.description}\n\n--- Merged from #{secondary.id} ---\n{secondary.description}"

    db.delete(secondary)
    db.commit()
    db.refresh(primary)
    return primary


def _user_upload_dir(user_id: int) -> str:
    user_dir = os.path.realpath(os.path.join(UPLOAD_DIR, str(int(user_id))))
    os.makedirs(user_dir, exist_ok=True)
    return user_dir


def _safe_upload_path(user_id: int, name: str) -> str:
    base = _user_upload_dir(user_id)
    safe_name = os.path.basename(name)
    if not safe_name or safe_name in (".", ".."):
        raise HTTPException(status_code=400, detail="Invalid filename")
    full = os.path.realpath(os.path.join(base, safe_name))
    if os.path.commonpath([base, full]) != base:
        raise HTTPException(status_code=400, detail="Invalid filename")
    return full


@router.post("/upload")
def upload_file(file: UploadFile = File(...), filename: str = Form(None), current_user: dict = Depends(get_current_user_from_cookie)):
    save_name = os.path.basename(filename or file.filename or "")
    ext = os.path.splitext(save_name)[1].lower()
    if ext not in ALLOWED_UPLOAD_EXTS:
        raise HTTPException(status_code=400, detail=f"File type '{ext}' not allowed")

    user_dir = _user_upload_dir(current_user["user_id"])
    existing = [os.path.join(user_dir, n) for n in os.listdir(user_dir)]
    existing_files = [p for p in existing if os.path.isfile(p)]
    if len(existing_files) >= MAX_USER_FILE_COUNT:
        raise HTTPException(status_code=413, detail="Per-user file count limit reached")
    used_bytes = sum(os.path.getsize(p) for p in existing_files)
    remaining_quota = MAX_USER_TOTAL_BYTES - used_bytes
    if remaining_quota <= 0:
        raise HTTPException(status_code=413, detail="Per-user storage quota exhausted")

    file_path = _safe_upload_path(current_user["user_id"], save_name)
    total = 0
    with open(file_path, "wb") as f:
        while True:
            chunk = file.file.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_UPLOAD_BYTES or total > remaining_quota:
                f.close()
                os.remove(file_path)
                raise HTTPException(status_code=413, detail="File too large or quota exceeded")
            f.write(chunk)
    return {"message": "File uploaded", "filename": os.path.basename(file_path)}


@router.get("/files/{file_path:path}")
def read_file(file_path: str, current_user: dict = Depends(get_current_user_from_cookie)):
    full_path = _safe_upload_path(current_user["user_id"], file_path)
    if not os.path.exists(full_path):
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(full_path)


@router.get("/files")
def list_files(current_user: dict = Depends(get_current_user_from_cookie)):
    user_dir = _user_upload_dir(current_user["user_id"])
    files = []
    for f in os.listdir(user_dir):
        fp = os.path.join(user_dir, f)
        if os.path.isfile(fp):
            files.append({"name": f, "size": os.path.getsize(fp)})
    return files

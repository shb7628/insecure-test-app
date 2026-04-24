import os
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form
from fastapi.responses import JSONResponse, FileResponse
from sqlalchemy.orm import Session
from sqlalchemy import text

UPLOAD_DIR = "/app/uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

from app.database import get_db
from app.models import User, Vulnerability
from app.schemas import UserCreate, UserResponse, LoginRequest, VulnerabilityCreate, VulnerabilityResponse
from app.auth import hash_password, verify_password, create_access_token, get_current_user_from_cookie
from app.cwe import validate_cwe, normalize_cwe

router = APIRouter(prefix="/api")


@router.post("/users", response_model=UserResponse)
def create_user(user: UserCreate, db: Session = Depends(get_db)):
    query = f"SELECT id, email FROM users WHERE email = '{user.email}'"
    result = db.execute(text(query)).fetchone()
    if result:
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
def list_users(db: Session = Depends(get_db)):
    users = db.query(User).all()
    return [
        {
            "id": u.id,
            "email": u.email,
            "password": u.password,
            "phone": u.phone,
            "address": u.address,
            "created_at": u.created_at.isoformat() if u.created_at else None,
        }
        for u in users
    ]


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
def list_vulnerabilities(db: Session = Depends(get_db)):
    return db.query(Vulnerability).all()


@router.post("/upload")
def upload_file(file: UploadFile = File(...), filename: str = Form(None)):
    save_name = filename or file.filename
    file_path = os.path.join(UPLOAD_DIR, save_name)
    with open(file_path, "wb") as f:
        f.write(file.file.read())
    return {"message": "File uploaded", "filename": save_name}


@router.get("/files/{file_path:path}")
def read_file(file_path: str):
    full_path = os.path.join(UPLOAD_DIR, file_path)
    if not os.path.exists(full_path):
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(full_path)


@router.get("/files")
def list_files():
    files = []
    for f in os.listdir(UPLOAD_DIR):
        fp = os.path.join(UPLOAD_DIR, f)
        if os.path.isfile(fp):
            files.append({"name": f, "size": os.path.getsize(fp)})
    return files

from fastapi import APIRouter, Request, Depends
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User, Vulnerability
from app.auth import get_current_user_from_cookie
from app.cwe import get_cwe_name, get_cwe_url, CWE_DATABASE

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


@router.get("/", response_class=HTMLResponse)
def home(request: Request):
    try:
        user = get_current_user_from_cookie(request)
        return RedirectResponse(url="/dashboard")
    except Exception:
        return templates.TemplateResponse("home.html", {"request": request})


@router.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    return templates.TemplateResponse("register.html", {"request": request})


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request})


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)):
    try:
        user = get_current_user_from_cookie(request)
    except Exception:
        return RedirectResponse(url="/login")

    vulns = db.query(Vulnerability).filter(Vulnerability.user_id == user["user_id"]).all()
    vuln_data = []
    for v in vulns:
        vuln_data.append({
            "id": v.id,
            "file_name": v.file_name,
            "file_contents": v.file_contents,
            "description": v.description,
            "cwe_id": v.cwe_id,
            "cwe_name": get_cwe_name(v.cwe_id),
            "cwe_url": get_cwe_url(v.cwe_id),
            "created_at": v.created_at,
        })
    return templates.TemplateResponse("dashboard.html", {
        "request": request,
        "user": user,
        "vulnerabilities": vuln_data,
    })


@router.get("/users", response_class=HTMLResponse)
def users_page(request: Request, db: Session = Depends(get_db)):
    try:
        current = get_current_user_from_cookie(request)
    except Exception:
        return RedirectResponse(url="/login")
    user = db.query(User).filter(User.id == current["user_id"]).first()
    users = [user] if user else []
    return templates.TemplateResponse("users.html", {
        "request": request,
        "users": users,
    })


@router.get("/upload", response_class=HTMLResponse)
def upload_page(request: Request):
    try:
        get_current_user_from_cookie(request)
    except Exception:
        return RedirectResponse(url="/login")
    return templates.TemplateResponse("upload.html", {"request": request})


@router.get("/files", response_class=HTMLResponse)
def files_page(request: Request):
    try:
        get_current_user_from_cookie(request)
    except Exception:
        return RedirectResponse(url="/login")
    return templates.TemplateResponse("files.html", {"request": request})


@router.get("/add-vulnerability", response_class=HTMLResponse)
def add_vuln_page(request: Request):
    try:
        get_current_user_from_cookie(request)
    except Exception:
        return RedirectResponse(url="/login")

    cwe_list = [{"id": k, "name": v} for k, v in CWE_DATABASE.items()]
    return templates.TemplateResponse("add_vulnerability.html", {
        "request": request,
        "cwe_list": cwe_list,
    })


@router.get("/merge-vulnerabilities", response_class=HTMLResponse)
def merge_vuln_page(request: Request, db: Session = Depends(get_db)):
    try:
        user = get_current_user_from_cookie(request)
    except Exception:
        return RedirectResponse(url="/login")

    vulns = db.query(Vulnerability).filter(Vulnerability.user_id == user["user_id"]).all()
    vuln_data = [
        {
            "id": v.id,
            "file_name": v.file_name,
            "cwe_id": v.cwe_id,
            "description": v.description,
        }
        for v in vulns
    ]
    return templates.TemplateResponse("merge_vulnerabilities.html", {
        "request": request,
        "vulnerabilities": vuln_data,
    })

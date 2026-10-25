"""
FILE: ogk-server/web/routes.py
PHỤ TRÁCH: Sinh viên 4 (Frontend & UI Lead) - Tuần 1 đến Tuần 4
MỤC TIÊU: Render giao diện Web Dashboard đáp ứng (Responsive) trên trình duyệt điện thoại của phụ huynh.
"""
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

router = APIRouter()
templates = Jinja2Templates(directory="web/templates")


@router.get("/", response_class=HTMLResponse)
def dashboard_page(request: Request):
    """Trang tổng quan Dashboard trên điện thoại phụ huynh."""
    return templates.TemplateResponse("dashboard.html", {"request": request})


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request})


@router.get("/policy-editor", response_class=HTMLResponse)
def policy_editor_page(request: Request):
    return templates.TemplateResponse("policy_editor.html", {"request": request})


@router.get("/requests-view", response_class=HTMLResponse)
def requests_page(request: Request):
    return templates.TemplateResponse("requests.html", {"request": request})


@router.get("/reports-view", response_class=HTMLResponse)
def reports_page(request: Request):
    return templates.TemplateResponse("reports.html", {"request": request})


@router.get("/audit-view", response_class=HTMLResponse)
def audit_page(request: Request):
    return templates.TemplateResponse("audit_log.html", {"request": request})

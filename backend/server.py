from dotenv import load_dotenv
from pathlib import Path

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

from fastapi import FastAPI, APIRouter, HTTPException, Request, Header, Query, UploadFile, File, Response
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pydantic import BaseModel, Field, ConfigDict, EmailStr
from typing import List, Optional
import uuid
from datetime import datetime, timezone, timedelta
import bcrypt
import jwt
import secrets
import requests
from bson import ObjectId
from openpyxl import Workbook
from openpyxl.styles import Font, Alignment, PatternFill
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from io import BytesIO

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

app = FastAPI()
api_router = APIRouter(prefix="/api")

JWT_ALGORITHM = "HS256"
STORAGE_URL = "https://integrations.emergentagent.com/objstore/api/v1/storage"
EMERGENT_KEY = os.environ.get("EMERGENT_LLM_KEY")
APP_NAME = "financial-research"
storage_key = None

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# ==================== MODELS ====================

class UserCreate(BaseModel):
    name: str
    email: EmailStr
    password: str

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class UserResponse(BaseModel):
    id: str
    name: str
    email: str
    role: str
    created_at: str

class ProjectCreate(BaseModel):
    title: str
    responsible: str
    institution: str
    start_date: str
    end_date: str
    budget: float
    description: Optional[str] = ""

class ProjectResponse(BaseModel):
    id: str
    title: str
    responsible: str
    institution: str
    start_date: str
    end_date: str
    budget: float
    description: str
    user_id: str
    created_at: str
    total_expenses: Optional[float] = 0.0
    expense_count: Optional[int] = 0

class ExpenseCreate(BaseModel):
    project_id: str
    description: str
    amount: float
    date: str
    category: str
    status: str = "Pendente"
    rubrica_id: Optional[str] = None

class ExpenseResponse(BaseModel):
    id: str
    project_id: str
    description: str
    amount: float
    date: str
    category: str
    status: str
    user_id: str
    created_at: str
    attachments: Optional[List[dict]] = []
    rubrica_id: Optional[str] = None
    rubrica_name: Optional[str] = None

class AttachmentResponse(BaseModel):
    id: str
    expense_id: str
    storage_path: str
    original_filename: str
    content_type: str
    size: int
    created_at: str

class DashboardStats(BaseModel):
    total_projects: int
    total_expenses: float
    total_expense_count: int
    budget_used_percentage: float
    expenses_by_category: dict
    expenses_by_status: dict
    recent_expenses: List[ExpenseResponse]
    rubricas_summary: Optional[List[dict]] = []

class ForgotPasswordRequest(BaseModel):
    email: EmailStr

class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str

class RubricaCreate(BaseModel):
    name: str
    budget_limit: float

class RubricaResponse(BaseModel):
    id: str
    project_id: str
    name: str
    budget_limit: float
    spent: Optional[float] = 0.0
    expense_count: Optional[int] = 0
    percentage_used: Optional[float] = 0.0
    created_at: str

# ==================== AUTH HELPERS ====================

def get_jwt_secret() -> str:
    return os.environ["JWT_SECRET"]

def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return hashed.decode("utf-8")

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))

def create_access_token(user_id: str, email: str) -> str:
    payload = {"sub": user_id, "email": email, "exp": datetime.now(timezone.utc) + timedelta(minutes=15), "type": "access"}
    return jwt.encode(payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)

def create_refresh_token(user_id: str) -> str:
    payload = {"sub": user_id, "exp": datetime.now(timezone.utc) + timedelta(days=7), "type": "refresh"}
    return jwt.encode(payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)

async def get_current_user(request: Request) -> dict:
    token = request.cookies.get("access_token")
    if not token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:]
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = jwt.decode(token, get_jwt_secret(), algorithms=[JWT_ALGORITHM])
        if payload.get("type") != "access":
            raise HTTPException(status_code=401, detail="Invalid token type")
        user = await db.users.find_one({"_id": ObjectId(payload["sub"])})
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        user["_id"] = str(user["_id"])
        user.pop("password_hash", None)
        return user
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

async def check_brute_force(identifier: str) -> None:
    attempt = await db.login_attempts.find_one({"identifier": identifier})
    if attempt and attempt.get("count", 0) >= 5:
        lockout_until = attempt.get("lockout_until")
        if lockout_until and lockout_until > datetime.now(timezone.utc):
            raise HTTPException(status_code=429, detail="Too many failed attempts. Try again later.")

async def record_failed_login(identifier: str) -> None:
    attempt = await db.login_attempts.find_one({"identifier": identifier})
    if attempt:
        count = attempt.get("count", 0) + 1
        lockout_until = datetime.now(timezone.utc) + timedelta(minutes=15) if count >= 5 else None
        await db.login_attempts.update_one(
            {"identifier": identifier},
            {"$set": {"count": count, "lockout_until": lockout_until, "last_attempt": datetime.now(timezone.utc)}}
        )
    else:
        await db.login_attempts.insert_one({
            "identifier": identifier,
            "count": 1,
            "last_attempt": datetime.now(timezone.utc)
        })

async def clear_login_attempts(identifier: str) -> None:
    await db.login_attempts.delete_one({"identifier": identifier})

# ==================== OBJECT STORAGE ====================

def init_storage():
    global storage_key
    if storage_key:
        return storage_key
    resp = requests.post(f"{STORAGE_URL}/init", json={"emergent_key": EMERGENT_KEY}, timeout=30)
    resp.raise_for_status()
    storage_key = resp.json()["storage_key"]
    return storage_key

def put_object(path: str, data: bytes, content_type: str) -> dict:
    key = init_storage()
    resp = requests.put(
        f"{STORAGE_URL}/objects/{path}",
        headers={"X-Storage-Key": key, "Content-Type": content_type},
        data=data, timeout=120
    )
    resp.raise_for_status()
    return resp.json()

def get_object(path: str) -> tuple:
    key = init_storage()
    resp = requests.get(
        f"{STORAGE_URL}/objects/{path}",
        headers={"X-Storage-Key": key}, timeout=60
    )
    resp.raise_for_status()
    return resp.content, resp.headers.get("Content-Type", "application/octet-stream")

# ==================== STARTUP ====================

@app.on_event("startup")
async def startup():
    try:
        init_storage()
        logger.info("Storage initialized")
    except Exception as e:
        logger.error(f"Storage init failed: {e}")
    
    await db.users.create_index("email", unique=True)
    await db.password_reset_tokens.create_index("expires_at", expireAfterSeconds=0)
    await db.login_attempts.create_index("identifier")
    
    admin_email = os.environ.get("ADMIN_EMAIL", "admin@sistema.com")
    admin_password = os.environ.get("ADMIN_PASSWORD", "Admin@2024")
    existing = await db.users.find_one({"email": admin_email})
    if existing is None:
        hashed = hash_password(admin_password)
        await db.users.insert_one({
            "email": admin_email,
            "password_hash": hashed,
            "name": "Administrador",
            "role": "admin",
            "created_at": datetime.now(timezone.utc).isoformat()
        })
        logger.info(f"Admin user created: {admin_email}")
    elif not verify_password(admin_password, existing["password_hash"]):
        await db.users.update_one(
            {"email": admin_email},
            {"$set": {"password_hash": hash_password(admin_password)}}
        )
        logger.info(f"Admin password updated")
    
    credentials_content = f"""# Test Credentials

## Admin Account
- Email: {admin_email}
- Password: {admin_password}
- Role: admin

## Auth Endpoints
- POST /api/auth/register
- POST /api/auth/login
- POST /api/auth/logout
- GET /api/auth/me
- POST /api/auth/refresh
- POST /api/auth/forgot-password
- POST /api/auth/reset-password
"""
    Path("/app/memory").mkdir(exist_ok=True)
    Path("/app/memory/test_credentials.md").write_text(credentials_content)

# ==================== AUTH ENDPOINTS ====================

@api_router.post("/auth/register", response_model=UserResponse)
async def register(user_data: UserCreate, response: Response):
    email = user_data.email.lower()
    existing = await db.users.find_one({"email": email})
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    password_hash = hash_password(user_data.password)
    user_doc = {
        "email": email,
        "name": user_data.name,
        "password_hash": password_hash,
        "role": "user",
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    result = await db.users.insert_one(user_doc)
    user_id = str(result.inserted_id)
    
    access_token = create_access_token(user_id, email)
    refresh_token = create_refresh_token(user_id)
    
    response.set_cookie(key="access_token", value=access_token, httponly=True, secure=False, samesite="lax", max_age=900, path="/")
    response.set_cookie(key="refresh_token", value=refresh_token, httponly=True, secure=False, samesite="lax", max_age=604800, path="/")
    
    return UserResponse(
        id=user_id,
        name=user_data.name,
        email=email,
        role="user",
        created_at=user_doc["created_at"]
    )

@api_router.post("/auth/login", response_model=UserResponse)
async def login(credentials: UserLogin, request: Request, response: Response):
    email = credentials.email.lower()
    identifier = f"{request.client.host}:{email}"
    
    await check_brute_force(identifier)
    
    user = await db.users.find_one({"email": email})
    if not user or not verify_password(credentials.password, user["password_hash"]):
        await record_failed_login(identifier)
        raise HTTPException(status_code=401, detail="Invalid email or password")
    
    await clear_login_attempts(identifier)
    
    user_id = str(user["_id"])
    access_token = create_access_token(user_id, email)
    refresh_token = create_refresh_token(user_id)
    
    response.set_cookie(key="access_token", value=access_token, httponly=True, secure=False, samesite="lax", max_age=900, path="/")
    response.set_cookie(key="refresh_token", value=refresh_token, httponly=True, secure=False, samesite="lax", max_age=604800, path="/")
    
    return UserResponse(
        id=user_id,
        name=user["name"],
        email=user["email"],
        role=user["role"],
        created_at=user["created_at"]
    )

@api_router.post("/auth/logout")
async def logout(response: Response):
    response.delete_cookie("access_token", path="/")
    response.delete_cookie("refresh_token", path="/")
    return {"message": "Logged out successfully"}

@api_router.get("/auth/me", response_model=UserResponse)
async def get_me(request: Request):
    user = await get_current_user(request)
    return UserResponse(
        id=user["_id"],
        name=user["name"],
        email=user["email"],
        role=user["role"],
        created_at=user["created_at"]
    )

@api_router.post("/auth/refresh")
async def refresh_token(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="Refresh token not found")
    try:
        payload = jwt.decode(token, get_jwt_secret(), algorithms=[JWT_ALGORITHM])
        if payload.get("type") != "refresh":
            raise HTTPException(status_code=401, detail="Invalid token type")
        user = await db.users.find_one({"_id": ObjectId(payload["sub"])})
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        
        user_id = str(user["_id"])
        access_token = create_access_token(user_id, user["email"])
        response.set_cookie(key="access_token", value=access_token, httponly=True, secure=False, samesite="lax", max_age=900, path="/")
        return {"message": "Token refreshed"}
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")

@api_router.post("/auth/forgot-password")
async def forgot_password(data: ForgotPasswordRequest):
    email = data.email.lower()
    user = await db.users.find_one({"email": email})
    if not user:
        return {"message": "If the email exists, a reset link has been sent"}
    
    token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
    
    await db.password_reset_tokens.insert_one({
        "token": token,
        "user_id": str(user["_id"]),
        "expires_at": expires_at,
        "used": False
    })
    
    reset_link = f"{os.environ.get('FRONTEND_URL', 'http://localhost:3000')}/reset-password?token={token}"
    logger.info(f"Password reset link: {reset_link}")
    
    return {"message": "If the email exists, a reset link has been sent"}

@api_router.post("/auth/reset-password")
async def reset_password(data: ResetPasswordRequest):
    reset_token = await db.password_reset_tokens.find_one({"token": data.token})
    if not reset_token or reset_token.get("used"):
        raise HTTPException(status_code=400, detail="Invalid or expired token")
    
    if reset_token["expires_at"] < datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="Token has expired")
    
    new_password_hash = hash_password(data.new_password)
    await db.users.update_one(
        {"_id": ObjectId(reset_token["user_id"])},
        {"$set": {"password_hash": new_password_hash}}
    )
    
    await db.password_reset_tokens.update_one(
        {"token": data.token},
        {"$set": {"used": True}}
    )
    
    return {"message": "Password reset successfully"}

# ==================== PROJECT ENDPOINTS ====================

@api_router.post("/projects", response_model=ProjectResponse)
async def create_project(project: ProjectCreate, request: Request):
    user = await get_current_user(request)
    project_doc = project.model_dump()
    project_doc["user_id"] = user["_id"]
    project_doc["created_at"] = datetime.now(timezone.utc).isoformat()
    
    result = await db.projects.insert_one(project_doc)
    project_id = str(result.inserted_id)
    
    return ProjectResponse(
        id=project_id,
        **project.model_dump(),
        user_id=user["_id"],
        created_at=project_doc["created_at"]
    )

@api_router.get("/projects", response_model=List[ProjectResponse])
async def get_projects(request: Request):
    user = await get_current_user(request)
    projects = await db.projects.find({"user_id": user["_id"]}).to_list(1000)
    
    project_ids = [str(p["_id"]) for p in projects]
    
    # Batch fetch all expenses for all projects
    all_expenses = await db.expenses.find(
        {"project_id": {"$in": project_ids}},
        {"_id": 0, "project_id": 1, "amount": 1}
    ).to_list(100000)
    
    # Group by project_id
    expense_map = {}
    for exp in all_expenses:
        pid = exp["project_id"]
        if pid not in expense_map:
            expense_map[pid] = {"total": 0, "count": 0}
        expense_map[pid]["total"] += exp.get("amount", 0)
        expense_map[pid]["count"] += 1
    
    result = []
    for project in projects:
        project_id = str(project["_id"])
        stats = expense_map.get(project_id, {"total": 0, "count": 0})
        
        result.append(ProjectResponse(
            id=project_id,
            title=project["title"],
            responsible=project["responsible"],
            institution=project["institution"],
            start_date=project["start_date"],
            end_date=project["end_date"],
            budget=project["budget"],
            description=project.get("description", ""),
            user_id=project["user_id"],
            created_at=project["created_at"],
            total_expenses=stats["total"],
            expense_count=stats["count"]
        ))
    
    return result

@api_router.get("/projects/{project_id}", response_model=ProjectResponse)
async def get_project(project_id: str, request: Request):
    user = await get_current_user(request)
    try:
        project = await db.projects.find_one({"_id": ObjectId(project_id), "user_id": user["_id"]})
    except:
        raise HTTPException(status_code=404, detail="Project not found")
    
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    
    expenses = await db.expenses.find({"project_id": project_id}).to_list(10000)
    total_expenses = sum(exp.get("amount", 0) for exp in expenses)
    expense_count = len(expenses)
    
    return ProjectResponse(
        id=project_id,
        title=project["title"],
        responsible=project["responsible"],
        institution=project["institution"],
        start_date=project["start_date"],
        end_date=project["end_date"],
        budget=project["budget"],
        description=project.get("description", ""),
        user_id=project["user_id"],
        created_at=project["created_at"],
        total_expenses=total_expenses,
        expense_count=expense_count
    )

@api_router.put("/projects/{project_id}", response_model=ProjectResponse)
async def update_project(project_id: str, project_data: ProjectCreate, request: Request):
    user = await get_current_user(request)
    try:
        existing = await db.projects.find_one({"_id": ObjectId(project_id), "user_id": user["_id"]})
    except:
        raise HTTPException(status_code=404, detail="Project not found")
    
    if not existing:
        raise HTTPException(status_code=404, detail="Project not found")
    
    await db.projects.update_one(
        {"_id": ObjectId(project_id)},
        {"$set": project_data.model_dump()}
    )
    
    return await get_project(project_id, request)

@api_router.delete("/projects/{project_id}")
async def delete_project(project_id: str, request: Request):
    user = await get_current_user(request)
    try:
        result = await db.projects.delete_one({"_id": ObjectId(project_id), "user_id": user["_id"]})
    except:
        raise HTTPException(status_code=404, detail="Project not found")
    
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Project not found")
    
    await db.expenses.delete_many({"project_id": project_id})
    
    return {"message": "Project deleted successfully"}

# ==================== EXPENSE ENDPOINTS ====================

@api_router.post("/expenses", response_model=ExpenseResponse)
async def create_expense(expense: ExpenseCreate, request: Request):
    user = await get_current_user(request)
    
    try:
        project = await db.projects.find_one({"_id": ObjectId(expense.project_id), "user_id": user["_id"]})
    except:
        raise HTTPException(status_code=404, detail="Project not found")
    
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    
    expense_doc = expense.model_dump()
    expense_doc["user_id"] = user["_id"]
    expense_doc["created_at"] = datetime.now(timezone.utc).isoformat()
    
    result = await db.expenses.insert_one(expense_doc)
    expense_id = str(result.inserted_id)
    
    return ExpenseResponse(
        id=expense_id,
        **expense.model_dump(),
        user_id=user["_id"],
        created_at=expense_doc["created_at"],
        attachments=[]
    )

@api_router.get("/expenses", response_model=List[ExpenseResponse])
async def get_expenses(request: Request, project_id: Optional[str] = None):
    user = await get_current_user(request)
    
    query = {"user_id": user["_id"]}
    if project_id:
        query["project_id"] = project_id
    
    expenses = await db.expenses.find(query).to_list(10000)
    
    # Batch fetch all attachments for all expenses
    expense_ids = [str(e["_id"]) for e in expenses]
    all_attachments = await db.attachments.find(
        {"expense_id": {"$in": expense_ids}, "is_deleted": False}
    ).to_list(10000)
    
    # Group attachments by expense_id
    att_map = {}
    for att in all_attachments:
        eid = att["expense_id"]
        if eid not in att_map:
            att_map[eid] = []
        att_map[eid].append({
            "id": str(att["_id"]),
            "original_filename": att["original_filename"],
            "storage_path": att["storage_path"],
            "content_type": att["content_type"],
            "size": att["size"]
        })
    
    # Batch fetch rubrica names
    rubrica_ids = list(set(e.get("rubrica_id") for e in expenses if e.get("rubrica_id")))
    rubrica_map = {}
    if rubrica_ids:
        rubricas = await db.rubricas.find(
            {"_id": {"$in": [ObjectId(rid) for rid in rubrica_ids]}},
            {"name": 1}
        ).to_list(1000)
        rubrica_map = {str(r["_id"]): r["name"] for r in rubricas}
    
    result = []
    for expense in expenses:
        expense_id = str(expense["_id"])
        rid = expense.get("rubrica_id")
        
        result.append(ExpenseResponse(
            id=expense_id,
            project_id=expense["project_id"],
            description=expense["description"],
            amount=expense["amount"],
            date=expense["date"],
            category=expense["category"],
            status=expense["status"],
            user_id=expense["user_id"],
            created_at=expense["created_at"],
            attachments=att_map.get(expense_id, []),
            rubrica_id=rid,
            rubrica_name=rubrica_map.get(rid) if rid else None
        ))
    
    return result

@api_router.get("/expenses/{expense_id}", response_model=ExpenseResponse)
async def get_expense(expense_id: str, request: Request):
    user = await get_current_user(request)
    try:
        expense = await db.expenses.find_one({"_id": ObjectId(expense_id), "user_id": user["_id"]})
    except:
        raise HTTPException(status_code=404, detail="Expense not found")
    
    if not expense:
        raise HTTPException(status_code=404, detail="Expense not found")
    
    attachments = await db.attachments.find({"expense_id": expense_id, "is_deleted": False}).to_list(100)
    attachment_list = [{
        "id": str(att["_id"]),
        "original_filename": att["original_filename"],
        "storage_path": att["storage_path"],
        "content_type": att["content_type"],
        "size": att["size"]
    } for att in attachments]
    
    rid = expense.get("rubrica_id")
    rubrica_name = None
    if rid:
        rubrica = await db.rubricas.find_one({"_id": ObjectId(rid)}, {"name": 1})
        rubrica_name = rubrica["name"] if rubrica else None
    
    return ExpenseResponse(
        id=expense_id,
        project_id=expense["project_id"],
        description=expense["description"],
        amount=expense["amount"],
        date=expense["date"],
        category=expense["category"],
        status=expense["status"],
        user_id=expense["user_id"],
        created_at=expense["created_at"],
        attachments=attachment_list,
        rubrica_id=rid,
        rubrica_name=rubrica_name
    )

@api_router.put("/expenses/{expense_id}", response_model=ExpenseResponse)
async def update_expense(expense_id: str, expense_data: ExpenseCreate, request: Request):
    user = await get_current_user(request)
    try:
        existing = await db.expenses.find_one({"_id": ObjectId(expense_id), "user_id": user["_id"]})
    except:
        raise HTTPException(status_code=404, detail="Expense not found")
    
    if not existing:
        raise HTTPException(status_code=404, detail="Expense not found")
    
    await db.expenses.update_one(
        {"_id": ObjectId(expense_id)},
        {"$set": expense_data.model_dump()}
    )
    
    return await get_expense(expense_id, request)

@api_router.delete("/expenses/{expense_id}")
async def delete_expense(expense_id: str, request: Request):
    user = await get_current_user(request)
    try:
        result = await db.expenses.delete_one({"_id": ObjectId(expense_id), "user_id": user["_id"]})
    except:
        raise HTTPException(status_code=404, detail="Expense not found")
    
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Expense not found")
    
    await db.attachments.update_many(
        {"expense_id": expense_id},
        {"$set": {"is_deleted": True}}
    )
    
    return {"message": "Expense deleted successfully"}

# ==================== ATTACHMENT ENDPOINTS ====================

@api_router.post("/attachments/upload/{expense_id}")
async def upload_attachment(expense_id: str, file: UploadFile, request: Request):
    user = await get_current_user(request)
    
    try:
        expense = await db.expenses.find_one({"_id": ObjectId(expense_id), "user_id": user["_id"]})
    except:
        raise HTTPException(status_code=404, detail="Expense not found")
    
    if not expense:
        raise HTTPException(status_code=404, detail="Expense not found")
    
    ext = file.filename.split(".")[-1] if "." in file.filename else "bin"
    path = f"{APP_NAME}/uploads/{user['_id']}/{uuid.uuid4()}.{ext}"
    data = await file.read()
    
    result = put_object(path, data, file.content_type or "application/octet-stream")
    
    attachment_doc = {
        "expense_id": expense_id,
        "storage_path": result["path"],
        "original_filename": file.filename,
        "content_type": file.content_type or "application/octet-stream",
        "size": result["size"],
        "is_deleted": False,
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    
    att_result = await db.attachments.insert_one(attachment_doc)
    
    return {
        "id": str(att_result.inserted_id),
        "storage_path": result["path"],
        "original_filename": file.filename,
        "size": result["size"]
    }

@api_router.get("/attachments/{attachment_id}/download")
async def download_attachment(attachment_id: str, request: Request, auth: str = Query(None)):
    try:
        user = await get_current_user(request)
    except:
        if auth:
            try:
                payload = jwt.decode(auth, get_jwt_secret(), algorithms=[JWT_ALGORITHM])
                user = await db.users.find_one({"_id": ObjectId(payload["sub"])})
                if not user:
                    raise HTTPException(status_code=401, detail="Unauthorized")
            except:
                raise HTTPException(status_code=401, detail="Unauthorized")
        else:
            raise HTTPException(status_code=401, detail="Unauthorized")
    
    try:
        attachment = await db.attachments.find_one({"_id": ObjectId(attachment_id), "is_deleted": False})
    except:
        raise HTTPException(status_code=404, detail="Attachment not found")
    
    if not attachment:
        raise HTTPException(status_code=404, detail="Attachment not found")
    
    data, content_type = get_object(attachment["storage_path"])
    return Response(content=data, media_type=attachment.get("content_type", content_type))

@api_router.delete("/attachments/{attachment_id}")
async def delete_attachment(attachment_id: str, request: Request):
    user = await get_current_user(request)
    
    try:
        attachment = await db.attachments.find_one({"_id": ObjectId(attachment_id)})
    except:
        raise HTTPException(status_code=404, detail="Attachment not found")
    
    if not attachment:
        raise HTTPException(status_code=404, detail="Attachment not found")
    
    expense = await db.expenses.find_one({"_id": ObjectId(attachment["expense_id"]), "user_id": user["_id"]})
    if not expense:
        raise HTTPException(status_code=403, detail="Forbidden")
    
    await db.attachments.update_one(
        {"_id": ObjectId(attachment_id)},
        {"$set": {"is_deleted": True}}
    )
    
    return {"message": "Attachment deleted successfully"}

# ==================== DASHBOARD ENDPOINTS ====================

async def _get_rubricas_summary(user_id: str) -> list:
    """Fetch all rubricas across all user projects with spend data."""
    rubricas = await db.rubricas.find({"user_id": user_id}).to_list(10000)
    if not rubricas:
        return []
    
    rubrica_ids = [str(r["_id"]) for r in rubricas]
    expenses = await db.expenses.find(
        {"rubrica_id": {"$in": rubrica_ids}},
        {"rubrica_id": 1, "amount": 1}
    ).to_list(100000)
    
    spent_map = {}
    for exp in expenses:
        rid = exp.get("rubrica_id")
        if rid:
            spent_map[rid] = spent_map.get(rid, 0) + exp.get("amount", 0)
    
    # Fetch project titles
    project_ids = list(set(r["project_id"] for r in rubricas))
    projects = await db.projects.find(
        {"_id": {"$in": [ObjectId(pid) for pid in project_ids]}},
        {"title": 1}
    ).to_list(1000)
    project_map = {str(p["_id"]): p["title"] for p in projects}
    
    result = []
    for r in rubricas:
        rid = str(r["_id"])
        spent = spent_map.get(rid, 0)
        limit = r["budget_limit"]
        percentage = (spent / limit * 100) if limit > 0 else 0
        result.append({
            "id": rid,
            "name": r["name"],
            "project_name": project_map.get(r["project_id"], "N/A"),
            "budget_limit": limit,
            "spent": round(spent, 2),
            "remaining": round(limit - spent, 2),
            "percentage_used": round(percentage, 2),
        })
    
    return result

@api_router.get("/dashboard/stats", response_model=DashboardStats)
async def get_dashboard_stats(request: Request):
    user = await get_current_user(request)
    
    projects = await db.projects.find({"user_id": user["_id"]}, {"budget": 1}).to_list(10000)
    expenses = await db.expenses.find(
        {"user_id": user["_id"]},
        {"amount": 1, "category": 1, "status": 1, "project_id": 1, "description": 1, "date": 1, "user_id": 1, "created_at": 1}
    ).to_list(10000)
    
    total_budget = sum(p.get("budget", 0) for p in projects)
    total_expenses = sum(e.get("amount", 0) for e in expenses)
    budget_used_percentage = (total_expenses / total_budget * 100) if total_budget > 0 else 0
    
    expenses_by_category = {}
    expenses_by_status = {}
    
    for expense in expenses:
        category = expense.get("category", "Outros")
        status = expense.get("status", "Pendente")
        amount = expense.get("amount", 0)
        
        expenses_by_category[category] = expenses_by_category.get(category, 0) + amount
        expenses_by_status[status] = expenses_by_status.get(status, 0) + 1
    
    recent_expenses_data = sorted(expenses, key=lambda x: x.get("created_at", ""), reverse=True)[:5]
    recent_expenses = []
    for exp in recent_expenses_data:
        recent_expenses.append(ExpenseResponse(
            id=str(exp["_id"]),
            project_id=exp["project_id"],
            description=exp["description"],
            amount=exp["amount"],
            date=exp["date"],
            category=exp["category"],
            status=exp["status"],
            user_id=exp["user_id"],
            created_at=exp["created_at"],
            attachments=[]
        ))
    
    return DashboardStats(
        total_projects=len(projects),
        total_expenses=total_expenses,
        total_expense_count=len(expenses),
        budget_used_percentage=round(budget_used_percentage, 2),
        expenses_by_category=expenses_by_category,
        expenses_by_status=expenses_by_status,
        recent_expenses=recent_expenses,
        rubricas_summary=await _get_rubricas_summary(user["_id"])
    )

# ==================== EXPORT ENDPOINTS ====================

@api_router.get("/reports/export/excel")
async def export_excel(request: Request, project_id: Optional[str] = None):
    user = await get_current_user(request)
    
    query = {"user_id": user["_id"]}
    if project_id:
        query["project_id"] = project_id
    
    expenses = await db.expenses.find(query).to_list(10000)
    
    # Pre-fetch all projects and rubricas
    project_ids = list(set(e["project_id"] for e in expenses))
    projects_list = await db.projects.find(
        {"_id": {"$in": [ObjectId(pid) for pid in project_ids]}},
        {"title": 1}
    ).to_list(1000)
    project_title_map = {str(p["_id"]): p["title"] for p in projects_list}
    
    rubrica_ids = list(set(e.get("rubrica_id") for e in expenses if e.get("rubrica_id")))
    rubrica_map = {}
    if rubrica_ids:
        rubricas_list = await db.rubricas.find(
            {"_id": {"$in": [ObjectId(rid) for rid in rubrica_ids]}}
        ).to_list(1000)
        rubrica_map = {str(r["_id"]): r for r in rubricas_list}
    
    wb = Workbook()
    
    header_fill = PatternFill(start_color="002FA7", end_color="002FA7", fill_type="solid")
    header_font = Font(bold=True, color="FFFFFF")
    section_fill = PatternFill(start_color="E5E7EB", end_color="E5E7EB", fill_type="solid")
    section_font = Font(bold=True, size=11)
    
    # Sheet 1: All expenses
    ws = wb.active
    ws.title = "Despesas Geral"
    
    headers = ["Data", "Descricao", "Categoria", "Rubrica", "Valor (R$)", "Status", "Projeto"]
    ws.append(headers)
    for cell in ws[1]:
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center")
    
    for expense in expenses:
        rid = expense.get("rubrica_id")
        rubrica_name = rubrica_map.get(rid, {}).get("name", "--") if rid else "--"
        ws.append([
            expense["date"],
            expense["description"],
            expense["category"],
            rubrica_name,
            expense["amount"],
            expense["status"],
            project_title_map.get(expense["project_id"], "N/A")
        ])
    
    # Auto-width
    for column in ws.columns:
        max_length = 0
        column_letter = column[0].column_letter
        for cell in column:
            try:
                if len(str(cell.value)) > max_length:
                    max_length = len(str(cell.value))
            except:
                pass
        ws.column_dimensions[column_letter].width = min(max_length + 2, 50)
    
    # Sheet 2: Grouped by Rubrica
    ws2 = wb.create_sheet("Por Rubrica")
    
    # Group expenses by rubrica
    grouped = {}
    no_rubrica = []
    for expense in expenses:
        rid = expense.get("rubrica_id")
        if rid and rid in rubrica_map:
            if rid not in grouped:
                grouped[rid] = []
            grouped[rid].append(expense)
        else:
            no_rubrica.append(expense)
    
    row_num = 1
    for rid, rubrica_expenses in grouped.items():
        rubrica = rubrica_map[rid]
        spent = sum(e["amount"] for e in rubrica_expenses)
        limit = rubrica["budget_limit"]
        pct = (spent / limit * 100) if limit > 0 else 0
        
        # Rubrica header
        ws2.append([f"Rubrica: {rubrica['name']}", "", f"Limite: R$ {limit:.2f}", f"Gasto: R$ {spent:.2f}", f"Utilizado: {pct:.1f}%"])
        for cell in ws2[ws2.max_row]:
            cell.fill = section_fill
            cell.font = section_font
        
        ws2.append(["Data", "Descricao", "Categoria", "Valor (R$)", "Status"])
        for cell in ws2[ws2.max_row]:
            cell.fill = header_fill
            cell.font = header_font
        
        for expense in rubrica_expenses:
            ws2.append([
                expense["date"],
                expense["description"],
                expense["category"],
                expense["amount"],
                expense["status"],
            ])
        
        ws2.append([])  # blank row
    
    if no_rubrica:
        ws2.append(["Sem Rubrica Vinculada"])
        for cell in ws2[ws2.max_row]:
            cell.fill = section_fill
            cell.font = section_font
        
        ws2.append(["Data", "Descricao", "Categoria", "Valor (R$)", "Status"])
        for cell in ws2[ws2.max_row]:
            cell.fill = header_fill
            cell.font = header_font
        
        for expense in no_rubrica:
            ws2.append([
                expense["date"],
                expense["description"],
                expense["category"],
                expense["amount"],
                expense["status"],
            ])
    
    # Auto-width sheet 2
    for column in ws2.columns:
        max_length = 0
        column_letter = column[0].column_letter
        for cell in column:
            try:
                if len(str(cell.value)) > max_length:
                    max_length = len(str(cell.value))
            except:
                pass
        ws2.column_dimensions[column_letter].width = min(max_length + 2, 50)
    
    # Sheet 3: Rubrica Summary
    ws3 = wb.create_sheet("Resumo Rubricas")
    ws3.append(["Rubrica", "Limite (R$)", "Gasto (R$)", "Disponivel (R$)", "Utilizado (%)"])
    for cell in ws3[1]:
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center")
    
    for rid, rubrica in rubrica_map.items():
        rubrica_expenses = grouped.get(rid, [])
        spent = sum(e["amount"] for e in rubrica_expenses)
        limit = rubrica["budget_limit"]
        pct = (spent / limit * 100) if limit > 0 else 0
        ws3.append([rubrica["name"], limit, spent, limit - spent, round(pct, 1)])
    
    for column in ws3.columns:
        max_length = 0
        column_letter = column[0].column_letter
        for cell in column:
            try:
                if len(str(cell.value)) > max_length:
                    max_length = len(str(cell.value))
            except:
                pass
        ws3.column_dimensions[column_letter].width = min(max_length + 2, 50)
    
    output = BytesIO()
    wb.save(output)
    output.seek(0)
    
    return Response(
        content=output.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": "attachment; filename=relatorio_despesas.xlsx"}
    )

@api_router.get("/reports/export/pdf")
async def export_pdf(request: Request, project_id: Optional[str] = None):
    user = await get_current_user(request)
    
    query = {"user_id": user["_id"]}
    if project_id:
        query["project_id"] = project_id
    
    expenses = await db.expenses.find(query).to_list(10000)
    
    # Pre-fetch rubricas
    rubrica_ids = list(set(e.get("rubrica_id") for e in expenses if e.get("rubrica_id")))
    rubrica_map = {}
    if rubrica_ids:
        rubricas_list = await db.rubricas.find(
            {"_id": {"$in": [ObjectId(rid) for rid in rubrica_ids]}}
        ).to_list(1000)
        rubrica_map = {str(r["_id"]): r for r in rubricas_list}
    
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4)
    elements = []
    styles = getSampleStyleSheet()
    
    title = Paragraph("Relatorio de Prestacao de Contas", styles["Title"])
    elements.append(title)
    elements.append(Spacer(1, 0.3*inch))
    
    # Rubrica Summary Table
    if rubrica_map:
        elements.append(Paragraph("<b>Resumo por Rubrica</b>", styles["Heading2"]))
        elements.append(Spacer(1, 0.15*inch))
        
        summary_data = [["Rubrica", "Limite (R$)", "Gasto (R$)", "Disponivel (R$)", "Utilizado (%)"]]
        
        grouped = {}
        for expense in expenses:
            rid = expense.get("rubrica_id")
            if rid and rid in rubrica_map:
                if rid not in grouped:
                    grouped[rid] = []
                grouped[rid].append(expense)
        
        for rid, rubrica in rubrica_map.items():
            rubrica_expenses = grouped.get(rid, [])
            spent = sum(e["amount"] for e in rubrica_expenses)
            limit = rubrica["budget_limit"]
            pct = (spent / limit * 100) if limit > 0 else 0
            summary_data.append([
                rubrica["name"],
                f"R$ {limit:.2f}",
                f"R$ {spent:.2f}",
                f"R$ {(limit - spent):.2f}",
                f"{pct:.1f}%"
            ])
        
        summary_table = Table(summary_data, colWidths=[1.8*inch, 1.3*inch, 1.3*inch, 1.3*inch, 1.0*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#002FA7")),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 9),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
            ('BACKGROUND', (0, 1), (-1, -1), colors.white),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('FONTSIZE', (0, 1), (-1, -1), 8),
        ]))
        elements.append(summary_table)
        elements.append(Spacer(1, 0.4*inch))
    
    # Detailed expenses grouped by rubrica
    elements.append(Paragraph("<b>Detalhamento de Despesas</b>", styles["Heading2"]))
    elements.append(Spacer(1, 0.15*inch))
    
    # Group expenses
    grouped_all = {}
    no_rubrica = []
    for expense in expenses:
        rid = expense.get("rubrica_id")
        if rid and rid in rubrica_map:
            if rid not in grouped_all:
                grouped_all[rid] = []
            grouped_all[rid].append(expense)
        else:
            no_rubrica.append(expense)
    
    for rid, rubrica_expenses in grouped_all.items():
        rubrica = rubrica_map[rid]
        spent = sum(e["amount"] for e in rubrica_expenses)
        elements.append(Paragraph(f"<b>{rubrica['name']}</b> - Limite: R$ {rubrica['budget_limit']:.2f} | Gasto: R$ {spent:.2f}", styles["Normal"]))
        elements.append(Spacer(1, 0.1*inch))
        
        data = [["Data", "Descricao", "Categoria", "Valor (R$)", "Status"]]
        for expense in rubrica_expenses:
            desc = expense["description"][:30] + "..." if len(expense["description"]) > 30 else expense["description"]
            data.append([expense["date"], desc, expense["category"], f"R$ {expense['amount']:.2f}", expense["status"]])
        
        table = Table(data, colWidths=[1.2*inch, 2.5*inch, 1.5*inch, 1.2*inch, 1.0*inch])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#111827")),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 8),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
            ('BACKGROUND', (0, 1), (-1, -1), colors.white),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('FONTSIZE', (0, 1), (-1, -1), 7),
        ]))
        elements.append(table)
        elements.append(Spacer(1, 0.25*inch))
    
    if no_rubrica:
        elements.append(Paragraph("<b>Sem Rubrica Vinculada</b>", styles["Normal"]))
        elements.append(Spacer(1, 0.1*inch))
        
        data = [["Data", "Descricao", "Categoria", "Valor (R$)", "Status"]]
        for expense in no_rubrica:
            desc = expense["description"][:30] + "..." if len(expense["description"]) > 30 else expense["description"]
            data.append([expense["date"], desc, expense["category"], f"R$ {expense['amount']:.2f}", expense["status"]])
        
        table = Table(data, colWidths=[1.2*inch, 2.5*inch, 1.5*inch, 1.2*inch, 1.0*inch])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#111827")),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 8),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
            ('BACKGROUND', (0, 1), (-1, -1), colors.white),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('FONTSIZE', (0, 1), (-1, -1), 7),
        ]))
        elements.append(table)
    
    elements.append(Spacer(1, 0.3*inch))
    total = sum(e["amount"] for e in expenses)
    total_text = Paragraph(f"<b>Total de Despesas: R$ {total:.2f}</b>", styles["Normal"])
    elements.append(total_text)
    
    doc.build(elements)
    buffer.seek(0)
    
    return Response(
        content=buffer.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=relatorio_despesas.pdf"}
    )

# ==================== RUBRICA ENDPOINTS ====================

@api_router.post("/projects/{project_id}/rubricas", response_model=RubricaResponse)
async def create_rubrica(project_id: str, rubrica: RubricaCreate, request: Request):
    user = await get_current_user(request)
    
    try:
        project = await db.projects.find_one({"_id": ObjectId(project_id), "user_id": user["_id"]})
    except:
        raise HTTPException(status_code=404, detail="Project not found")
    
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    
    rubrica_doc = rubrica.model_dump()
    rubrica_doc["project_id"] = project_id
    rubrica_doc["user_id"] = user["_id"]
    rubrica_doc["created_at"] = datetime.now(timezone.utc).isoformat()
    
    result = await db.rubricas.insert_one(rubrica_doc)
    
    return RubricaResponse(
        id=str(result.inserted_id),
        project_id=project_id,
        name=rubrica.name,
        budget_limit=rubrica.budget_limit,
        spent=0.0,
        expense_count=0,
        percentage_used=0.0,
        created_at=rubrica_doc["created_at"]
    )

@api_router.get("/projects/{project_id}/rubricas", response_model=List[RubricaResponse])
async def get_rubricas(project_id: str, request: Request):
    user = await get_current_user(request)
    
    try:
        project = await db.projects.find_one({"_id": ObjectId(project_id), "user_id": user["_id"]})
    except:
        raise HTTPException(status_code=404, detail="Project not found")
    
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    
    rubricas = await db.rubricas.find({"project_id": project_id}).to_list(1000)
    rubrica_ids = [str(r["_id"]) for r in rubricas]
    
    # Batch fetch expenses linked to rubricas
    expenses = await db.expenses.find(
        {"project_id": project_id, "rubrica_id": {"$in": rubrica_ids}},
        {"rubrica_id": 1, "amount": 1}
    ).to_list(100000)
    
    # Group by rubrica_id
    spent_map = {}
    count_map = {}
    for exp in expenses:
        rid = exp.get("rubrica_id")
        if rid:
            spent_map[rid] = spent_map.get(rid, 0) + exp.get("amount", 0)
            count_map[rid] = count_map.get(rid, 0) + 1
    
    result = []
    for rubrica in rubricas:
        rid = str(rubrica["_id"])
        spent = spent_map.get(rid, 0)
        limit = rubrica["budget_limit"]
        percentage = (spent / limit * 100) if limit > 0 else 0
        
        result.append(RubricaResponse(
            id=rid,
            project_id=project_id,
            name=rubrica["name"],
            budget_limit=limit,
            spent=round(spent, 2),
            expense_count=count_map.get(rid, 0),
            percentage_used=round(percentage, 2),
            created_at=rubrica["created_at"]
        ))
    
    return result

@api_router.put("/rubricas/{rubrica_id}", response_model=RubricaResponse)
async def update_rubrica(rubrica_id: str, rubrica_data: RubricaCreate, request: Request):
    user = await get_current_user(request)
    
    try:
        existing = await db.rubricas.find_one({"_id": ObjectId(rubrica_id), "user_id": user["_id"]})
    except:
        raise HTTPException(status_code=404, detail="Rubrica not found")
    
    if not existing:
        raise HTTPException(status_code=404, detail="Rubrica not found")
    
    await db.rubricas.update_one(
        {"_id": ObjectId(rubrica_id)},
        {"$set": {"name": rubrica_data.name, "budget_limit": rubrica_data.budget_limit}}
    )
    
    # Calculate spent
    expenses = await db.expenses.find(
        {"rubrica_id": rubrica_id},
        {"amount": 1}
    ).to_list(100000)
    spent = sum(e.get("amount", 0) for e in expenses)
    percentage = (spent / rubrica_data.budget_limit * 100) if rubrica_data.budget_limit > 0 else 0
    
    return RubricaResponse(
        id=rubrica_id,
        project_id=existing["project_id"],
        name=rubrica_data.name,
        budget_limit=rubrica_data.budget_limit,
        spent=round(spent, 2),
        expense_count=len(expenses),
        percentage_used=round(percentage, 2),
        created_at=existing["created_at"]
    )

@api_router.delete("/rubricas/{rubrica_id}")
async def delete_rubrica(rubrica_id: str, request: Request):
    user = await get_current_user(request)
    
    try:
        result = await db.rubricas.delete_one({"_id": ObjectId(rubrica_id), "user_id": user["_id"]})
    except:
        raise HTTPException(status_code=404, detail="Rubrica not found")
    
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Rubrica not found")
    
    # Unlink expenses from this rubrica
    await db.expenses.update_many(
        {"rubrica_id": rubrica_id},
        {"$set": {"rubrica_id": None}}
    )
    
    return {"message": "Rubrica deleted successfully"}

app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()
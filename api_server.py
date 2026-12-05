import os, re, json, secrets, socket, ipaddress, hashlib, hmac, time
from dotenv import load_dotenv
load_dotenv()
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse
from io import BytesIO
from typing import Optional

from fastapi import FastAPI, HTTPException, Depends, Request, UploadFile, File
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, EmailStr
from sqlalchemy import create_engine, String, Integer, DateTime, Text, ForeignKey, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from PIL import Image

APP_SECRET = os.getenv("APP_SECRET")
if not APP_SECRET or len(APP_SECRET) < 32:
    # Local development fallback only. Set a long random APP_SECRET in production.
    APP_SECRET = "LOCAL-ONLY-change-this-secret-before-deployment-2026"
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./cybershield.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

class Base(DeclarativeBase): pass
class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(60))
    password_hash: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))
class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    scan_type: Mapped[str] = mapped_column(String(20))
    subject: Mapped[str] = mapped_column(String(2048))
    score: Mapped[int] = mapped_column(Integer)
    verdict: Mapped[str] = mapped_column(String(40))
    details: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

Base.metadata.create_all(engine)
serializer = URLSafeTimedSerializer(APP_SECRET, salt="cybershield-session")
app = FastAPI(title="CyberShield AI API", version="1.0.0")
origins = [x.strip() for x in os.getenv("ALLOWED_ORIGINS", "").split(",") if x.strip()]
if origins:
    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True, allow_methods=["GET","POST"], allow_headers=["Content-Type","Authorization"])

def db_session():
    db = SessionLocal()
    try: yield db
    finally: db.close()

def hash_password(password: str, salt: Optional[bytes] = None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
    return salt.hex() + "$" + digest.hex()

def verify_password(password: str, stored: str):
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        test = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 310_000)
        return hmac.compare_digest(test.hex(), digest_hex)
    except Exception: return False

def issue_token(user_id: int):
    return serializer.dumps({"uid": user_id})

def current_user(request: Request, db: Session = Depends(db_session)):
    token = request.cookies.get("cs_session")
    if not token:
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "): token = auth[7:]
    if not token: raise HTTPException(401, "Please sign in.")
    try: payload = serializer.loads(token, max_age=60*60*24*7)
    except (BadSignature, SignatureExpired): raise HTTPException(401, "Session expired. Please sign in again.")
    user = db.get(User, int(payload["uid"]))
    if not user: raise HTTPException(401, "Account not found.")
    return user

class RegisterIn(BaseModel):
    name: str = Field(min_length=2, max_length=60)
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)
class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
class AccountIn(BaseModel):
    platform: str = Field(pattern="^(Instagram|Facebook)$")
    username: str = Field(min_length=1, max_length=60, pattern="^[A-Za-z0-9._]+$")
class WebsiteIn(BaseModel):
    url: str = Field(min_length=4, max_length=2048)

# Small in-memory limiter: useful starter protection; use Redis-backed limits at scale.
hits = {}
def rate_limit(request: Request, bucket: str, limit=12, window=60):
    key = (request.client.host if request.client else "unknown", bucket)
    now = time.time()
    recent = [t for t in hits.get(key, []) if now-t < window]
    if len(recent) >= limit: raise HTTPException(429, "Too many requests. Please wait a minute.")
    recent.append(now); hits[key] = recent

def save_scan(db, user, kind, subject, score, verdict, details):
    row = Scan(id=secrets.token_urlsafe(12), user_id=user.id, scan_type=kind,
               subject=subject, score=score, verdict=verdict, details=json.dumps(details),
               created_at=datetime.now(timezone.utc))
    db.add(row); db.commit(); db.refresh(row)
    return row

@app.get("/api/health")
def health(): return {"status":"ok","service":"CyberShield AI"}

@app.post("/api/auth/register")
def register(data: RegisterIn, request: Request, db: Session = Depends(db_session)):
    rate_limit(request, "register", 5)
    email = str(data.email).lower().strip()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(409, "An account with this email already exists.")
    user = User(email=email, display_name=data.name.strip(), password_hash=hash_password(data.password))
    db.add(user); db.commit(); db.refresh(user)
    token = issue_token(user.id)
    return {"token": token, "user":{"name":user.display_name,"email":user.email}}

@app.post("/api/auth/login")
def login(data: LoginIn, request: Request, db: Session = Depends(db_session)):
    rate_limit(request, "login", 10)
    user = db.scalar(select(User).where(User.email == str(data.email).lower().strip()))
    if not user or not verify_password(data.password, user.password_hash):
        raise HTTPException(401, "Email or password is incorrect.")
    return {"token":issue_token(user.id),"user":{"name":user.display_name,"email":user.email}}

@app.get("/api/me")
def me(user: User = Depends(current_user)):
    return {"name":user.display_name,"email":user.email}

@app.post("/api/scan/account")
def scan_account(data: AccountIn, request: Request, user: User = Depends(current_user), db: Session = Depends(db_session)):
    rate_limit(request, "account_scan", 20)
    username = data.username.strip().lstrip("@")
    points, findings = 0, []
    if len(username) < 4: points += 15; findings.append("Very short username; this alone does not indicate fraud.")
    if re.search(r"(official|real|support|admin|help|verified)", username, re.I):
        points += 12; findings.append("Uses authority-style wording that impersonators sometimes choose.")
    if re.search(r"\d{4,}", username): points += 8; findings.append("Contains a long digit sequence.")
    if username.count(".") + username.count("_") >= 3:
        points += 10; findings.append("Contains several separators.")
    if re.search(r"(giveaway|freegift|crypto|investment|airdrop)", username, re.I):
        points += 18; findings.append("Contains promotional or finance-related terms often seen in scam naming.")
    score = min(points, 100)
    verdict = "More signals to review" if score >= 35 else "No strong username signals"
    if not findings: findings.append("No obvious username-pattern flags were detected.")
    details = {"platform":data.platform,"username":username,"risk_score":score,"verdict":verdict,
               "findings":findings,"limitations":"Username-only heuristic. It cannot inspect private profile data, ownership, posts, followers, or platform verification. It is not an AI-confirmed fake-account verdict."}
    row = save_scan(db,user,"account",f"{data.platform}: @{username}",score,verdict,details)
    return {"scan_id":row.id,**details}

def is_public_host(host):
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_global
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            ips = {ipaddress.ip_address(item[4][0]) for item in infos}
            return bool(ips) and all(ip.is_global for ip in ips)
        except Exception: return False

@app.post("/api/scan/website")
def scan_website(data: WebsiteIn, request: Request, user: User = Depends(current_user), db: Session = Depends(db_session)):
    rate_limit(request, "website_scan", 20)
    raw = data.url.strip()
    candidate = raw if "://" in raw else "https://" + raw
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http","https") or not parsed.hostname or parsed.username or parsed.password:
        raise HTTPException(400, "Enter a valid http or https website address.")
    host = parsed.hostname.lower().rstrip(".")
    if not is_public_host(host):
        raise HTTPException(400, "Private, local, or unresolvable network addresses cannot be scanned.")
    points, findings = 0, []
    if parsed.scheme == "http": points += 20; findings.append("The URL uses HTTP rather than encrypted HTTPS.")
    if "xn--" in host: points += 20; findings.append("Internationalized domain encoding detected; check for look-alike characters.")
    if len(host) > 35: points += 10; findings.append("Unusually long hostname.")
    if host.count("-") >= 3: points += 10; findings.append("Hostname contains several hyphens.")
    if len(parsed.path) > 80: points += 8; findings.append("Unusually long URL path.")
    if "@" in raw: points += 25; findings.append("Contains an @ symbol, which can make URLs misleading.")
    if re.search(r"(login|verify|account|password|secure|wallet)", (host+parsed.path), re.I):
        points += 8; findings.append("Contains account or credential-related wording.")
    score = min(points,100)
    verdict = "Review carefully" if score >= 30 else "No major URL-pattern flags"
    if not findings: findings.append("No major URL-pattern flags were detected.")
    details = {"url":candidate,"hostname":host,"risk_score":score,"verdict":verdict,"findings":findings,
               "limitations":"Heuristic URL inspection only. This does not prove a website is safe or malicious and does not submit the URL to an external reputation database."}
    row = save_scan(db,user,"website",candidate,score,verdict,details)
    return {"scan_id":row.id,**details}



@app.post("/api/scan/profile-photo")
async def scan_profile_photo(
    request: Request,
    photo: UploadFile = File(...),
    user: User = Depends(current_user),
    db: Session = Depends(db_session)
):
    """Privacy-conscious image metadata review; not an AI-image classifier."""
    rate_limit(request, "photo_scan", 8)
    allowed = {"image/jpeg", "image/png", "image/webp"}
    if photo.content_type not in allowed:
        raise HTTPException(400, "Upload a JPG, PNG, or WEBP image.")
    raw = await photo.read(5 * 1024 * 1024 + 1)
    if len(raw) > 5 * 1024 * 1024:
        raise HTTPException(413, "Image must be 5 MB or smaller.")
    try:
        image = Image.open(BytesIO(raw))
        image.verify()
        image = Image.open(BytesIO(raw))
    except Exception:
        raise HTTPException(400, "The uploaded file is not a valid supported image.")

    width, height = image.size
    if width < 32 or height < 32 or width > 12000 or height > 12000:
        raise HTTPException(400, "Image dimensions are not supported.")

    metadata_text = " ".join(str(v) for v in image.info.values()).lower()
    metadata_text += " " + " ".join(str(k) for k in image.info.keys()).lower()
    ai_terms = ["stable diffusion", "midjourney", "dall-e", "dalle",
                "adobe firefly", "leonardo.ai", "comfyui", "automatic1111"]
    matches = [term for term in ai_terms if term in metadata_text]
    findings = [
        f"Image dimensions: {width} × {height}.",
        "The file was checked for readable metadata only."
    ]
    if matches:
        findings.append("Metadata contains a tool name sometimes associated with AI image generation: " + ", ".join(matches) + ".")
    else:
        findings.append("No recognised AI-tool signature was found in the readable metadata.")
    findings.append("Metadata can be removed or edited, and many social platforms strip it during upload.")

    details = {
        "risk_score": 0,
        "verdict": "Inconclusive — AI origin not verified",
        "findings": findings,
        "limitations": "This is NOT an AI-image detector. It does not determine whether a person or image is real, AI-generated, stolen, or authentic. A proper trained classifier and labelled test dataset are required. The uploaded image is processed in memory and is not saved as an image file."
    }
    row = save_scan(db, user, "photo", photo.filename or "Uploaded profile photo", 0,
                    details["verdict"], details)
    return {"scan_id": row.id, **details}

@app.get("/api/history")
def history(user: User = Depends(current_user), db: Session = Depends(db_session)):
    rows = db.scalars(select(Scan).where(Scan.user_id==user.id).order_by(Scan.created_at.desc()).limit(30)).all()
    return [{"id":r.id,"type":r.scan_type,"subject":r.subject,"score":r.score,"verdict":r.verdict,
             "created_at":r.created_at.isoformat()} for r in rows]

@app.get("/api/report/{scan_id}")
def report(scan_id: str, user: User = Depends(current_user), db: Session = Depends(db_session)):
    row = db.scalar(select(Scan).where(Scan.id==scan_id, Scan.user_id==user.id))
    if not row: raise HTTPException(404,"Report not found.")
    details = json.loads(row.details)
    buffer = BytesIO(); pdf = canvas.Canvas(buffer, pagesize=A4)
    width,height = A4
    pdf.setTitle("CyberShield AI Security Scan Report")
    pdf.setFont("Helvetica-Bold",18); pdf.drawString(48,height-55,"CyberShield AI")
    pdf.setFont("Helvetica",10); pdf.drawString(48,height-75,"Security Scan Report")
    y=height-115
    items=[("Scan type",row.scan_type.title()),("Target",row.subject),("Risk indicator",f"{row.score}/100"),
           ("Assessment",row.verdict),("Date",row.created_at.strftime("%Y-%m-%d %H:%M UTC")),("Findings","")]
    for label,value in items:
        pdf.setFont("Helvetica-Bold",10); pdf.drawString(48,y,label); y-=16
        if value:
            pdf.setFont("Helvetica",10); pdf.drawString(60,y,value[:130]); y-=22
    for finding in details.get("findings",[]):
        pdf.setFont("Helvetica",10); pdf.drawString(60,y,("- "+finding)[:130]); y-=18
        if y<100: pdf.showPage(); y=height-60
    pdf.setFont("Helvetica-Bold",10); pdf.drawString(48,y-8,"Important limitations")
    y-=28
    text=details.get("limitations","")
    pdf.setFont("Helvetica",9)
    for i in range(0,len(text),105):
        pdf.drawString(48,y,text[i:i+105]); y-=14
        if y<55: pdf.showPage(); y=height-55
    pdf.save(); buffer.seek(0)
    return StreamingResponse(buffer, media_type="application/pdf",
        headers={"Content-Disposition":f'attachment; filename="cybershield-report-{scan_id}.pdf"'})

app.mount("/", StaticFiles(directory="static", html=True), name="static")

from fastapi import FastAPI, APIRouter, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, ConfigDict, EmailStr
from typing import List, Optional
import uuid
from datetime import datetime, timezone, timedelta
import bcrypt
import jwt

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# JWT Configuration
JWT_SECRET = os.environ.get('JWT_SECRET', 'your-secret-key-change-in-production')
JWT_ALGORITHM = 'HS256'
JWT_EXPIRATION_HOURS = 24 * 30  # 30 days

# Create the main app
app = FastAPI()
api_router = APIRouter(prefix="/api")
security = HTTPBearer()

# ===== MODELS =====
class UserRegister(BaseModel):
    username: str
    email: EmailStr
    password: str

class UserLogin(BaseModel):
    username: str
    password: str

class User(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    username: str
    email: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

class FriendRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    from_user_id: str
    to_user_id: str
    status: str = "pending"  # pending, accepted, rejected
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

class FriendRequestCreate(BaseModel):
    to_username: str

class FriendRequestUpdate(BaseModel):
    status: str  # accepted or rejected

class Friend(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    user_id: str
    friend_id: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

class StatusCreate(BaseModel):
    status_type: str  # preset or custom
    status_text: str
    time_start: Optional[str] = None
    time_end: Optional[str] = None
    auto_expire: bool = True

class Status(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    user_id: str
    status_type: str
    status_text: str
    time_start: Optional[str] = None
    time_end: Optional[str] = None
    auto_expire: bool = True
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

class Notification(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    user_id: str
    type: str
    message: str
    read: bool = False
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    related_user_id: Optional[str] = None

# ===== AUTH HELPERS =====
def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

def create_token(user_id: str) -> str:
    payload = {
        'user_id': user_id,
        'exp': datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRATION_HOURS)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> str:
    try:
        token = credentials.credentials
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user_id = payload.get('user_id')
        if not user_id:
            raise HTTPException(status_code=401, detail="Invalid token")
        return user_id
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

async def create_notification(user_id: str, notification_type: str, message: str, related_user_id: Optional[str] = None):
    notification = Notification(
        user_id=user_id,
        type=notification_type,
        message=message,
        related_user_id=related_user_id
    )
    await db.notifications.insert_one(notification.model_dump())

# ===== AUTH ROUTES =====
@api_router.post("/auth/register")
async def register(user_data: UserRegister):
    # Check if username exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Check if email exists
    existing_email = await db.users.find_one({"email": user_data.email})
    if existing_email:
        raise HTTPException(status_code=400, detail="Email already exists")
    
    # Create user
    user = User(
        username=user_data.username,
        email=user_data.email
    )
    user_dict = user.model_dump()
    user_dict['password_hash'] = hash_password(user_data.password)
    
    await db.users.insert_one(user_dict)
    
    token = create_token(user.id)
    return {"token": token, "user": user.model_dump()}

@api_router.post("/auth/login")
async def login(login_data: UserLogin):
    user_doc = await db.users.find_one({"username": login_data.username})
    if not user_doc:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    
    if not verify_password(login_data.password, user_doc['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    
    user = User(**user_doc)
    token = create_token(user.id)
    return {"token": token, "user": user.model_dump()}

# ===== USER ROUTES =====
@api_router.get("/users/me")
async def get_me(user_id: str = Depends(get_current_user)):
    user_doc = await db.users.find_one({"id": user_id}, {"_id": 0, "password_hash": 0})
    if not user_doc:
        raise HTTPException(status_code=404, detail="User not found")
    return user_doc

@api_router.get("/users/search")
async def search_users(username: str, user_id: str = Depends(get_current_user)):
    users = await db.users.find(
        {"username": {"$regex": username, "$options": "i"}, "id": {"$ne": user_id}},
        {"_id": 0, "password_hash": 0}
    ).to_list(20)
    return users

# ===== FRIEND ROUTES =====
@api_router.post("/friends/request")
async def send_friend_request(request_data: FriendRequestCreate, user_id: str = Depends(get_current_user)):
    # Find target user
    target_user = await db.users.find_one({"username": request_data.to_username})
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found")
    
    if target_user['id'] == user_id:
        raise HTTPException(status_code=400, detail="Cannot send friend request to yourself")
    
    # Check if already friends
    existing_friendship = await db.friends.find_one({
        "$or": [
            {"user_id": user_id, "friend_id": target_user['id']},
            {"user_id": target_user['id'], "friend_id": user_id}
        ]
    })
    if existing_friendship:
        raise HTTPException(status_code=400, detail="Already friends")
    
    # Check if request already exists
    existing_request = await db.friend_requests.find_one({
        "from_user_id": user_id,
        "to_user_id": target_user['id'],
        "status": "pending"
    })
    if existing_request:
        raise HTTPException(status_code=400, detail="Friend request already sent")
    
    # Create friend request
    friend_request = FriendRequest(
        from_user_id=user_id,
        to_user_id=target_user['id']
    )
    await db.friend_requests.insert_one(friend_request.model_dump())
    
    # Create notification
    sender = await db.users.find_one({"id": user_id})
    await create_notification(
        target_user['id'],
        "friend_request",
        f"{sender['username']} sent you a friend request",
        user_id
    )
    
    return {"message": "Friend request sent"}

@api_router.get("/friends/requests")
async def get_friend_requests(user_id: str = Depends(get_current_user)):
    requests = await db.friend_requests.find(
        {"to_user_id": user_id, "status": "pending"},
        {"_id": 0}
    ).to_list(100)
    
    # Add sender info
    for req in requests:
        sender = await db.users.find_one({"id": req['from_user_id']}, {"_id": 0, "password_hash": 0})
        req['from_user'] = sender
    
    return requests

@api_router.put("/friends/requests/{request_id}")
async def update_friend_request(request_id: str, update_data: FriendRequestUpdate, user_id: str = Depends(get_current_user)):
    # Find request
    request_doc = await db.friend_requests.find_one({"id": request_id, "to_user_id": user_id})
    if not request_doc:
        raise HTTPException(status_code=404, detail="Friend request not found")
    
    # Update request
    await db.friend_requests.update_one(
        {"id": request_id},
        {"$set": {"status": update_data.status}}
    )
    
    # If accepted, create friendship (bidirectional)
    if update_data.status == "accepted":
        friend1 = Friend(user_id=user_id, friend_id=request_doc['from_user_id'])
        friend2 = Friend(user_id=request_doc['from_user_id'], friend_id=user_id)
        await db.friends.insert_one(friend1.model_dump())
        await db.friends.insert_one(friend2.model_dump())
        
        # Notify sender
        receiver = await db.users.find_one({"id": user_id})
        await create_notification(
            request_doc['from_user_id'],
            "friend_accepted",
            f"{receiver['username']} accepted your friend request",
            user_id
        )
    
    return {"message": "Friend request updated"}

@api_router.get("/friends")
async def get_friends(user_id: str = Depends(get_current_user)):
    friendships = await db.friends.find({"user_id": user_id}, {"_id": 0}).to_list(1000)
    
    friends = []
    for friendship in friendships:
        friend = await db.users.find_one({"id": friendship['friend_id']}, {"_id": 0, "password_hash": 0})
        if friend:
            friends.append(friend)
    
    return friends

@api_router.delete("/friends/{friend_id}")
async def remove_friend(friend_id: str, user_id: str = Depends(get_current_user)):
    # Remove both directions
    await db.friends.delete_one({"user_id": user_id, "friend_id": friend_id})
    await db.friends.delete_one({"user_id": friend_id, "friend_id": user_id})
    return {"message": "Friend removed"}

# ===== STATUS ROUTES =====
@api_router.post("/status")
async def create_or_update_status(status_data: StatusCreate, user_id: str = Depends(get_current_user)):
    # Delete existing status
    await db.statuses.delete_many({"user_id": user_id})
    
    # Create new status
    status = Status(
        user_id=user_id,
        status_type=status_data.status_type,
        status_text=status_data.status_text,
        time_start=status_data.time_start,
        time_end=status_data.time_end,
        auto_expire=status_data.auto_expire
    )
    await db.statuses.insert_one(status.model_dump())
    return status.model_dump()

@api_router.get("/status/friends")
async def get_friends_statuses(user_id: str = Depends(get_current_user)):
    # Get all friends
    friendships = await db.friends.find({"user_id": user_id}, {"_id": 0}).to_list(1000)
    friend_ids = [f['friend_id'] for f in friendships]
    
    # Get their statuses
    statuses = await db.statuses.find({"user_id": {"$in": friend_ids}}, {"_id": 0}).to_list(1000)
    
    # Filter expired statuses if auto_expire is True
    current_time = datetime.now(timezone.utc)
    active_statuses = []
    for status in statuses:
        if status.get('auto_expire') and status.get('time_end'):
            end_time = datetime.fromisoformat(status['time_end'])
            if end_time < current_time:
                # Delete expired status
                await db.statuses.delete_one({"id": status['id']})
                continue
        active_statuses.append(status)
    
    # Add user info
    for status in active_statuses:
        user = await db.users.find_one({"id": status['user_id']}, {"_id": 0, "password_hash": 0})
        status['user'] = user
    
    return active_statuses

@api_router.delete("/status")
async def clear_status(user_id: str = Depends(get_current_user)):
    await db.statuses.delete_many({"user_id": user_id})
    return {"message": "Status cleared"}

@api_router.post("/status/{status_user_id}/join")
async def join_activity(status_user_id: str, user_id: str = Depends(get_current_user)):
    # Create notification
    joiner = await db.users.find_one({"id": user_id})
    await create_notification(
        status_user_id,
        "join_activity",
        f"{joiner['username']} wants to join your activity",
        user_id
    )
    return {"message": "Join request sent"}

# ===== NOTIFICATION ROUTES =====
@api_router.get("/notifications")
async def get_notifications(user_id: str = Depends(get_current_user)):
    notifications = await db.notifications.find(
        {"user_id": user_id},
        {"_id": 0}
    ).sort("created_at", -1).to_list(100)
    
    # Add related user info
    for notif in notifications:
        if notif.get('related_user_id'):
            related_user = await db.users.find_one(
                {"id": notif['related_user_id']},
                {"_id": 0, "password_hash": 0}
            )
            notif['related_user'] = related_user
    
    return notifications

@api_router.put("/notifications/{notification_id}/read")
async def mark_notification_read(notification_id: str, user_id: str = Depends(get_current_user)):
    await db.notifications.update_one(
        {"id": notification_id, "user_id": user_id},
        {"$set": {"read": True}}
    )
    return {"message": "Notification marked as read"}

@api_router.delete("/notifications/{notification_id}")
async def delete_notification(notification_id: str, user_id: str = Depends(get_current_user)):
    await db.notifications.delete_one({"id": notification_id, "user_id": user_id})
    return {"message": "Notification deleted"}

# Include the router
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()
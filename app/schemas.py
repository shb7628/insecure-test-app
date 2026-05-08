from pydantic import BaseModel, EmailStr
from typing import Optional
from datetime import datetime


class UserCreate(BaseModel):
    email: EmailStr
    password: str
    phone: Optional[str] = None
    address: Optional[str] = None


class UserResponse(BaseModel):
    id: int
    email: str
    phone: Optional[str]
    address: Optional[str]
    created_at: datetime

    class Config:
        from_attributes = True


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class VulnerabilityCreate(BaseModel):
    file_name: str
    file_contents: str
    description: str
    cwe_id: str


class VulnerabilityResponse(BaseModel):
    id: int
    user_id: int
    file_name: str
    file_contents: str
    description: str
    cwe_id: str
    created_at: datetime

    class Config:
        from_attributes = True


class VulnerabilityMergeRequest(BaseModel):
    primary_id: int
    secondary_id: int
    merged_description: Optional[str] = None

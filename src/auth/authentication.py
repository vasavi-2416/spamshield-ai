import hashlib
import hmac
import os
import re
from typing import Tuple, Optional, Dict, Any
from src.database.db import get_user_by_email, create_user

EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")

def hash_password(password: str, salt: Optional[bytes] = None) -> Tuple[str, str]:
    """
    Hashes a password using PBKDF2-HMAC-SHA256 with a unique salt.
    Returns (hex_hash, hex_salt).
    """
    if salt is None:
        salt = os.urandom(16)
    
    key = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        iterations=100000
    )
    return key.hex(), salt.hex()

def verify_password(password: str, stored_hash: str, salt_hex: str) -> bool:
    """
    Verifies a password against the stored hash and salt using constant-time comparison.
    """
    try:
        salt = bytes.fromhex(salt_hex)
        key = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            salt,
            iterations=100000
        )
        return hmac.compare_digest(key.hex(), stored_hash)
    except Exception:
        return False

def validate_registration_fields(
    full_name: str,
    email: str,
    password: str,
    confirm_password: str
) -> Tuple[bool, str]:
    """
    Validates user registration input.
    """
    if not full_name or not full_name.strip():
        return False, "Full Name is required."
    
    if not email or not email.strip():
        return False, "Email Address is required."
    
    if not EMAIL_REGEX.match(email.strip()):
        return False, "Please enter a valid email address (e.g. user@example.com)."
    
    if not password:
        return False, "Password is required."
    
    if len(password) < 6:
        return False, "Password must be at least 6 characters long."
    
    if password != confirm_password:
        return False, "Passwords do not match."
    
    return True, ""

def register_user(
    full_name: str,
    email: str,
    password: str,
    confirm_password: str
) -> Tuple[bool, str]:
    """
    Registers a new user locally.
    Prevents duplicate emails and hashes passwords.
    """
    is_valid, err_msg = validate_registration_fields(full_name, email, password, confirm_password)
    if not is_valid:
        return False, err_msg
    
    normalized_email = email.strip().lower()
    
    existing_user = get_user_by_email(normalized_email)
    if existing_user is not None:
        return False, "An account with this email already exists."
    
    pwd_hash, salt_hex = hash_password(password)
    success = create_user(full_name.strip(), normalized_email, pwd_hash, salt_hex)
    if not success:
        return False, "An error occurred while creating the account. Please try again."
    
    return True, "Account created successfully! You can now sign in."

def authenticate_user(email: str, password: str) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """
    Authenticates a user with email and password.
    Returns (is_authenticated, message, user_data).
    Security note: Does NOT reveal whether the email exists.
    """
    if not email or not email.strip() or not password:
        return False, "Invalid email or password.", None
    
    user = get_user_by_email(email.strip())
    if user is None:
        return False, "Invalid email or password.", None
    
    if not verify_password(password, user["password_hash"], user["salt"]):
        return False, "Invalid email or password.", None
    
    user_data = {
        "id": user["id"],
        "full_name": user["full_name"],
        "email": user["email"]
    }
    return True, "Sign in successful.", user_data

import logging
from datetime import datetime, timedelta
from functools import wraps
from typing import Optional, Dict, Any

from flask import Blueprint, request, jsonify, current_app, g
from werkzeug.security import generate_password_hash, check_password_hash
import jwt
import requests

from backend.models import User, db
from backend.email_service import send_password_reset_email
from backend.oauth_providers import OAuthProviderFactory

auth_bp = Blueprint('auth', __name__, url_prefix='/auth')

logger = logging.getLogger(__name__)


class AuthService:
    """Service layer encapsulating user authentication logic."""

    @staticmethod
    def register_user(email: str, password: str, full_name: Optional[str] = None) -> User:
        if User.query.filter_by(email=email).first():
            logger.debug(f"Registration attempt with existing email: {email}")
            raise ValueError("Email already registered")

        hashed_password = generate_password_hash(password)
        user = User(email=email, password_hash=hashed_password, full_name=full_name)
        db.session.add(user)
        db.session.commit()
        logger.info(f"New user registered: {email}")
        return user

    @staticmethod
    def authenticate_user(email: str, password: str) -> Optional[User]:
        user = User.query.filter_by(email=email).first()
        if user and check_password_hash(user.password_hash, password):
            logger.debug(f"User authenticated: {email}")
            return user
        logger.warning(f"Failed authentication attempt for email: {email}")
        return None

    @staticmethod
    def generate_token(user: User, expires_in: int = 3600) -> str:
        payload = {
            'user_id': user.id,
            'exp': datetime.utcnow() + timedelta(seconds=expires_in),
            'iat': datetime.utcnow()
        }
        token = jwt.encode(payload, current_app.config['JWT_SECRET_KEY'], algorithm='HS256')
        logger.debug(f"Generated JWT token for user_id: {user.id}")
        return token

    @staticmethod
    def verify_token(token: str) -> Optional[User]:
        try:
            payload = jwt.decode(token, current_app.config['JWT_SECRET_KEY'], algorithms=['HS256'])
            user_id = payload.get('user_id')
            user = User.query.get(user_id)
            if user:
                logger.debug(f"Token verified for user_id: {user_id}")
                return user
            logger.warning(f"Token verification failed: user not found for user_id {user_id}")
        except jwt.ExpiredSignatureError:
            logger.warning("Token expired")
        except jwt.InvalidTokenError:
            logger.warning("Invalid token")
        return None

    @staticmethod
    def initiate_password_reset(email: str) -> None:
        user = User.query.filter_by(email=email).first()
        if not user:
            logger.info(f"Password reset requested for non-existent email: {email}")
            return  # Do not reveal user existence

        reset_token = AuthService.generate_token(user, expires_in=3600)
        send_password_reset_email(user.email, reset_token)
        logger.info(f"Password reset email sent to: {email}")

    @staticmethod
    def reset_password(token: str, new_password: str) -> bool:
        user = AuthService.verify_token(token)
        if not user:
            logger.warning("Password reset failed due to invalid or expired token")
            return False
        user.password_hash = generate_password_hash(new_password)
        db.session.commit()
        logger.info(f"Password reset successful for user_id: {user.id}")
        return True

    @staticmethod
    def update_profile(user: User, updates: Dict[str, Any]) -> User:
        allowed_fields = {'full_name', 'phone_number', 'profile_picture_url'}
        for field, value in updates.items():
            if field in allowed_fields:
                setattr(user, field, value)
        db.session.commit()
        logger.info(f"User profile updated for user_id: {user.id}")
        return user

    @staticmethod
    def social_login(provider_name: str, access_token: str) -> Optional[User]:
        provider = OAuthProviderFactory.get_provider(provider_name)
        if not provider:
            logger.error(f"Unsupported OAuth provider: {provider_name}")
            return None

        user_info = provider.get_user_info(access_token)
        if not user_info or 'email' not in user_info:
            logger.warning(f"Failed to retrieve user info from {provider_name}")
            return None

        user = User.query.filter_by(email=user_info['email']).first()
        if not user:
            # Register new user from social info
            user = User(
                email=user_info['email'],
                full_name=user_info.get('name'),
                profile_picture_url=user_info.get('picture'),
                social_provider=provider_name,
                social_id=user_info.get('id')
            )
            db.session.add(user)
            db.session.commit()
            logger.info(f"New user registered via {provider_name}: {user.email}")
        else:
            # Update existing user social info if needed
            updated = False
            if user.social_provider != provider_name or user.social_id != user_info.get('id'):
                user.social_provider = provider_name
                user.social_id = user_info.get('id')
                updated = True
            if user.full_name != user_info.get('name'):
                user.full_name = user_info.get('name')
                updated = True
            if user.profile_picture_url != user_info.get('picture'):
                user.profile_picture_url = user_info.get('picture')
                updated = True
            if updated:
                db.session.commit()
                logger.info(f"User social profile updated for user_id: {user.id}")
        return user


def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        auth_header = request.headers.get('Authorization', None)
        if auth_header and auth_header.startswith('Bearer '):
            token = auth_header.split(' ')[1]
        if not token:
            return jsonify({'message': 'Token is missing!'}), 401

        user = AuthService.verify_token(token)
        if not user:
            return jsonify({'message': 'Token is invalid or expired!'}), 401

        g.current_user = user
        return f(*args, **kwargs)

    return decorated


@auth_bp.route('/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    email = data.get('email')
    password = data.get('password')
    full_name = data.get('full_name')

    if not email or not password:
        return jsonify({'message': 'Email and password are required'}), 400

    try:
        user = AuthService.register_user(email=email, password=password, full_name=full_name)
        token = AuthService.generate_token(user)
        return jsonify({'token': token, 'user': {'email': user.email, 'full_name': user.full_name}}), 201
    except ValueError as e:
        return jsonify({'message': str(e)}), 400
    except Exception as e:
        logger.error(f"Unexpected error during registration: {e}", exc_info=True)
        return jsonify({'message': 'Internal server error'}), 500


@auth_bp.route('/login', methods=['POST'])
def login():
    data = request.get_json() or {}
    email = data.get('email')
    password = data.get('password')

    if not email or not password:
        return jsonify({'message': 'Email and password are required'}), 400

    user = AuthService.authenticate_user(email=email, password=password)
    if not user:
        return jsonify({'message': 'Invalid credentials'}), 401

    token = AuthService.generate_token(user)
    return jsonify({'token': token, 'user': {'email': user.email, 'full_name': user.full_name}}), 200


@auth_bp.route('/social-login/<provider_name>', methods=['POST'])
def social_login(provider_name):
    data = request.get_json() or {}
    access_token = data.get('access_token')

    if not access_token:
        return jsonify({'message': 'Access token is required'}), 400

    user = AuthService.social_login(provider_name, access_token)
    if not user:
        return jsonify({'message': 'Social login failed'}), 401

    token = AuthService.generate_token(user)
    return jsonify({'token': token, 'user': {'email': user.email, 'full_name': user.full_name}}), 200


@auth_bp.route('/password-reset/request', methods=['POST'])
def request_password_reset():
    data = request.get_json() or {}
    email = data.get('email')

    if not email:
        return jsonify({'message': 'Email is required'}), 400

    try:
        AuthService.initiate_password_reset(email)
        # Always respond with success to avoid user enumeration
        return jsonify({'message': 'If the email exists, a password reset link has been sent'}), 200
    except Exception as e:
        logger.error(f"Error initiating password reset for {email}: {e}", exc_info=True)
        return jsonify({'message': 'Internal server error'}), 500


@auth_bp.route('/password-reset/confirm', methods=['POST'])
def confirm_password_reset():
    data = request.get_json() or {}
    token = data.get('token')
    new_password = data.get('new_password')

    if not token or not new_password:
        return jsonify({'message': 'Token and new password are required'}), 400

    success = AuthService.reset_password(token, new_password)
    if not success:
        return jsonify({'message': 'Invalid or expired token'}), 400

    return jsonify({'message': 'Password has been reset successfully'}), 200


@auth_bp.route('/profile', methods=['GET'])
@token_required
def get_profile():
    user = g.current_user
    profile_data = {
        'email': user.email,
        'full_name': user.full_name,
        'phone_number': user.phone_number,
        'profile_picture_url': user.profile_picture_url,
        'social_provider': user.social_provider
    }
    return jsonify(profile_data), 200


@auth_bp.route('/profile', methods=['PUT'])
@token_required
def update_profile():
    user = g.current_user
    data = request.get_json() or {}

    try:
        updated_user = AuthService.update_profile(user, data)
        profile_data = {
            'email': updated_user.email,
            'full_name': updated_user.full_name,
            'phone_number': updated_user.phone_number,
            'profile_picture_url': updated_user.profile_picture_url,
            'social_provider': updated_user.social_provider
        }
        return jsonify(profile_data), 200
    except Exception as e:
        logger.error(f"Error updating profile for user_id {user.id}: {e}", exc_info=True)
        return jsonify({'message': 'Internal server error'}), 500
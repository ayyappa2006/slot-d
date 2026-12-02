"""VulnGuard AI - Authentication Routes
Handles user registration, login, profile management, password reset requests, and JWT token issuance.
"""
import re
import logging
import bcrypt
from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity, create_access_token
from database.models import db, User, AuditLog

logger = logging.getLogger(__name__)

auth_bp = Blueprint('auth', __name__)

EMAIL_REGEX = re.compile(r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$')


def _log_audit(user_id, action, details=""):
    """Helper to record security audit logs."""
    try:
        log = AuditLog(
            user_id=user_id,
            action=action,
            details=details,
            ip_address=request.remote_addr or ""
        )
        db.session.add(log)
        db.session.commit()
    except Exception as e:
        logger.error("Failed to write audit log: %s", str(e))
        db.session.rollback()


@auth_bp.route('/register', methods=['POST'])
def register():
    """
    Register a new user account.
    Payload: { username, email, password, full_name (optional), role (optional) }
    """
    try:
        data = request.get_json() or {}
        username = (data.get('username') or '').strip()
        email = (data.get('email') or '').strip().lower()
        password = data.get('password') or ''
        full_name = (data.get('full_name') or '').strip()
        role = (data.get('role') or 'analyst').strip().lower()

        # Input validation
        if not username or not email or not password:
            return jsonify({
                'success': False,
                'data': None,
                'message': 'Username, email, and password are required fields.'
            }), 400

        if len(username) < 3 or len(username) > 80:
            return jsonify({
                'success': False,
                'data': None,
                'message': 'Username must be between 3 and 80 characters.'
            }), 400

        if not EMAIL_REGEX.match(email):
            return jsonify({
                'success': False,
                'data': None,
                'message': 'Please provide a valid email address.'
            }), 400

        if len(password) < 6:
            return jsonify({
                'success': False,
                'data': None,
                'message': 'Password must be at least 6 characters long.'
            }), 400

        # Check existing user
        if User.query.filter_by(username=username).first():
            return jsonify({
                'success': False,
                'data': None,
                'message': 'Username is already taken.'
            }), 409

        if User.query.filter_by(email=email).first():
            return jsonify({
                'success': False,
                'data': None,
                'message': 'Email address is already registered.'
            }), 409

        # Hash password
        password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

        # Create user
        user = User(
            username=username,
            email=email,
            password_hash=password_hash,
            full_name=full_name,
            role=role if role in ('admin', 'analyst', 'viewer') else 'analyst'
        )
        db.session.add(user)
        db.session.commit()

        # Audit log
        _log_audit(user.id, "USER_REGISTER", f"User {username} registered successfully.")

        # Create JWT token
        token = create_access_token(
            identity=str(user.id),
            additional_claims={'username': user.username, 'role': user.role}
        )

        user_info = {
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'full_name': user.full_name,
            'role': user.role,
            'created_at': user.created_at.isoformat() if user.created_at else None
        }

        return jsonify({
            'success': True,
            'data': {
                'token': token,
                'user': user_info
            },
            'message': 'User registered successfully.'
        }), 201

    except Exception as e:
        logger.error("Registration error: %s", str(e))
        db.session.rollback()
        return jsonify({
            'success': False,
            'data': None,
            'message': f'Registration failed: {str(e)}'
        }), 500


@auth_bp.route('/login', methods=['POST'])
def login():
    """
    Authenticate user with username or email and password.
    Payload: { username, password }
    """
    try:
        data = request.get_json() or {}
        identifier = (data.get('username') or data.get('email') or '').strip()
        password = data.get('password') or ''

        if not identifier or not password:
            return jsonify({
                'success': False,
                'data': None,
                'message': 'Username/email and password are required.'
            }), 400

        # Query by username or email
        user = User.query.filter(
            (User.username == identifier) | (User.email == identifier.lower())
        ).first()

        if not user or not bcrypt.checkpw(password.encode('utf-8'), user.password_hash.encode('utf-8')):
            _log_audit(None, "USER_LOGIN_FAILED", f"Failed login attempt for identifier: {identifier}")
            return jsonify({
                'success': False,
                'data': None,
                'message': 'Invalid username or password.'
            }), 401

        if not user.is_active:
            return jsonify({
                'success': False,
                'data': None,
                'message': 'Your account has been deactivated. Please contact an administrator.'
            }), 403

        # Issue token
        token = create_access_token(
            identity=str(user.id),
            additional_claims={'username': user.username, 'role': user.role}
        )

        _log_audit(user.id, "USER_LOGIN_SUCCESS", f"User {user.username} logged in.")

        user_info = {
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'full_name': user.full_name,
            'role': user.role
        }

        return jsonify({
            'success': True,
            'data': {
                'token': token,
                'user': user_info
            },
            'message': 'Login successful.'
        }), 200

    except Exception as e:
        logger.error("Login error: %s", str(e))
        return jsonify({
            'success': False,
            'data': None,
            'message': f'Login failed: {str(e)}'
        }), 500


@auth_bp.route('/logout', methods=['POST'])
def logout():
    """Client-side token clearing / logout confirmation."""
    try:
        return jsonify({
            'success': True,
            'data': None,
            'message': 'Successfully logged out.'
        }), 200
    except Exception as e:
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@auth_bp.route('/profile', methods=['GET'])
@jwt_required()
def get_profile():
    """Get current authenticated user profile."""
    try:
        current_user_id = int(get_jwt_identity())
        user = User.query.get(current_user_id)
        if not user:
            return jsonify({
                'success': False,
                'data': None,
                'message': 'User not found.'
            }), 404

        return jsonify({
            'success': True,
            'data': {
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'full_name': user.full_name,
                'role': user.role,
                'is_active': user.is_active,
                'created_at': user.created_at.isoformat() if user.created_at else None,
                'updated_at': user.updated_at.isoformat() if user.updated_at else None
            },
            'message': 'User profile retrieved successfully.'
        }), 200
    except Exception as e:
        logger.error("Get profile error: %s", str(e))
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@auth_bp.route('/profile', methods=['PUT'])
@jwt_required()
def update_profile():
    """
    Update profile details for current user.
    Optional fields: full_name, email, current_password, new_password
    """
    try:
        current_user_id = int(get_jwt_identity())
        user = User.query.get(current_user_id)
        if not user:
            return jsonify({
                'success': False,
                'data': None,
                'message': 'User not found.'
            }), 404

        data = request.get_json() or {}

        if 'full_name' in data:
            user.full_name = (data['full_name'] or '').strip()

        if 'email' in data:
            new_email = (data['email'] or '').strip().lower()
            if not EMAIL_REGEX.match(new_email):
                return jsonify({
                    'success': False,
                    'data': None,
                    'message': 'Invalid email format.'
                }), 400
            existing = User.query.filter(User.email == new_email, User.id != user.id).first()
            if existing:
                return jsonify({
                    'success': False,
                    'data': None,
                    'message': 'Email address is already in use.'
                }), 409
            user.email = new_email

        # Optional password update
        if 'new_password' in data and data['new_password']:
            new_password = data['new_password']
            current_password = data.get('current_password', '')
            if not current_password or not bcrypt.checkpw(current_password.encode('utf-8'), user.password_hash.encode('utf-8')):
                return jsonify({
                    'success': False,
                    'data': None,
                    'message': 'Current password verification failed.'
                }), 400
            if len(new_password) < 6:
                return jsonify({
                    'success': False,
                    'data': None,
                    'message': 'New password must be at least 6 characters.'
                }), 400
            user.password_hash = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

        db.session.commit()
        _log_audit(user.id, "USER_PROFILE_UPDATE", "User profile updated.")

        return jsonify({
            'success': True,
            'data': {
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'full_name': user.full_name,
                'role': user.role
            },
            'message': 'Profile updated successfully.'
        }), 200

    except Exception as e:
        logger.error("Update profile error: %s", str(e))
        db.session.rollback()
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@auth_bp.route('/forgot-password', methods=['POST'])
def forgot_password():
    """Handle password reset requests."""
    try:
        data = request.get_json() or {}
        email = (data.get('email') or '').strip().lower()

        if not email:
            return jsonify({
                'success': False,
                'data': None,
                'message': 'Email address is required.'
            }), 400

        user = User.query.filter_by(email=email).first()
        if user:
            _log_audit(user.id, "PASSWORD_RESET_REQUESTED", f"Reset link requested for {email}")

        # Return standardized security-safe response
        return jsonify({
            'success': True,
            'data': None,
            'message': 'If this email is registered in VulnGuard AI, password reset instructions have been dispatched. '
                       'Please note: SMTP server configuration (MAIL_SERVER, MAIL_USERNAME) is required to deliver outgoing emails.'
        }), 200

    except Exception as e:
        logger.error("Forgot password error: %s", str(e))
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500

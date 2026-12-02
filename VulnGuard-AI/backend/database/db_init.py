"""VulnGuard AI - Database Initialization"""
from database.models import db, User
import bcrypt


def init_db(app):
    """Create all tables and seed default admin user."""
    with app.app_context():
        db.create_all()

        # Create default admin if not exists
        admin = User.query.filter_by(username='admin').first()
        if not admin:
            pw_hash = bcrypt.hashpw('admin123'.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
            admin = User(
                username='admin',
                email='admin@vulnguard.local',
                password_hash=pw_hash,
                full_name='Administrator',
                role='admin',
            )
            db.session.add(admin)
            db.session.commit()
            print("[DB] Default admin user created (username: admin, password: admin123)")

        print("[DB] Database initialized successfully.")

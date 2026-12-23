from datetime import datetime, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from extensions import db, login_manager


def utcnow() -> datetime:
    """Naive UTC timestamp (works the same on MySQL and SQLite)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(40), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    scans = db.relationship(
        "Scan", backref="user", lazy="dynamic", cascade="all, delete-orphan"
    )

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)


class Scan(db.Model):
    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    domain = db.Column(db.String(253), nullable=False, index=True)
    status = db.Column(db.String(20), nullable=False, default="queued")  # queued/running/completed/failed
    progress = db.Column(db.Integer, nullable=False, default=0)
    stage = db.Column(db.String(80))
    active_ports = db.Column(db.Boolean, nullable=False, default=False)
    score = db.Column(db.Integer)
    grade = db.Column(db.String(2))
    error = db.Column(db.Text)
    results = db.Column(db.JSON)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    finished_at = db.Column(db.DateTime)

    @property
    def is_active(self) -> bool:
        return self.status in ("queued", "running")

    @property
    def duration(self):
        if self.finished_at and self.created_at:
            return round((self.finished_at - self.created_at).total_seconds(), 1)
        return None

    def severity_counts(self) -> dict:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in (self.results or {}).get("findings", []):
            if f.get("severity") in counts:
                counts[f["severity"]] += 1
        return counts


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

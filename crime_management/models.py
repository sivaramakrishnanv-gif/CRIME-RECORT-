from datetime import datetime, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from crime_management import db, login_manager


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(254), unique=True, nullable=True, index=True)
    full_name = db.Column(db.String(160), nullable=False)
    role = db.Column(db.String(30), nullable=False, default="police_officer")
    badge_number = db.Column(db.String(40), unique=True, nullable=True)
    station_id = db.Column(db.Integer, db.ForeignKey("station.id"), nullable=True)
    station = db.relationship("Station", backref="users")
    password_hash = db.Column(db.String(256), nullable=False)
    active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    @property
    def is_active(self):
        return self.active

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Station(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(160), nullable=False, unique=True)
    code = db.Column(db.String(40), nullable=False, unique=True)
    address = db.Column(db.Text, nullable=False)
    phone = db.Column(db.String(40))
    active = db.Column(db.Boolean, nullable=False, default=True)


class Crime(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    crime_number = db.Column(db.String(32), unique=True, nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    category = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=False)
    occurred_at = db.Column(db.DateTime, nullable=False)
    location = db.Column(db.String(300), nullable=False)
    status = db.Column(db.String(40), nullable=False, default="open")
    station_id = db.Column(db.Integer, db.ForeignKey("station.id"), nullable=False)
    created_by_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    investigator_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    station = db.relationship("Station")
    created_by = db.relationship("User", foreign_keys=[created_by_id])
    investigator = db.relationship("User", foreign_keys=[investigator_id])


class FIR(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    fir_number = db.Column(db.String(32), unique=True, nullable=False, index=True)
    registered_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    complainant_name = db.Column(db.String(160), nullable=False)
    complainant_contact = db.Column(db.String(80))
    description = db.Column(db.Text, nullable=False)
    incident_location = db.Column(db.String(300), nullable=False)
    crime_id = db.Column(db.Integer, db.ForeignKey("crime.id"), nullable=True)
    station_id = db.Column(db.Integer, db.ForeignKey("station.id"), nullable=False)
    officer_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    crime = db.relationship("Crime")
    station = db.relationship("Station")
    officer = db.relationship("User")


class Person(db.Model):
    """A person record; involvement records distinguish allegations from convictions."""
    id = db.Column(db.Integer, primary_key=True)
    person_number = db.Column(db.String(32), unique=True, nullable=False, index=True)
    full_name = db.Column(db.String(160), nullable=False, index=True)
    date_of_birth = db.Column(db.Date, nullable=True)
    gender = db.Column(db.String(40))
    address = db.Column(db.Text)
    contact = db.Column(db.String(80))
    aliases = db.Column(db.String(500))
    photo_name = db.Column(db.String(255))
    created_by_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    created_by = db.relationship("User")


class CaseInvolvement(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    crime_id = db.Column(db.Integer, db.ForeignKey("crime.id"), nullable=False)
    person_id = db.Column(db.Integer, db.ForeignKey("person.id"), nullable=False)
    role = db.Column(db.String(40), nullable=False)
    notes = db.Column(db.Text)
    crime = db.relationship("Crime", backref="involvements")
    person = db.relationship("Person", backref="involvements")
    __table_args__ = (
        db.UniqueConstraint("crime_id", "person_id", "role", name="uq_case_person_role"),
    )


class InvestigationEntry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    crime_id = db.Column(db.Integer, db.ForeignKey("crime.id"), nullable=False)
    officer_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    entry = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    crime = db.relationship("Crime", backref="investigation_entries")
    officer = db.relationship("User")


class Document(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    crime_id = db.Column(db.Integer, db.ForeignKey("crime.id"), nullable=False)
    original_name = db.Column(db.String(255), nullable=False)
    stored_name = db.Column(db.String(255), nullable=False, unique=True)
    uploaded_by_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    uploaded_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    crime = db.relationship("Crime", backref="documents")
    uploaded_by = db.relationship("User")


class ActivityLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    action = db.Column(db.String(100), nullable=False)
    entity_type = db.Column(db.String(80), nullable=False)
    entity_id = db.Column(db.String(80))
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc), index=True)
    user = db.relationship("User")


@login_manager.user_loader
def load_user(user_id):
    try:
        user = db.session.get(User, int(user_id))
        return user if user and user.active else None
    except (TypeError, ValueError):
        return None

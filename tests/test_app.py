import os
import tempfile
import unittest
from io import BytesIO
from datetime import datetime

from crime_management import create_app, db
from crime_management.models import (ActivityLog, CaseInvolvement, Crime, FIR,
                                     Person, Station, User)
from flask import g, has_app_context
from flask.testing import FlaskClient


class FreshUserContextClient(FlaskClient):
    def open(self, *args, **kwargs):
        if has_app_context():
            g.pop("_login_user", None)
        return super().open(*args, **kwargs)


class CrimeManagementTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.app = create_app({
            "TESTING": True,
            "WTF_CSRF_ENABLED": False,
            "SECRET_KEY": "test-secret",
            "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
            "UPLOAD_FOLDER": os.path.join(self.temp_dir.name, "uploads"),
        })
        self.app.test_client_class = FreshUserContextClient
        self.context = self.app.app_context()
        self.context.push()
        db.create_all()
        self.station = Station(name="Central", code="CEN", address="1 Main Street")
        db.session.add(self.station)
        db.session.flush()
        self.admin = self.make_user("admin", "admin")
        self.officer = self.make_user("officer", "police_officer")
        self.investigator = self.make_user("investigator", "investigation_officer")
        self.other_officer = self.make_user("other", "police_officer", station_id=None)
        self.officer.station_id = self.station.id
        self.investigator.station_id = self.station.id
        self.crime = Crime(
            crime_number="CR-20261215-ABC123", title="Reported theft",
            category="Theft", description="A reported incident.", location="Main Street",
            occurred_at=datetime(2026, 12, 15, 10, 0), station_id=self.station.id,
            created_by_id=self.officer.id, investigator_id=self.investigator.id,
        )
        self.other_crime = Crime(
            crime_number="CR-20261215-DEF456", title="Other report",
            category="Other", description="Separate case.", location="Other Street",
            occurred_at=datetime(2026, 12, 15, 11, 0), station_id=self.station.id,
            created_by_id=self.other_officer.id,
        )
        db.session.add_all([self.crime, self.other_crime])
        db.session.commit()
        self.client = self.app.test_client()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        db.engine.dispose()
        self.context.pop()
        self.temp_dir.cleanup()

    def make_user(self, username, role, station_id=None):
        user = User(username=username, full_name=username.title(), role=role,
                    station_id=station_id, active=True)
        user.set_password("a-long-test-password")
        db.session.add(user)
        db.session.flush()
        return user

    def login(self, username):
        return self.client.post("/auth/login", data={
            "username": username, "password": "a-long-test-password",
        }, follow_redirects=True)

    def test_role_permissions_and_record_scoping(self):
        self.login("officer")
        self.assertEqual(self.client.get("/admin/users").status_code, 403)
        listing = self.client.get("/crimes")
        self.assertIn(b"Reported theft", listing.data)
        self.assertNotIn(b"Other report", listing.data)
        self.assertEqual(self.client.get(f"/crimes/{self.other_crime.id}").status_code, 403)
        self.assertEqual(self.client.get(f"/crimes/{self.crime.id}").status_code, 200)

    def test_smart_chat_answers_role_context_and_rejects_empty_message(self):
        self.login("officer")
        empty = self.client.post("/api/chat", json={"message": ""})
        self.assertEqual(empty.status_code, 200)
        self.assertIn("How can I help", empty.get_json()["reply"])
        crime_help = self.client.post("/api/chat", json={"message": "How do I create a crime record?"})
        self.assertIn("Register crime", crime_help.get_json()["reply"])
        person_help = self.client.post("/api/chat", json={"message": "How should suspect information be stored?"})
        self.assertIn("not a finding of guilt", person_help.get_json()["reply"])

    def test_deactivated_user_session_loses_access_and_last_admin_is_protected(self):
        officer_client = self.app.test_client()
        officer_client.post("/auth/login", data={
            "username": "officer", "password": "a-long-test-password",
        })
        self.login("admin")
        self.assertEqual(self.client.get("/admin/users").status_code, 200)
        response = self.client.post(f"/admin/users/{self.officer.id}/toggle")
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True))
        self.assertEqual(officer_client.get("/crimes").status_code, 302)
        response = self.client.post(f"/admin/users/{self.admin.id}/toggle")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(db.session.get(User, self.admin.id).active)

    def test_admin_pages_render_and_fir_can_be_created_and_printed(self):
        self.login("admin")
        self.assertTrue(ActivityLog.query.filter_by(action="login", user_id=self.admin.id).first())
        for path in ("/", "/admin/users", "/admin/stations", "/admin/reports", "/admin/activity", "/people"):
            self.assertEqual(self.client.get(path).status_code, 200, path)
        response = self.client.post("/firs/new", data={
            "station_id": self.station.id, "crime_id": self.crime.id,
            "complainant_name": "A. Complainant", "complainant_contact": "555-0100",
            "incident_location": "Main Street", "description": "First report details",
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        fir = FIR.query.one()
        self.assertIn(fir.fir_number.encode(), self.client.get(f"/firs/{fir.id}/print").data)

    def test_create_and_update_case_fir_person_and_user(self):
        self.login("admin")
        self.assertEqual(self.client.get(f"/admin/users/{self.officer.id}/edit").status_code, 200)
        self.assertEqual(self.client.get(f"/admin/stations/{self.station.id}/edit").status_code, 200)
        response = self.client.post("/admin/users", data={
            "username": "newinvestigator", "email": "new@example.test",
            "full_name": "New Investigator", "badge_number": "B-100",
            "role": "investigation_officer", "station_id": self.station.id,
            "password": "another-long-password",
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        new_user = User.query.filter_by(username="newinvestigator").one()

        response = self.client.post("/crimes/new", data={
            "title": "New case", "category": "Fraud", "description": "Case details",
            "occurred_at": "2026-12-15T12:00", "location": "West Road",
            "station_id": self.station.id, "investigator_id": new_user.id,
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        crime = Crime.query.filter_by(title="New case").one()
        response = self.client.post(f"/crimes/{crime.id}/edit", data={
            "title": "Updated case", "category": "Fraud", "description": "Updated details",
            "occurred_at": "2026-12-15T12:00", "location": "West Road",
            "station_id": self.station.id, "investigator_id": new_user.id, "status": "closed",
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(db.session.get(Crime, crime.id).status, "closed")

        self.client.post("/firs/new", data={
            "station_id": self.station.id, "crime_id": crime.id,
            "complainant_name": "Reporter", "incident_location": "West Road",
            "description": "FIR details",
        }, follow_redirects=True)
        fir = FIR.query.one()
        response = self.client.post(f"/firs/{fir.id}/edit", data={
            "station_id": self.station.id, "crime_id": crime.id,
            "complainant_name": "Updated Reporter", "incident_location": "West Road",
            "description": "Updated FIR details",
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(db.session.get(FIR, fir.id).complainant_name, "Updated Reporter")

        self.client.post("/people/new", data={"full_name": "Profile Person"}, follow_redirects=True)
        person = Person.query.filter_by(full_name="Profile Person").one()
        response = self.client.post(f"/people/{person.id}/edit", data={
            "full_name": "Updated Person", "date_of_birth": "1990-01-01",
            "gender": "Unspecified",
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(db.session.get(Person, person.id).full_name, "Updated Person")

        response = self.client.post(f"/admin/users/{new_user.id}/edit", data={
            "full_name": "Updated Investigator", "email": "new@example.test",
            "badge_number": "B-100", "role": "investigation_officer",
            "station_id": self.station.id, "password": "",
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(db.session.get(User, new_user.id).full_name, "Updated Investigator")

    def test_person_case_involvement_keeps_allegation_distinct(self):
        self.login("officer")
        response = self.client.post(f"/crimes/{self.crime.id}/involvements", data={
            "full_name": "Case Person", "role": "suspect", "notes": "Under inquiry",
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        involvement = CaseInvolvement.query.one()
        self.assertEqual(involvement.role, "suspect")
        self.assertIsNone(involvement.person.date_of_birth)

    def test_person_photo_is_uploaded_and_access_controlled(self):
        self.login("officer")
        response = self.client.post("/people/new", data={
            "full_name": "Photographed Person",
            "photo": (BytesIO(b"\x89PNG\r\n\x1a\nminimal-test-image"), "photo.png"),
        }, content_type="multipart/form-data", follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        person = Person.query.filter_by(full_name="Photographed Person").one()
        photo = self.client.get(f"/people/{person.id}/photo")
        self.assertEqual(photo.status_code, 200)
        self.assertIn(b"minimal-test-image", photo.data)
        photo.close()
        self.client.post("/auth/logout")
        self.login("other")
        self.assertEqual(self.client.get(f"/people/{person.id}/photo").status_code, 403)

    def test_admin_deletion_logs_action_and_preserves_fir(self):
        fir = FIR(
            fir_number="FIR-20261215-AB1234", complainant_name="Reporter",
            description="Report", incident_location="Main Street", crime_id=self.crime.id,
            station_id=self.station.id, officer_id=self.officer.id,
        )
        db.session.add(fir)
        db.session.commit()
        crime_id, fir_id = self.crime.id, fir.id
        self.login("admin")
        response = self.client.post(f"/crimes/{crime_id}/delete", follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(db.session.get(Crime, crime_id))
        self.assertIsNone(db.session.get(FIR, fir_id).crime_id)
        self.assertTrue(ActivityLog.query.filter_by(action="deleted", entity_type="crime").first())


if __name__ == "__main__":
    unittest.main()

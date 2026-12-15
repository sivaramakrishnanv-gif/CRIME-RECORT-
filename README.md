# Crime Record Management System

A role-based Flask application for managing crime records, FIRs, people, investigation updates, station accounts, supporting documents, and audit history. Person involvement types remain explicit (`suspect`, `accused`, `convicted`, `victim`, or `complainant`); a suspect or accused designation is not a finding of guilt.

## Requirements

- Python 3.10+
- MySQL 8+ for a shared/production deployment (SQLite is used by default for local evaluation)
- Optional SMTP account for password reset email

## Run locally

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
flask --app run.py init-db
flask --app run.py create-admin
flask --app run.py run --debug
```

Set a private, random `SECRET_KEY` before exposing the app. For MySQL, set `DATABASE_URL` in `.env`, for example:

```
DATABASE_URL=mysql+pymysql://crime_app:your-password@localhost/crime_records?charset=utf8mb4
```

Create the `crime_records` database and a least-privilege MySQL account in MySQL Workbench before initialization. The database account should have access only to this application database.

## Roles and access

- **Admin:** user/station administration, full record visibility, authorized record deletion, reports/CSV export, and activity log.
- **Police Officer:** create crime/FIR/person records; view/update own crime records and assigned-station data.
- **Investigation Officer:** view/update assigned crimes, update status, add investigation entries, and attach documents.

Create users from **Administration → Users**. The first admin is created through the CLI; no default credentials are shipped. Share initial passwords through an approved secure channel.

Password reset links are sent only when SMTP settings and a sender are configured. The response does not disclose whether an email address is registered. Uploaded files are restricted by extension and size and served only after record-access checks. Store uploads on an access-controlled volume and use HTTPS in deployment.

## Important deployment notes

- Use a production WSGI server; do not run Flask's debug server in production.
- Configure HTTPS, secure cookies (`SESSION_COOKIE_SECURE=True` behind HTTPS), backups, database migrations, and operational monitoring for deployment.
- The starter uses `db.create_all()` for initial setup. Use a migration tool before changing schemas in a live deployment.
- Crime/FIR records may contain sensitive personal data. Apply department retention, access, disclosure, and audit policies before real-world use.

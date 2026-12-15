from crime_management import create_app, db
from crime_management.models import User

app = create_app()


@app.cli.command("init-db")
def init_db():
    """Create the database tables."""
    db.create_all()
    print("Database tables created.")


@app.cli.command("create-admin")
def create_admin():
    """Create the first administrator interactively."""
    import getpass

    username = input("Admin username: ").strip()
    password = getpass.getpass("Admin password (minimum 12 characters): ")
    if len(password) < 12:
        raise SystemExit("Password must be at least 12 characters.")
    if User.query.filter_by(username=username).first():
        raise SystemExit("That username already exists.")
    user = User(username=username, full_name="System Administrator", role="admin", active=True)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    print("Administrator created.")


if __name__ == "__main__":
    app.run()

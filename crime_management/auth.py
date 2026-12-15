from datetime import datetime

from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_user, logout_user
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

from crime_management import db
from crime_management.models import ActivityLog, User

bp = Blueprint("auth", __name__, url_prefix="/auth")


def _record(action, user_id=None):
    if user_id is None and current_user.is_authenticated:
        user_id = current_user.id
    db.session.add(ActivityLog(
        user_id=user_id,
        action=action, entity_type="user",
        entity_id=str(user_id) if user_id is not None else None,
    ))
    db.session.commit()


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter_by(username=username).first()
        if user and user.active and user.check_password(password):
            login_user(user)
            session.permanent = True
            _record("login", user.id)
            return redirect(url_for("main.dashboard"))
        flash("Invalid username or password.", "danger")
    return render_template("auth/login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    if current_user.is_authenticated:
        _record("logout")
        logout_user()
    return redirect(url_for("auth.login"))


def _serializer():
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt=current_app.config["PASSWORD_RESET_SALT"])


@bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        user = User.query.filter(db.func.lower(User.email) == email, User.active.is_(True)).first()
        if user and current_app.config.get("MAIL_DEFAULT_SENDER"):
            from flask import render_template_string
            from flask_mail import Message
            from flask_mail import Mail

            token = _serializer().dumps(user.id)
            reset_url = url_for("auth.reset_password", token=token, _external=True)
            Mail(current_app).send(Message(
                subject="Crime Record Management System password reset",
                recipients=[user.email],
                body="Use this link within 30 minutes to reset your password:\n" + reset_url,
            ))
        flash("If an active account matches that email, password reset instructions have been sent.", "info")
        return redirect(url_for("auth.login"))
    return render_template("auth/forgot_password.html")


@bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    try:
        user_id = _serializer().loads(token, max_age=1800)
    except (BadSignature, SignatureExpired):
        flash("That reset link is invalid or expired.", "danger")
        return redirect(url_for("auth.forgot_password"))
    user = db.session.get(User, user_id)
    if not user or not user.active:
        flash("That reset link is invalid or expired.", "danger")
        return redirect(url_for("auth.forgot_password"))
    if request.method == "POST":
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if len(password) < 12:
            flash("Use a password with at least 12 characters.", "danger")
        elif password != confirm:
            flash("The passwords do not match.", "danger")
        else:
            user.set_password(password)
            db.session.add(ActivityLog(user_id=user.id, action="password_reset", entity_type="user", entity_id=str(user.id)))
            db.session.commit()
            flash("Your password has been updated. Please sign in.", "success")
            return redirect(url_for("auth.login"))
    return render_template("auth/reset_password.html")

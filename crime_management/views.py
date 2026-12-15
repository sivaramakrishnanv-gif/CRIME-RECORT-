import csv
import io
import os
import secrets
from datetime import datetime, timezone
from functools import wraps

from flask import (Blueprint, abort, current_app, flash, jsonify, make_response,
                   redirect, render_template, request, send_from_directory, url_for)
from flask_login import current_user, login_required
from sqlalchemy import or_
from werkzeug.utils import secure_filename

from crime_management import db
from crime_management.models import (ActivityLog, CaseInvolvement, Crime, Document,
                                     FIR, InvestigationEntry, Person, Station, User)

bp = Blueprint("main", __name__)
ROLES = ("admin", "police_officer", "investigation_officer")
CRIME_STATUSES = ("open", "under_investigation", "closed", "archived")
INVOLVEMENT_ROLES = ("suspect", "accused", "convicted", "victim", "complainant")
ALLOWED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg", "txt", "doc", "docx"}
ALLOWED_PHOTO_EXTENSIONS = {"png", "jpg", "jpeg"}


def roles_required(*roles):
    def decorate(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if current_user.role not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorate


def can_access_crime(crime):
    return current_user.role == "admin" or (
        (current_user.station_id is None or crime.station_id == current_user.station_id)
        and (current_user.role == "police_officer" and (
                 crime.created_by_id == current_user.id or crime.investigator_id == current_user.id)
             or current_user.role == "investigation_officer" and crime.investigator_id == current_user.id)
    )


def require_crime_access(crime):
    if not can_access_crime(crime):
        abort(403)


def log_action(action, entity_type, entity_id=None):
    db.session.add(ActivityLog(user_id=current_user.id, action=action,
                               entity_type=entity_type, entity_id=str(entity_id) if entity_id else None))


def csv_safe(value):
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def new_number(prefix, model, field):
    column = getattr(model, field)
    while True:
        number = prefix + "-" + datetime.now(timezone.utc).strftime("%Y%m%d") + "-" + secrets.token_hex(3).upper()
        if not model.query.filter(column == number).first():
            return number


def parse_datetime(value):
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M")
    except (TypeError, ValueError):
        return None


def store_person_photo(uploaded):
    if not uploaded or not uploaded.filename:
        return None
    filename = secure_filename(uploaded.filename)
    extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if extension not in ALLOWED_PHOTO_EXTENSIONS:
        raise ValueError("Photo must be a PNG or JPEG image.")
    header = uploaded.stream.read(8)
    uploaded.stream.seek(0)
    valid_signature = (
        extension == "png" and header.startswith(b"\x89PNG\r\n\x1a\n")
        or extension in ("jpg", "jpeg") and header.startswith(b"\xff\xd8\xff")
    )
    if not valid_signature:
        raise ValueError("The uploaded file is not a valid PNG or JPEG image.")
    stored_name = secrets.token_hex(16) + "." + extension
    uploaded.save(os.path.join(current_app.config["UPLOAD_FOLDER"], stored_name))
    return stored_name


def accessible_crimes_query():
    query = Crime.query
    if current_user.role == "police_officer":
        query = query.filter(or_(Crime.created_by_id == current_user.id,
                                 Crime.investigator_id == current_user.id))
        if current_user.station_id:
            query = query.filter(Crime.station_id == current_user.station_id)
    elif current_user.role == "investigation_officer":
        query = query.filter(Crime.investigator_id == current_user.id)
        if current_user.station_id:
            query = query.filter(Crime.station_id == current_user.station_id)
    return query


def accessible_people_query():
    query = Person.query
    if current_user.role != "admin":
        accessible_ids = accessible_crimes_query().with_entities(Crime.id)
        linked_people = db.session.query(CaseInvolvement.person_id).join(Crime).filter(Crime.id.in_(accessible_ids))
        query = query.filter(or_(Person.created_by_id == current_user.id, Person.id.in_(linked_people)))
    return query


@bp.route("/api/chat", methods=["POST"])
@login_required
def smart_chat():
    payload = request.get_json(silent=True) or {}
    message = str(payload.get("message", "")).strip()[:500].lower()
    if not message:
        return jsonify(reply="How can I help you manage cases, FIRs, people, or investigations?")

    crime_count = accessible_crimes_query().count()
    role_label = current_user.role.replace("_", " ").title()

    if any(word in message for word in ("hi", "hello", "hey")):
        reply = f"Hello {current_user.full_name}. I am your CRMS SmartChat for the {role_label} workspace."
    elif "create" in message and "crime" in message:
        if current_user.role in ("admin", "police_officer"):
            reply = "Open Crime Records, choose “Register crime,” enter the incident details, station, and optional investigator."
        else:
            reply = "Crime creation is for administrators and police officers. I can help you review an assigned case or add an investigation update."
    elif "fir" in message:
        if current_user.role in ("admin", "police_officer"):
            reply = "Use FIRs → Register FIR. Add the complainant, incident location, description, station, and optional related crime."
        else:
            reply = "Investigation officers can view permitted FIRs and print them from the FIR list."
    elif "person" in message or "criminal" in message or "suspect" in message:
        reply = "Open People to search or create a person. On a crime, add suspect, accused, convicted, victim, or complainant involvement. An accusation is not a finding of guilt."
    elif "upload" in message or "document" in message:
        reply = "Open a permitted crime record and use Supporting Documents. Images, PDF, text, DOC, and DOCX files up to 10 MB are accepted."
    elif "investigat" in message or "update" in message:
        if current_user.role in ("admin", "investigation_officer"):
            reply = "Open an assigned crime record, add an investigation update in the timeline, and set the status as needed."
        else:
            reply = "Police officers can review assigned cases and update basic case information. Investigation entries are recorded by investigation officers."
    elif "status" in message:
        reply = "Case statuses are Open, Under Investigation, Closed, and Archived. Update them from Edit record; your role determines permission."
    elif "admin" in message or "user" in message or "station" in message:
        if current_user.role == "admin":
            reply = "Use Administration to manage users, stations, reports, CSV exports, and the activity log."
        else:
            reply = "User and station administration is restricted to administrators."
    elif "password" in message or "reset" in message:
        reply = "Use Forgot password on the sign-in page. The link expires after 30 minutes and passwords require at least 12 characters."
    elif "count" in message or "how many" in message or "summary" in message:
        reply = f"You currently have {crime_count} crime record(s) visible in your authorized workspace."
    elif "help" in message or "what" in message or "where" in message:
        reply = "I can guide you through crime records, FIRs, people, documents, investigations, statuses, reports, and account access."
    else:
        reply = "I can help with crime records, FIRs, people, documents, investigations, or administration. Try: “How do I create a crime record?”"
    return jsonify(reply=reply)


@bp.route("/")
@login_required
def dashboard():
    crimes = accessible_crimes_query()
    return render_template(
        "dashboard.html",
        crime_count=crimes.count(),
        open_count=crimes.filter(Crime.status.in_(("open", "under_investigation"))).count(),
        fir_count=FIR.query.count() if current_user.role == "admin" else FIR.query.filter_by(officer_id=current_user.id).count(),
        people_count=accessible_people_query().count(),
        recent=crimes.order_by(Crime.created_at.desc()).limit(6).all(),
    )


@bp.route("/crimes")
@login_required
def crimes():
    query = accessible_crimes_query()
    search = request.args.get("q", "").strip()
    if search:
        pattern = "%" + search + "%"
        query = query.filter(or_(Crime.crime_number.ilike(pattern), Crime.title.ilike(pattern),
                                 Crime.location.ilike(pattern), Crime.category.ilike(pattern)))
    records = query.order_by(Crime.created_at.desc()).all()
    return render_template("crimes/list.html", records=records, search=search)


@bp.route("/crimes/new", methods=["GET", "POST"])
@roles_required("admin", "police_officer")
def crime_new():
    stations = Station.query.filter_by(active=True).order_by(Station.name).all()
    investigators = User.query.filter(User.active.is_(True), User.role.in_(("investigation_officer", "police_officer"))).all()
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        category = request.form.get("category", "").strip()
        description = request.form.get("description", "").strip()
        occurred_at = parse_datetime(request.form.get("occurred_at"))
        location = request.form.get("location", "").strip()
        station_id = (request.form.get("station_id", type=int)
                      if current_user.role == "admin" or not current_user.station_id
                      else current_user.station_id)
        station = db.session.get(Station, station_id) if station_id else None
        investigator_id = request.form.get("investigator_id", type=int)
        investigator = db.session.get(User, investigator_id) if investigator_id else None
        if not all((title, category, description, occurred_at, location, station)):
            flash("Complete all required crime fields and choose a valid station.", "danger")
        elif investigator_id and (
            not investigator or investigator.role not in ("police_officer", "investigation_officer")
            or not investigator.active or investigator.station_id not in (None, station.id)
        ):
            flash("Choose an active investigating officer.", "danger")
        else:
            crime = Crime(crime_number=new_number("CR", Crime, "crime_number"), title=title,
                          category=category, description=description, occurred_at=occurred_at,
                          location=location, station_id=station.id, created_by_id=current_user.id,
                          investigator_id=investigator_id or None)
            db.session.add(crime)
            db.session.flush()
            log_action("created", "crime", crime.id)
            db.session.commit()
            flash("Crime record created.", "success")
            return redirect(url_for("main.crime_detail", crime_id=crime.id))
    return render_template("crimes/form.html", crime=None, stations=stations, investigators=investigators)


@bp.route("/crimes/<int:crime_id>")
@login_required
def crime_detail(crime_id):
    crime = db.get_or_404(Crime, crime_id)
    require_crime_access(crime)
    people = CaseInvolvement.query.filter_by(crime_id=crime.id).all()
    return render_template("crimes/detail.html", crime=crime, people=people)


@bp.route("/crimes/<int:crime_id>/edit", methods=["GET", "POST"])
@roles_required("admin", "police_officer", "investigation_officer")
def crime_edit(crime_id):
    crime = db.get_or_404(Crime, crime_id)
    require_crime_access(crime)
    stations = Station.query.filter_by(active=True).order_by(Station.name).all()
    investigators = User.query.filter(User.active.is_(True), User.role.in_(("investigation_officer", "police_officer"))).all()
    if request.method == "POST":
        crime.title = request.form.get("title", "").strip()
        crime.category = request.form.get("category", "").strip()
        crime.description = request.form.get("description", "").strip()
        crime.location = request.form.get("location", "").strip()
        crime.occurred_at = parse_datetime(request.form.get("occurred_at"))
        status = request.form.get("status", "")
        if status in CRIME_STATUSES:
            crime.status = status
        if current_user.role == "admin" or not current_user.station_id:
            crime.station_id = request.form.get("station_id", type=int)
        if current_user.role in ("admin", "investigation_officer"):
            investigator_id = request.form.get("investigator_id", type=int)
            investigator = db.session.get(User, investigator_id) if investigator_id else None
            if investigator_id and (
                not investigator or not investigator.active
                or investigator.role not in ("police_officer", "investigation_officer")
                or investigator.station_id not in (None, crime.station_id)
            ):
                db.session.rollback()
                flash("Choose an active investigating officer assigned to this station.", "danger")
                return render_template("crimes/form.html", crime=crime, stations=stations, investigators=investigators)
            crime.investigator_id = investigator_id or None
        if not all((crime.title, crime.category, crime.description, crime.location, crime.occurred_at,
                    db.session.get(Station, crime.station_id))):
            db.session.rollback()
            flash("Complete all required crime fields and choose a valid station.", "danger")
        else:
            log_action("updated", "crime", crime.id)
            db.session.commit()
            flash("Crime record updated.", "success")
            return redirect(url_for("main.crime_detail", crime_id=crime.id))
    return render_template("crimes/form.html", crime=crime, stations=stations, investigators=investigators)


@bp.route("/crimes/<int:crime_id>/delete", methods=["POST"])
@roles_required("admin")
def crime_delete(crime_id):
    crime = db.get_or_404(Crime, crime_id)
    log_action("deleted", "crime", crime.crime_number)
    for fir in FIR.query.filter_by(crime_id=crime.id).all():
        fir.crime_id = None
    documents = Document.query.filter_by(crime_id=crime.id).all()
    document_paths = [os.path.join(current_app.config["UPLOAD_FOLDER"], item.stored_name) for item in documents]
    for document in documents:
        db.session.delete(document)
    InvestigationEntry.query.filter_by(crime_id=crime.id).delete()
    CaseInvolvement.query.filter_by(crime_id=crime.id).delete()
    db.session.delete(crime)
    db.session.commit()
    for path in document_paths:
        if os.path.isfile(path):
            os.remove(path)
    flash("Crime record deleted and the action was logged.", "success")
    return redirect(url_for("main.crimes"))


@bp.route("/crimes/<int:crime_id>/involvements", methods=["POST"])
@roles_required("admin", "police_officer", "investigation_officer")
def involvement_add(crime_id):
    crime = db.get_or_404(Crime, crime_id)
    require_crime_access(crime)
    name = request.form.get("full_name", "").strip()
    role = request.form.get("role", "")
    if not name or role not in INVOLVEMENT_ROLES:
        flash("Enter a person's name and select a valid involvement type.", "danger")
        return redirect(url_for("main.crime_detail", crime_id=crime.id))
    person = Person(full_name=name, person_number=new_number("P", Person, "person_number"),
                    contact=request.form.get("contact", "").strip() or None,
                    created_by_id=current_user.id)
    db.session.add(person)
    db.session.flush()
    db.session.add(CaseInvolvement(crime_id=crime.id, person_id=person.id, role=role,
                                   notes=request.form.get("notes", "").strip()))
    log_action("added_person_involvement", "crime", crime.id)
    db.session.commit()
    flash("Person and case involvement saved. Allegations are not findings of guilt.", "success")
    return redirect(url_for("main.crime_detail", crime_id=crime.id))


@bp.route("/crimes/<int:crime_id>/investigations", methods=["POST"])
@roles_required("admin", "investigation_officer")
def investigation_add(crime_id):
    crime = db.get_or_404(Crime, crime_id)
    require_crime_access(crime)
    entry = request.form.get("entry", "").strip()
    if not entry:
        flash("Investigation update cannot be empty.", "danger")
    else:
        db.session.add(InvestigationEntry(crime_id=crime.id, officer_id=current_user.id, entry=entry))
        if crime.status == "open":
            crime.status = "under_investigation"
        log_action("added_investigation_entry", "crime", crime.id)
        db.session.commit()
        flash("Investigation update added.", "success")
    return redirect(url_for("main.crime_detail", crime_id=crime.id))


@bp.route("/crimes/<int:crime_id>/documents", methods=["POST"])
@roles_required("admin", "police_officer", "investigation_officer")
def document_upload(crime_id):
    crime = db.get_or_404(Crime, crime_id)
    require_crime_access(crime)
    uploaded = request.files.get("document")
    if not uploaded or not uploaded.filename:
        flash("Choose a file to upload.", "danger")
    else:
        original = secure_filename(uploaded.filename)
        ext = original.rsplit(".", 1)[-1].lower() if "." in original else ""
        if ext not in ALLOWED_EXTENSIONS:
            flash("File type not allowed. Accepted: PDF, images, text, DOC, DOCX.", "danger")
        else:
            stored = secrets.token_hex(16) + "." + ext
            uploaded.save(os.path.join(current_app.config["UPLOAD_FOLDER"], stored))
            db.session.add(Document(crime_id=crime.id, original_name=original,
                                    stored_name=stored, uploaded_by_id=current_user.id))
            log_action("uploaded_document", "crime", crime.id)
            db.session.commit()
            flash("Document uploaded.", "success")
    return redirect(url_for("main.crime_detail", crime_id=crime.id))


@bp.route("/documents/<int:document_id>")
@login_required
def document_download(document_id):
    document = db.get_or_404(Document, document_id)
    require_crime_access(document.crime)
    return send_from_directory(current_app.config["UPLOAD_FOLDER"], document.stored_name,
                               as_attachment=True, download_name=document.original_name)


@bp.route("/firs")
@login_required
def firs():
    query = FIR.query
    if current_user.role == "police_officer":
        query = query.filter_by(officer_id=current_user.id)
    elif current_user.role == "investigation_officer":
        query = query.join(Crime, FIR.crime_id == Crime.id).filter(Crime.investigator_id == current_user.id)
    search = request.args.get("q", "").strip()
    if search:
        query = query.filter(or_(FIR.fir_number.ilike("%" + search + "%"),
                                 FIR.complainant_name.ilike("%" + search + "%")))
    return render_template("firs/list.html", records=query.order_by(FIR.registered_at.desc()).all(), search=search)


@bp.route("/firs/new", methods=["GET", "POST"])
@roles_required("admin", "police_officer")
def fir_new():
    stations = Station.query.filter_by(active=True).order_by(Station.name).all()
    crimes_list = accessible_crimes_query().order_by(Crime.created_at.desc()).all()
    if request.method == "POST":
        station_id = (request.form.get("station_id", type=int)
                      if current_user.role == "admin" or not current_user.station_id
                      else current_user.station_id)
        station = db.session.get(Station, station_id) if station_id else None
        complainant = request.form.get("complainant_name", "").strip()
        description = request.form.get("description", "").strip()
        location = request.form.get("incident_location", "").strip()
        crime_id = request.form.get("crime_id", type=int)
        crime = db.session.get(Crime, crime_id) if crime_id else None
        station_mismatch = (
            station and current_user.role != "admin" and current_user.station_id
            and station.id != current_user.station_id
        )
        if (not all((station, complainant, description, location)) or station_mismatch
                or (crime and (not can_access_crime(crime) or crime.station_id != station.id))):
            flash("Complete required FIR fields and choose a permitted crime record.", "danger")
        else:
            fir = FIR(fir_number=new_number("FIR", FIR, "fir_number"),
                      complainant_name=complainant,
                      complainant_contact=request.form.get("complainant_contact", "").strip(),
                      description=description, incident_location=location, station_id=station.id,
                      crime_id=crime.id if crime else None, officer_id=current_user.id)
            db.session.add(fir)
            db.session.flush()
            log_action("created", "fir", fir.id)
            db.session.commit()
            flash("FIR registered.", "success")
            return redirect(url_for("main.firs"))
    return render_template("firs/form.html", stations=stations, crimes=crimes_list)


@bp.route("/firs/<int:fir_id>/print")
@login_required
def fir_print(fir_id):
    fir = db.get_or_404(FIR, fir_id)
    if current_user.role != "admin" and fir.officer_id != current_user.id:
        if not fir.crime or not can_access_crime(fir.crime):
            abort(403)
    return render_template("firs/print.html", fir=fir)


@bp.route("/people")
@login_required
def people():
    query = accessible_people_query()
    search = request.args.get("q", "").strip()
    if search:
        pattern = "%" + search + "%"
        query = query.filter(or_(Person.person_number.ilike(pattern), Person.full_name.ilike(pattern),
                                 Person.aliases.ilike(pattern)))
    return render_template("people/list.html", records=query.order_by(Person.full_name).all(), search=search)


@bp.route("/people/<int:person_id>")
@login_required
def person_detail(person_id):
    person = db.get_or_404(Person, person_id)
    involvements = CaseInvolvement.query.filter_by(person_id=person.id).all()
    if current_user.role != "admin":
        involvements = [item for item in involvements if can_access_crime(item.crime)]
        if person.created_by_id != current_user.id and not involvements:
            abort(403)
    return render_template("people/detail.html", person=person, involvements=involvements)


@bp.route("/people/new", methods=["GET", "POST"])
@roles_required("admin", "police_officer", "investigation_officer")
def person_new():
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        if not name:
            flash("Full name is required.", "danger")
        else:
            birth_date = request.form.get("date_of_birth", "")
            try:
                parsed_birth_date = datetime.strptime(birth_date, "%Y-%m-%d").date() if birth_date else None
            except ValueError:
                flash("Enter a valid date of birth.", "danger")
                return render_template("people/form.html", person=None)
            if parsed_birth_date and parsed_birth_date > datetime.now(timezone.utc).date():
                flash("Date of birth cannot be in the future.", "danger")
                return render_template("people/form.html", person=None)
            try:
                photo_name = store_person_photo(request.files.get("photo"))
            except ValueError as error:
                flash(str(error), "danger")
                return render_template("people/form.html", person=None)
            person = Person(person_number=new_number("P", Person, "person_number"), full_name=name,
                            created_by_id=current_user.id, date_of_birth=parsed_birth_date,
                            gender=request.form.get("gender", "").strip(),
                            address=request.form.get("address", "").strip(),
                            contact=request.form.get("contact", "").strip(),
                            aliases=request.form.get("aliases", "").strip(), photo_name=photo_name)
            db.session.add(person)
            db.session.flush()
            log_action("created", "person", person.id)
            db.session.commit()
            flash("Person record created.", "success")
            return redirect(url_for("main.person_detail", person_id=person.id))
    return render_template("people/form.html", person=None)


@bp.route("/people/<int:person_id>/edit", methods=["GET", "POST"])
@roles_required("admin", "police_officer", "investigation_officer")
def person_edit(person_id):
    person = db.get_or_404(Person, person_id)
    if current_user.role != "admin":
        related_cases = CaseInvolvement.query.filter_by(person_id=person.id).all()
        if person.created_by_id != current_user.id and not any(can_access_crime(item.crime) for item in related_cases):
            abort(403)
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        if not name:
            flash("Full name is required.", "danger")
        else:
            birth_date = request.form.get("date_of_birth", "")
            try:
                parsed_birth_date = datetime.strptime(birth_date, "%Y-%m-%d").date() if birth_date else None
            except ValueError:
                parsed_birth_date = False
            if parsed_birth_date is False:
                flash("Enter a valid date of birth.", "danger")
            elif parsed_birth_date and parsed_birth_date > datetime.now(timezone.utc).date():
                flash("Date of birth cannot be in the future.", "danger")
            else:
                try:
                    new_photo = store_person_photo(request.files.get("photo"))
                except ValueError as error:
                    flash(str(error), "danger")
                    return render_template("people/form.html", person=person)
                old_photo = person.photo_name
                person.full_name = name
                person.date_of_birth = parsed_birth_date
                person.gender = request.form.get("gender", "").strip()
                person.address = request.form.get("address", "").strip()
                person.contact = request.form.get("contact", "").strip()
                person.aliases = request.form.get("aliases", "").strip()
                if new_photo:
                    person.photo_name = new_photo
                log_action("updated", "person", person.id)
                db.session.commit()
                if new_photo and old_photo:
                    old_path = os.path.join(current_app.config["UPLOAD_FOLDER"], old_photo)
                    if os.path.isfile(old_path):
                        os.remove(old_path)
                flash("Person record updated.", "success")
                return redirect(url_for("main.person_detail", person_id=person.id))
    return render_template("people/form.html", person=person)


@bp.route("/people/<int:person_id>/photo")
@login_required
def person_photo(person_id):
    person = db.get_or_404(Person, person_id)
    if current_user.role != "admin":
        related_cases = CaseInvolvement.query.filter_by(person_id=person.id).all()
        if person.created_by_id != current_user.id and not any(can_access_crime(item.crime) for item in related_cases):
            abort(403)
    if not person.photo_name:
        abort(404)
    return send_from_directory(current_app.config["UPLOAD_FOLDER"], person.photo_name, as_attachment=False)


@bp.route("/firs/<int:fir_id>/edit", methods=["GET", "POST"])
@roles_required("admin", "police_officer")
def fir_edit(fir_id):
    fir = db.get_or_404(FIR, fir_id)
    if current_user.role != "admin" and fir.officer_id != current_user.id:
        abort(403)
    stations = Station.query.filter_by(active=True).order_by(Station.name).all()
    crimes_list = accessible_crimes_query().order_by(Crime.created_at.desc()).all()
    if request.method == "POST":
        station_id = (request.form.get("station_id", type=int)
                      if current_user.role == "admin" or not current_user.station_id
                      else current_user.station_id)
        station = db.session.get(Station, station_id) if station_id else None
        crime_id = request.form.get("crime_id", type=int)
        crime = db.session.get(Crime, crime_id) if crime_id else None
        complainant = request.form.get("complainant_name", "").strip()
        description = request.form.get("description", "").strip()
        location = request.form.get("incident_location", "").strip()
        station_mismatch = (
            station and current_user.role != "admin" and current_user.station_id
            and station.id != current_user.station_id
        )
        if (not all((station, complainant, description, location)) or station_mismatch
                or (crime and (not can_access_crime(crime) or crime.station_id != station.id))):
            flash("Complete required FIR fields and choose a permitted crime record.", "danger")
        else:
            fir.station_id = station.id
            fir.crime_id = crime.id if crime else None
            fir.complainant_name = complainant
            fir.complainant_contact = request.form.get("complainant_contact", "").strip()
            fir.description = description
            fir.incident_location = location
            log_action("updated", "fir", fir.id)
            db.session.commit()
            flash("FIR updated.", "success")
            return redirect(url_for("main.firs"))
    return render_template("firs/form.html", fir=fir, stations=stations, crimes=crimes_list)


@bp.route("/admin/users", methods=["GET", "POST"])
@roles_required("admin")
def users():
    stations = Station.query.filter_by(active=True).order_by(Station.name).all()
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower() or None
        password = request.form.get("password", "")
        full_name = request.form.get("full_name", "").strip()
        role = request.form.get("role", "")
        badge = request.form.get("badge_number", "").strip() or None
        station_id = request.form.get("station_id", type=int) or None
        station = db.session.get(Station, station_id) if station_id else None
        duplicates = [User.username == username]
        if email:
            duplicates.append(User.email == email)
        if badge:
            duplicates.append(User.badge_number == badge)
        if len(password) < 12 or not all((username, full_name)) or role not in ROLES:
            flash("Provide a username, full name, valid role, and password of at least 12 characters.", "danger")
        elif station_id and not station:
            flash("Choose a valid police station.", "danger")
        elif User.query.filter(or_(*duplicates)).first():
            flash("Username, email, or badge number is already in use.", "danger")
        else:
            user = User(username=username, email=email, full_name=full_name, role=role,
                        badge_number=badge, station_id=station_id, active=True)
            user.set_password(password)
            db.session.add(user)
            db.session.flush()
            log_action("created", "user", user.id)
            db.session.commit()
            flash("User account created.", "success")
            return redirect(url_for("main.users"))
    return render_template("admin/users.html", users=User.query.order_by(User.full_name).all(),
                           stations=stations, roles=ROLES)


@bp.route("/admin/users/<int:user_id>/toggle", methods=["POST"])
@roles_required("admin")
def user_toggle(user_id):
    user = db.get_or_404(User, user_id)
    if user.id == current_user.id:
        flash("You cannot deactivate your own account.", "danger")
    elif user.active and user.role == "admin" and User.query.filter_by(active=True, role="admin").count() <= 1:
        flash("The last active administrator cannot be deactivated.", "danger")
    else:
        user.active = not user.active
        log_action("activated" if user.active else "deactivated", "user", user.id)
        db.session.commit()
        flash("User account status updated.", "success")
    return redirect(url_for("main.users"))


@bp.route("/admin/users/<int:user_id>/edit", methods=["GET", "POST"])
@roles_required("admin")
def user_edit(user_id):
    user = db.get_or_404(User, user_id)
    stations = Station.query.filter_by(active=True).order_by(Station.name).all()
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower() or None
        role = request.form.get("role", "")
        badge = request.form.get("badge_number", "").strip() or None
        station_id = request.form.get("station_id", type=int) or None
        duplicate_filters = []
        if email:
            duplicate_filters.append(User.email == email)
        if badge:
            duplicate_filters.append(User.badge_number == badge)
        duplicate = User.query.filter(User.id != user.id).filter(or_(*duplicate_filters)).first() if duplicate_filters else None
        station = db.session.get(Station, station_id) if station_id else None
        password = request.form.get("password", "")
        if not full_name or role not in ROLES or (password and len(password) < 12):
            flash("Provide a full name, valid role, and (if changing it) a password of at least 12 characters.", "danger")
        elif user.active and user.role == "admin" and role != "admin" and User.query.filter_by(active=True, role="admin").count() <= 1:
            flash("The last active administrator cannot be demoted.", "danger")
        elif station_id and not station:
            flash("Choose a valid police station.", "danger")
        elif duplicate:
            flash("Email or badge number is already assigned to another user.", "danger")
        else:
            user.full_name = full_name
            user.email = email
            user.role = role
            user.badge_number = badge
            user.station_id = station_id
            if password:
                user.set_password(password)
            log_action("updated", "user", user.id)
            db.session.commit()
            flash("User account updated.", "success")
            return redirect(url_for("main.users"))
    return render_template("admin/user_edit.html", user=user, stations=stations, roles=ROLES)


@bp.route("/admin/stations", methods=["GET", "POST"])
@roles_required("admin")
def stations():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        code = request.form.get("code", "").strip().upper()
        address = request.form.get("address", "").strip()
        if not all((name, code, address)):
            flash("Station name, code, and address are required.", "danger")
        elif Station.query.filter(or_(Station.name == name, Station.code == code)).first():
            flash("Station name or code already exists.", "danger")
        else:
            station = Station(name=name, code=code, address=address,
                              phone=request.form.get("phone", "").strip())
            db.session.add(station)
            db.session.flush()
            log_action("created", "station", station.id)
            db.session.commit()
            flash("Police station created.", "success")
            return redirect(url_for("main.stations"))
    return render_template("admin/stations.html", stations=Station.query.order_by(Station.name).all())


@bp.route("/admin/stations/<int:station_id>/toggle", methods=["POST"])
@roles_required("admin")
def station_toggle(station_id):
    station = db.get_or_404(Station, station_id)
    station.active = not station.active
    log_action("activated" if station.active else "deactivated", "station", station.id)
    db.session.commit()
    flash("Station status updated.", "success")
    return redirect(url_for("main.stations"))


@bp.route("/admin/stations/<int:station_id>/edit", methods=["GET", "POST"])
@roles_required("admin")
def station_edit(station_id):
    station = db.get_or_404(Station, station_id)
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        code = request.form.get("code", "").strip().upper()
        address = request.form.get("address", "").strip()
        duplicate = Station.query.filter(Station.id != station.id).filter(
            or_(Station.name == name, Station.code == code)
        ).first() if name and code else None
        if not all((name, code, address)):
            flash("Station name, code, and address are required.", "danger")
        elif duplicate:
            flash("Station name or code already exists.", "danger")
        else:
            station.name, station.code, station.address = name, code, address
            station.phone = request.form.get("phone", "").strip()
            log_action("updated", "station", station.id)
            db.session.commit()
            flash("Police station updated.", "success")
            return redirect(url_for("main.stations"))
    return render_template("admin/station_edit.html", station=station)


@bp.route("/admin/reports")
@roles_required("admin")
def reports():
    return render_template("admin/reports.html",
                           by_status=db.session.query(Crime.status, db.func.count(Crime.id)).group_by(Crime.status).all(),
                           by_category=db.session.query(Crime.category, db.func.count(Crime.id)).group_by(Crime.category).all(),
                           total_crimes=Crime.query.count(), total_firs=FIR.query.count(),
                           total_people=Person.query.count())


@bp.route("/admin/reports/export")
@roles_required("admin")
def report_export():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Crime ID", "Title", "Category", "Status", "Occurred at", "Location", "Station", "Investigator"])
    for crime in Crime.query.order_by(Crime.created_at.desc()).all():
        writer.writerow([csv_safe(value) for value in (
            crime.crime_number, crime.title, crime.category, crime.status,
            crime.occurred_at.isoformat(), crime.location, crime.station.name,
            crime.investigator.full_name if crime.investigator else "",
        )])
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = "attachment; filename=crime-report.csv"
    return response


@bp.route("/admin/activity")
@roles_required("admin")
def activity():
    logs = ActivityLog.query.order_by(ActivityLog.created_at.desc()).limit(300).all()
    return render_template("admin/activity.html", logs=logs)

"""Page view routes."""
from flask import Blueprint, render_template, redirect, url_for
from flask_login import login_required, current_user

views_bp = Blueprint("views", __name__)


@views_bp.route("/")
@login_required
def index():
    return redirect(url_for("views.dashboard"))


@views_bp.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", user=current_user)


@views_bp.route("/alerts")
@login_required
def alerts():
    return render_template("alerts.html", user=current_user)


@views_bp.route("/incidents")
@login_required
def incidents():
    return render_template("incidents.html", user=current_user)


@views_bp.route("/intel")
@login_required
def intel():
    return render_template("intel.html", user=current_user)


@views_bp.route("/scanner")
@login_required
def scanner():
    return render_template("scanner.html", user=current_user)

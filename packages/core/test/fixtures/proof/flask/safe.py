import os
from flask import Flask, request, redirect, send_from_directory, url_for
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename

app = Flask(__name__)


@app.route("/download")
@login_required
def download():
    name = secure_filename(request.args.get("file", ""))
    return send_from_directory("/var/data", name)


@app.route("/after")
def after():
    return redirect(url_for("index"))


@app.route("/posts/<int:post_id>", methods=["POST"])
@login_required
def edit_post(post_id):
    post = Post.query.filter_by(id=post_id, author_id=current_user.id).first_or_404()
    post.body = request.form["body"]
    db.session.commit()
    return "ok"

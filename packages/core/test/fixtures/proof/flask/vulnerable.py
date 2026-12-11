from flask import Flask, request, redirect, send_file

app = Flask(__name__)


@app.route("/download")
def download():
    name = request.args.get("file")
    return send_file("/var/data/" + name)


@app.route("/logout-then")
def after_logout():
    return redirect(request.args.get("next"))


@app.route("/posts/<int:post_id>", methods=["POST"])
def edit_post(post_id):
    post = Post.query.get(post_id)
    post.body = request.form["body"]
    db.session.commit()
    return "ok"

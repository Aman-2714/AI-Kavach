from flask import Flask, request

app = Flask(__name__)

@app.route("/file")
def get_file():
    filename = request.args.get("filename")
    path = "uploads/" + filename
    with open(path) as f:
        return f.read()

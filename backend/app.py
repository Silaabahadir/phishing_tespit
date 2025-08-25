from flask import Flask, render_template, request
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
from phishing_detector import analyze_url
from ai_predictor import predict_with_ai

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///urls.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

class URLRecord(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    url = db.Column(db.String(500), nullable=False)
    score = db.Column(db.Integer, nullable=False)
    reasons = db.Column(db.Text, nullable=False)
    is_phishing = db.Column(db.Boolean, default=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    ai_prediction = None
    if request.method == "POST":
        url = request.form.get("url")
        if url:
            result = analyze_url(url)
            result["url"] = url

            # AI tahmini
            reason_count = len(result["reasons"])
            ai_prediction = predict_with_ai(result["score"], reason_count)

            record = URLRecord(
                url=url,
                score=result["score"],
                reasons=", ".join(result["reasons"]),
                is_phishing=result["is_phishing"]
            )
            db.session.add(record)
            db.session.commit()
    return render_template("index.html", result=result, ai_prediction=ai_prediction)

@app.route("/history")
def history():
    records = URLRecord.query.order_by(URLRecord.timestamp.desc()).all()
    return render_template("history.html", records=records)

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)


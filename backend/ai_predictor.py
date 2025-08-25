import sqlite3
import numpy as np
from sklearn.linear_model import LogisticRegression

def predict_with_ai(score, reason_count):
    try:
        conn = sqlite3.connect('urls.db')
        cursor = conn.cursor()
        cursor.execute("SELECT score, LENGTH(reasons) - LENGTH(REPLACE(reasons, ',', '')) + 1, is_phishing FROM URLRecord")
        data = cursor.fetchall()
        conn.close()

        if len(data) < 10:
            return None  # Veri yetersizse model eğitme

        X = np.array([[row[0], row[1]] for row in data])
        y = np.array([row[2] for row in data])

        model = LogisticRegression()
        model.fit(X, y)

        prob = model.predict_proba([[score, reason_count]])[0][1]  # phishing olma olasılığı
        return round(prob * 100, 2)

    except Exception as e:
        print("AI Prediction Error:", e)
        return None

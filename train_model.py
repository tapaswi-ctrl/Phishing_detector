import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split
from model import extract_features

DATASET = [
    ("https://www.google.com", 0),
    ("https://github.com/openai", 0),
    ("https://www.wikipedia.org", 0),
    ("https://docs.python.org/3/", 0),
    ("https://www.amazon.in", 0),
    ("https://www.linkedin.com", 0),
    ("https://marwadiuniversity.ac.in", 0),
    ("https://stackoverflow.com/questions", 0),
    ("http://192.168.1.50/login/verify", 1),
    ("http://secure-login-apple-id-verify.xyz/auth", 1),
    ("http://free-gift-claim-now-win.tk/redeem?id=1", 1),
    ("http://paypal-account-update-security.ga/login", 1),
    ("http://bank-kyc-urgent-update-alert.ml/verify", 1),
    ("http://10.0.0.88/signin/admin.php", 1),
    ("http://netflix-billing-failed-retry.cf/pay", 1),
    ("http://microsoft-365-password-expire-check.gq/auth", 1),
]


def main():
    df = pd.DataFrame(DATASET, columns=["url", "label"])
    X = pd.DataFrame([extract_features(u) for u in df["url"]])
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )
    clf = RandomForestClassifier(n_estimators=150, random_state=42)
    clf.fit(X_train, y_train)

    preds = clf.predict(X_test)
    print(f"Accuracy: {accuracy_score(y_test, preds) * 100:.2f}%")
    joblib.dump(clf, "phishing_model.joblib")
    print("Saved phishing_model.joblib")


if __name__ == "__main__":
    main()
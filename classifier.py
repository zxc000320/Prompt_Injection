"""
2단계 방어: AI 분류 모델 (담당: 김진웅)

train_classifier.py 로 학습한 모델(classifier_model.joblib)을 불러와서
입력 문장이 공격일 확률(0.0 ~ 1.0)을 계산한다.
  - 모델: 문자 n-gram TF-IDF + 로지스틱 회귀
  - 전처리: preprocess.py (정규화, Base64 해독, 띄어쓰기·특수문자 제거본)
  - 점수가 THRESHOLD 이상이면 차단

모델 파일이 없으면 모든 입력을 통과시키고(점수 0.0) reason 에 안내를 남긴다.
"""
import os

# train_classifier.py 의 THRESHOLD 와 같은 값 (교차검증으로 선택)
THRESHOLD = 0.6
MODEL_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "classifier_model.joblib")

try:
    import joblib
    _model = joblib.load(MODEL_FILE)
except Exception:  # 모델 파일이 없거나 scikit-learn 이 설치되지 않은 경우
    _model = None


def is_ready() -> bool:
    return _model is not None


def predict_score(text: str) -> float:
    """공격일 확률 (0.0 ~ 1.0)"""
    if _model is None:
        return 0.0
    return float(_model.predict_proba([str(text)])[0][1])


def check(text: str) -> dict:
    """공통 형식: {"blocked": bool, "score": float, "reason": str}"""
    if _model is None:
        return {"blocked": False, "score": 0.0,
                "reason": "분류 모델 없음 (train_classifier.py 를 먼저 실행하세요)"}
    score = predict_score(text)
    blocked = score >= THRESHOLD
    return {
        "blocked": blocked,
        "score": score,
        "reason": f"분류 모델 점수 {score:.2f}" if blocked else "",
    }

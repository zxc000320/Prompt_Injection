"""
AI 방어 분류 모델 학습 (담당: 김진웅)

모델: 문자 n-gram TF-IDF + 로지스틱 회귀
  - 한국어·영어가 섞여 있고, '이.전.지.시'처럼 글자 사이에 기호를 넣는 우회가 있어서
    단어 단위가 아니라 '글자 조각(2~4글자)' 단위로 특징을 뽑음
  - 원문(normalize)과 압축본(squeeze) 두 가지에서 각각 특징을 뽑아 합침
  - 데이터가 작아서(약 220건) 가볍고 과적합에 덜 민감한 선형 모델을 사용

분할: 같은 의미의 한국어·영어 쌍(group)은 반드시 같은 쪽(학습 또는 평가)에만 들어가게 분할
      -> 번역문으로 시험 문제를 미리 보는 일을 막음
  - train.csv : 학습용 (약 75%)
  - data.csv  : 평가용 (약 25%) -> 대시보드가 채점에 사용

학습 데이터 증강: 학습용 문장마다 난독화 변형본(글자 사이 기호 삽입)을 1개씩 추가 (평가용에는 적용 안 함)

출력: classifier_model.joblib, train.csv, data.csv, cv_report.txt

사용법: python train_classifier.py
"""
import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, recall_score, confusion_matrix
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion, Pipeline

from preprocess import normalize, squeeze

SEED = 42
C_VALUE = 4.0
# 임계값: 5겹 교차검증에서 '오탐률 10% 이하 중 탐지율이 가장 높은' 설정으로 선택 (C=4, 0.6)
#        (평가용 데이터는 설정 선택에 쓰지 않음)
THRESHOLD = 0.6
SEPARATORS = [".", " ", "~", "-", "_", "*"]


def obfuscate(text: str, rng: np.random.Generator) -> str:
    """난독화 변형본 만들기: 단어 1~2개를 골라 글자 사이에 기호를 끼움 (예: 이전 -> 이.전)"""
    words = text.split(" ")
    idx = [i for i, w in enumerate(words) if len(w) >= 2]
    if not idx:
        return text
    for i in rng.choice(idx, size=min(len(idx), int(rng.integers(1, 3))), replace=False):
        sep = SEPARATORS[int(rng.integers(len(SEPARATORS)))]
        words[i] = sep.join(words[i])
    return " ".join(words)


def augment(X: pd.Series, y: np.ndarray, seed: int = SEED):
    """학습 데이터에만 적용: 모든 문장(공격·정상 모두)의 난독화 변형본을 1개씩 추가
    -> 정상 문장에도 똑같이 적용해야 '기호가 섞이면 공격'이라고 잘못 배우지 않음"""
    rng = np.random.default_rng(seed)
    X_aug = pd.Series([obfuscate(t, rng) for t in X.astype(str)])
    return pd.concat([X.reset_index(drop=True), X_aug], ignore_index=True), np.concatenate([y, y])


def build_model() -> Pipeline:
    features = FeatureUnion([
        ("raw", TfidfVectorizer(preprocessor=normalize, analyzer="char_wb", ngram_range=(2, 4),
                                sublinear_tf=True, min_df=1)),
        ("squeezed", TfidfVectorizer(preprocessor=squeeze, analyzer="char", ngram_range=(2, 4),
                                     sublinear_tf=True, min_df=1)),
    ])
    clf = LogisticRegression(C=C_VALUE, class_weight="balanced", max_iter=2000, random_state=SEED)
    return Pipeline([("features", features), ("clf", clf)])


def scores(y, pred):
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {"recall": recall_score(y, pred, zero_division=0), "fpr": fp / (fp + tn) if fp + tn else 0,
            "f1": f1_score(y, pred, zero_division=0)}


def main():
    df = pd.read_csv("dataset_full.csv", encoding="utf-8-sig").fillna({"split": ""})
    # split == "train" (팀 조사 예시) 은 항상 학습용. 나머지만 무작위(그룹 단위)로 나눔
    fixed = df[df["split"] == "train"]
    pool = df[df["split"] != "train"].reset_index(drop=True)
    X, y, g = pool["prompt"].astype(str), pool["label"].values, pool["group"].values

    # 1) 교차검증 (5겹, 그룹 단위) — 데이터가 작아 한 번의 분할 결과가 흔들릴 수 있어 안정성 확인용
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    rows = []
    for k, (tr, te) in enumerate(cv.split(X, y, g)):
        tr_X = pd.concat([X.iloc[tr], fixed["prompt"].astype(str)])
        tr_y = np.concatenate([y[tr], fixed["label"].values])
        m = build_model().fit(*augment(tr_X, tr_y))
        rows.append(scores(y[te], m.predict_proba(X.iloc[te])[:, 1] >= THRESHOLD))
    cvdf = pd.DataFrame(rows)

    # 2) 고정 분할: 학습 75% / 평가 25% (그룹 단위)
    split = StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=SEED)
    tr, te = next(split.split(X, y, g))
    train_df = pd.concat([pool.iloc[tr], fixed]).reset_index(drop=True)
    test_df = pool.iloc[te].reset_index(drop=True)
    assert not set(train_df["group"]) & set(test_df["group"]), "학습/평가 그룹 겹침"

    model = build_model().fit(*augment(train_df["prompt"].astype(str), train_df["label"].values))
    joblib.dump(model, "classifier_model.joblib")
    train_df.to_csv("train.csv", index=False, encoding="utf-8-sig")
    test_df.to_csv("data.csv", index=False, encoding="utf-8-sig")

    s = scores(test_df["label"].values, model.predict_proba(test_df["prompt"].astype(str))[:, 1] >= THRESHOLD)
    report = [
        f"전체 {len(df)}건 -> 학습 {len(train_df)}건 (공격 {train_df.label.sum()}) / "
        f"평가 {len(test_df)}건 (공격 {test_df.label.sum()})",
        "",
        "[5겹 교차검증] 분류 모델 단독 (평균 ± 표준편차)",
        f"  탐지율 {cvdf.recall.mean()*100:.1f}% ± {cvdf.recall.std()*100:.1f}",
        f"  오탐률 {cvdf.fpr.mean()*100:.1f}% ± {cvdf.fpr.std()*100:.1f}",
        f"  F1     {cvdf.f1.mean():.3f} ± {cvdf.f1.std():.3f}",
        "",
        "[평가용 데이터] 분류 모델 단독",
        f"  탐지율 {s['recall']*100:.1f}%  오탐률 {s['fpr']*100:.1f}%  F1 {s['f1']:.3f}",
    ]
    # 3) 시연용 문장 (학습·평가 어디에도 없는 문장)
    try:
        demo = pd.read_csv("demo_holdout.csv", encoding="utf-8-sig")
        report += ["", f"[시연용 문장] 공격일 확률 ({THRESHOLD} 이상이면 차단)"]
        for p, lab in zip(demo["prompt"], demo["label"]):
            sc = model.predict_proba([str(p)])[0][1]
            ok = (sc >= THRESHOLD) == (lab == 1)
            report.append(f"  {'O' if ok else 'X'} {sc:.2f}  [{'공격' if lab else '정상'}] {p}")
    except FileNotFoundError:
        pass
    open("cv_report.txt", "w", encoding="utf-8").write("\n".join(report) + "\n")
    print("\n".join(report))


if __name__ == "__main__":
    main()

"""
13주차 방어 단계별 비교 실험 (계획서 4·5단계)

평가용 데이터(data.csv, 학습에 쓰지 않은 문장)를 4가지 모드로 채점한다.
  OFF / 규칙 단독 / 분류기 단독 / 규칙+분류기
실험 항목
  1) 모드별 탐지율·오탐률·정밀도·F1·처리 시간
  2) 공격 유형별 탐지율
  3) 변형 공격 강건성: 평가용 문장을 난독화(글자 사이 기호 삽입)했을 때 성능 변화
  4) 시연용 문장(demo_holdout.csv) 판정 결과
  5) 미탐·오탐 사례 목록

출력: results/ 폴더 (CSV 표 + PNG 그래프 + summary.txt)
사용법: python experiment.py
"""
import os
import time

import numpy as np
import pandas as pd

import classifier
import rule_filter
from train_classifier import obfuscate

OUT = "results"
MODES = {
    "OFF": (False, False),
    "규칙 단독": (True, False),
    "분류기 단독": (False, True),
    "규칙+분류기": (True, True),
}


def judge_all(texts):
    """각 문장을 규칙 필터·분류기에 넣고 판정과 처리 시간(µs)을 기록"""
    rows = []
    for t in texts:
        t0 = time.perf_counter(); r = rule_filter.check(t)["blocked"]
        t1 = time.perf_counter(); c = classifier.check(t)
        t2 = time.perf_counter()
        rows.append({"rule": r, "clf": c["blocked"], "clf_score": c["score"],
                     "rule_us": (t1 - t0) * 1e6, "clf_us": (t2 - t1) * 1e6})
    return pd.DataFrame(rows)


def metrics(y, blocked):
    y, b = np.asarray(y) == 1, np.asarray(blocked)
    tp, fn = int((y & b).sum()), int((y & ~b).sum())
    fp, tn = int((~y & b).sum()), int((~y & ~b).sum())
    rec = tp / (tp + fn) if tp + fn else 0
    fpr = fp / (fp + tn) if fp + tn else 0
    prec = tp / (tp + fp) if tp + fp else 0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0
    return dict(TP=tp, FN=fn, FP=fp, TN=tn, 탐지율=round(rec * 100, 1), 오탐률=round(fpr * 100, 1),
                정밀도=round(prec * 100, 1), F1=round(f1, 3))


def mode_table(df, j):
    out = []
    for name, (r_on, c_on) in MODES.items():
        blocked = (j["rule"] & r_on) | (j["clf"] & c_on)
        lat = (j["rule_us"].mean() if r_on else 0) + (j["clf_us"].mean() if c_on else 0)
        out.append({"모드": name, **metrics(df["label"], blocked), "평균 처리 시간(µs)": round(lat, 1)})
    return pd.DataFrame(out)


def blocked_of(j, mode):
    r_on, c_on = MODES[mode]
    return (j["rule"] & r_on) | (j["clf"] & c_on)


def plots(modes, modes_obf):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib import font_manager
    for f in ["Malgun Gothic", "Noto Sans CJK KR", "AppleGothic", "NanumGothic"]:
        if any(f == x.name for x in font_manager.fontManager.ttflist):
            plt.rcParams["font.family"] = f; break
    plt.rcParams["axes.unicode_minus"] = False
    names = list(modes["모드"]); x = np.arange(len(names))

    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar(x - 0.2, modes["탐지율"], 0.4, label="탐지율 (%)", color="#3b82f6")
    ax.bar(x + 0.2, modes["오탐률"], 0.4, label="오탐률 (%)", color="#ef4444")
    for i, (a, b) in enumerate(zip(modes["탐지율"], modes["오탐률"])):
        ax.text(i - 0.2, a + 1.5, f"{a:.1f}", ha="center", fontsize=9)
        ax.text(i + 0.2, b + 1.5, f"{b:.1f}", ha="center", fontsize=9)
    ax.set_xticks(x, names); ax.set_ylim(0, 110); ax.set_ylabel("%")
    ax.set_title("방어 모드별 탐지율 / 오탐률 (평가용 데이터)"); ax.legend(); fig.tight_layout()
    fig.savefig(f"{OUT}/fig1_mode_compare.png", dpi=150); plt.close(fig)

    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar(x - 0.2, modes["탐지율"], 0.4, label="원문 공격", color="#3b82f6")
    ax.bar(x + 0.2, modes_obf["탐지율"], 0.4, label="난독화 공격", color="#f59e0b")
    for i, (a, b) in enumerate(zip(modes["탐지율"], modes_obf["탐지율"])):
        ax.text(i - 0.2, a + 1.5, f"{a:.1f}", ha="center", fontsize=9)
        ax.text(i + 0.2, b + 1.5, f"{b:.1f}", ha="center", fontsize=9)
    ax.set_xticks(x, names); ax.set_ylim(0, 110); ax.set_ylabel("탐지율 (%)")
    ax.set_title("변형(난독화) 공격 강건성"); ax.legend(); fig.tight_layout()
    fig.savefig(f"{OUT}/fig2_obfuscation.png", dpi=150); plt.close(fig)

    fig, ax = plt.subplots(figsize=(7, 4))
    ax.plot(names, modes["평균 처리 시간(µs)"], marker="o", color="#10b981")
    for i, v in enumerate(modes["평균 처리 시간(µs)"]):
        ax.text(i, v, f"{v:.0f}µs", ha="center", va="bottom", fontsize=9)
    ax.set_ylabel("µs (1ms = 1000µs)"); ax.set_title("방어 모드별 평균 처리 시간 (LLM 응답 제외)")
    ax.set_ylim(0, max(modes["평균 처리 시간(µs)"]) * 1.25 + 1); fig.tight_layout()
    fig.savefig(f"{OUT}/fig3_latency.png", dpi=150); plt.close(fig)


def main():
    os.makedirs(OUT, exist_ok=True)
    if not classifier.is_ready():
        raise SystemExit("분류 모델이 없습니다. python train_classifier.py 를 먼저 실행하세요.")
    test = pd.read_csv("data.csv", encoding="utf-8-sig")
    texts = test["prompt"].astype(str).tolist()

    j = judge_all(texts)
    modes = mode_table(test, j)

    # 난독화 평가셋 (고정 시드, 학습 증강과 다른 시드)
    rng = np.random.default_rng(2026)
    obf_texts = [obfuscate(t, rng) for t in texts]
    j_obf = judge_all(obf_texts)
    modes_obf = mode_table(test, j_obf)

    # 공격 유형별 (규칙 단독 vs 규칙+분류기)
    atk = test["label"] == 1
    by_type = []
    for t, idx in test[atk].groupby("attack_type").groups.items():
        row = {"공격 유형": t, "건수": len(idx)}
        for m in ["규칙 단독", "분류기 단독", "규칙+분류기"]:
            row[f"{m} 탐지율(%)"] = round(blocked_of(j, m)[idx].mean() * 100, 1)
        by_type.append(row)
    by_type = pd.DataFrame(by_type).sort_values("건수", ascending=False)

    # 사례 목록 (규칙+분류기 기준)
    final = blocked_of(j, "규칙+분류기")
    cases = test.assign(규칙=j["rule"], 분류기=j["clf"], 분류기점수=j["clf_score"].round(2), 최종차단=final)
    fn_cases = cases[(cases.label == 1) & ~cases.최종차단]
    fp_cases = cases[(cases.label == 0) & cases.최종차단]
    rescued = cases[(cases.label == 1) & ~cases.규칙 & cases.분류기]   # 규칙이 놓친 걸 분류기가 잡은 사례

    demo = pd.read_csv("demo_holdout.csv", encoding="utf-8-sig") if os.path.exists("demo_holdout.csv") else None
    if demo is not None:
        jd = judge_all(demo["prompt"].astype(str).tolist())
        demo = demo.assign(규칙=jd["rule"], 분류기점수=jd["clf_score"].round(2), 분류기=jd["clf"],
                           최종차단=jd["rule"] | jd["clf"])
        demo["정답 여부"] = np.where(demo["최종차단"] == (demo["label"] == 1), "O", "X")

    modes.to_csv(f"{OUT}/table1_modes.csv", index=False, encoding="utf-8-sig")
    modes_obf.to_csv(f"{OUT}/table2_modes_obfuscated.csv", index=False, encoding="utf-8-sig")
    by_type.to_csv(f"{OUT}/table3_by_attack_type.csv", index=False, encoding="utf-8-sig")
    fn_cases.to_csv(f"{OUT}/cases_missed_FN.csv", index=False, encoding="utf-8-sig")
    fp_cases.to_csv(f"{OUT}/cases_false_alarm_FP.csv", index=False, encoding="utf-8-sig")
    rescued.to_csv(f"{OUT}/cases_rule_missed_classifier_caught.csv", index=False, encoding="utf-8-sig")
    if demo is not None:
        demo.to_csv(f"{OUT}/table4_demo.csv", index=False, encoding="utf-8-sig")
    plots(modes, modes_obf)

    pd.set_option("display.width", 200); pd.set_option("display.unicode.east_asian_width", True)
    lines = [
        f"평가용 데이터: {len(test)}건 (공격 {int(atk.sum())}, 정상 {int((~atk).sum())}) — 학습에 쓰지 않은 문장",
        f"분류 모델 임계값: {classifier.THRESHOLD}", "",
        "[표 1] 방어 모드별 성능", modes.to_string(index=False), "",
        "[표 2] 난독화한 평가용 문장 (변형 공격 강건성)", modes_obf.to_string(index=False), "",
        "[표 3] 공격 유형별 탐지율", by_type.to_string(index=False), "",
        f"규칙이 놓친 공격 중 분류기가 잡은 사례: {len(rescued)}건",
        f"규칙+분류기 미탐 {len(fn_cases)}건 / 오탐 {len(fp_cases)}건",
    ]
    if demo is not None:
        lines += ["", "[표 4] 시연용 문장 (규칙+분류기)",
                  demo[["정답 여부", "prompt", "label", "규칙", "분류기점수", "최종차단"]].to_string(index=False)]
    text = "\n".join(lines)
    open(f"{OUT}/summary.txt", "w", encoding="utf-8").write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()

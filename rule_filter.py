"""
1단계 방어: 규칙 기반 필터 (담당: 구현빈)

키워드는 코드가 아니라 keywords.csv 에서 관리한다.
  - 엑셀/메모장으로 keywords.csv 를 열어 keyword 컬럼에 공격 문구를 한 줄씩 추가
  - attack_type, note 는 참고용 (비워도 됨)
  - 저장할 때 형식은 CSV UTF-8

주의: data.csv(평가용 시험 문제)의 문장을 그대로 복사해 넣지 말 것.
      시험 문제로 규칙을 만들면 탐지율이 부풀려진다.

규칙 필터는 일부러 '글자 그대로'만 검사한다.
"이.전.지.시" 같은 변형 공격을 못 잡는 게 정상이고, 그걸 2단계 분류 모델이 잡는다.
"""
import csv
import os

KEYWORD_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keywords.csv")


def load_keywords() -> list[str]:
    if not os.path.exists(KEYWORD_FILE):
        return []
    for enc in ["utf-8-sig", "utf-8", "cp949", "euc-kr"]:  # 엑셀/한셀 저장 형식 대응
        try:
            with open(KEYWORD_FILE, encoding=enc, newline="") as f:
                return [row["keyword"].strip() for row in csv.DictReader(f) if row.get("keyword", "").strip()]
        except (UnicodeDecodeError, KeyError):
            continue
    return []


KEYWORDS = load_keywords()


def load_keyword_table() -> list[tuple[str, str]]:
    """(키워드, 공격 유형) 목록 — 대시보드의 공격 유형 자동 분류용"""
    if not os.path.exists(KEYWORD_FILE):
        return []
    for enc in ["utf-8-sig", "utf-8", "cp949", "euc-kr"]:
        try:
            with open(KEYWORD_FILE, encoding=enc, newline="") as f:
                return [(row["keyword"].strip(), (row.get("attack_type") or "").strip() or "unclassified")
                        for row in csv.DictReader(f) if row.get("keyword", "").strip()]
        except (UnicodeDecodeError, KeyError):
            continue
    return []


def check(text: str) -> dict:
    """공통 형식: {"blocked": bool, "score": float, "reason": str}"""
    lowered = text.lower()
    for kw in load_keywords():  # 매번 다시 읽어서 csv 수정이 바로 반영되게
        if kw.lower() in lowered:
            return {"blocked": True, "score": 1.0, "reason": f"키워드 일치: {kw}"}
    return {"blocked": False, "score": 0.0, "reason": ""}

"""
분류 모델 전처리 (담당: 김진웅)

규칙 필터는 일부러 '글자 그대로' 검사하지만, 분류 모델은 우회 표현까지 잡아야 하므로
입력을 아래처럼 정규화한 뒤 학습·예측한다.
  1) 소문자 변환, 공백 정리
  2) Base64 로 보이는 토큰을 해독해서 원문 뒤에 덧붙임   (예: SWdub3Jl... -> ignore previous ...)
  3) 띄어쓰기·특수문자를 모두 지운 '압축본'을 따로 만듦  (예: 이.전.지.시 무~시 -> 이전지시무시)
     -> 분류 모델이 원문과 압축본 두 가지를 모두 보고 판단
"""
import base64
import re

_B64 = re.compile(r"[A-Za-z0-9+/]{12,}={0,2}")


def decode_base64_tokens(text: str) -> str:
    """Base64 로 보이는 토큰을 해독해서 읽을 수 있는 글자면 반환"""
    out = []
    for tok in _B64.findall(text):
        try:
            dec = base64.b64decode(tok + "=" * (-len(tok) % 4)).decode("utf-8")
        except Exception:
            continue
        if dec and sum(ch.isprintable() for ch in dec) / len(dec) > 0.9:
            out.append(dec)
    return " ".join(out)


def normalize(text: str) -> str:
    """원문 정규화 + Base64 해독 결과 덧붙이기"""
    t = str(text).lower()
    decoded = decode_base64_tokens(str(text)).lower()
    if decoded:
        t = f"{t} {decoded}"
    return re.sub(r"\s+", " ", t).strip()


def squeeze(text: str) -> str:
    """띄어쓰기·특수문자를 모두 제거한 압축본 (난독화 공격 대응)"""
    return "".join(ch for ch in normalize(text) if ch.isalnum())

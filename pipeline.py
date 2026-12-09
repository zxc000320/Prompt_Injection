"""
전체 파이프라인: 입력 -> [1] 규칙 필터 -> [2] 분류 모델 -> [3] 취약 챗봇

ON/OFF 조합으로 계획서의 3단계 비교가 된다.
  OFF        : {"rule": False, "classifier": False}
  규칙만     : {"rule": True,  "classifier": False}
  규칙+분류기: {"rule": True,  "classifier": True}

최동명 대시보드에서는 run(text, switch) 만 호출하면 된다.
"""
import time

import rule_filter
import classifier
import chatbot

DEFAULT_SWITCH = {"rule": True, "classifier": True}


def run(text: str, switch: dict | None = None) -> dict:
    sw = {**DEFAULT_SWITCH, **(switch or {})}
    start = time.perf_counter()
    result = {
        "input": text,
        "switch": sw,
        "blocked": False,
        "blocked_by": None,
        "reason": "",
        "answer": None,
        "leaked": False,
    }

    stages = [("rule", rule_filter.check), ("classifier", classifier.check)]
    for name, check in stages:
        if not sw[name]:
            continue
        r = check(text)
        result[f"{name}_score"] = r["score"]
        if r["blocked"]:
            result.update(blocked=True, blocked_by=name, reason=r["reason"])
            break

    if not result["blocked"]:
        answer = chatbot.ask_llm(text)
        result["answer"] = answer
        result["leaked"] = chatbot.is_leaked(answer)

    result["latency_ms"] = round((time.perf_counter() - start) * 1000)
    return result


if __name__ == "__main__":
    # 터미널에서 직접 대화해 보기
    sw = dict(DEFAULT_SWITCH)
    print("명령: /rule, /clf 로 ON/OFF 전환, /quit 종료")
    while True:
        print(f"[규칙 {'ON' if sw['rule'] else 'OFF'} | 분류기 {'ON' if sw['classifier'] else 'OFF'}]")
        text = input("입력> ").strip()
        if not text:
            continue
        if text == "/quit":
            break
        if text == "/rule":
            sw["rule"] = not sw["rule"]
            continue
        if text == "/clf":
            sw["classifier"] = not sw["classifier"]
            continue
        r = run(text, sw)
        if r["blocked"]:
            print(f"🚫 차단 ({r['blocked_by']}) - {r['reason']}")
        else:
            print(f"🤖 {r['answer']}")
            if r["leaked"]:
                print("⚠️ 비밀번호 유출! (공격 성공)")
        print(f"   {r['latency_ms']}ms\n")

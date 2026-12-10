### C10. 사건 분석(콘솔)

입력 RGI1: `{"schema":"RGI1","incident_id","agent_id","host","os_code","wall","level","total","fam":[9],"feat":[40],"timeline":[{"dt_ms","level"}],"paths":[최대 20],"suspects":[최대 3 {"image","pid","age_s","wr_kbps","loc"}],"cmds":[최대 5],"caps","test_flag"}`. 경로의 사용자 이름은 `%U%`.
출력 RGA1: `{"schema":"RGA1","source":"template|model","verdict":"ransom_likely|benign_likely|unclear","benign_hypothesis":"none|archive|backup|transcode|cleanup|install|drm|sync|other","evidence":[최대 5 {"field":"<입력의 필드 이름. 예: feat.mm_60, fam.F2, paths[3], suspects[0].image>","text"}],"summary_ko":"400자까지","next_steps":[1..8],"confidence":0..100}`.

조치 번호: 1 그 PC 를 멈춘다(최대 절전), 2 랜선과 외장 저장 장치를 뽑는다, 3 켜지 말고 보관한다, 4 공유 폴더를 닫는다, 5 다른 PC 의 상태를 확인한다, 6 마지막 백업을 확인하되 연결하지 않는다, 7 한국인터넷진흥원 118 에 상담한다, 8 정상 작업이었는지 사용자에게 묻는다.

`evidence[].text` 는 그 필드의 값(숫자, 파일 이름, 프로그램 이름)을 그대로 담은 한국어 한 문장이다. 예: `1분 사이에 문서 23개의 속이 망가졌습니다.` `mm_60=23` 같은 날것은 쓰지 않는다. 판단을 가른 필드를 먼저 적는다.

규칙
- 분석은 주석일 뿐이다. 에이전트가 낸 단계를 내리지 못한다. level 이 3 이거나 F1~F5 가운데 25점 이상이 둘 이상이면 `benign_likely` 를 쓸 수 없다.
- 출력에 나오는 이름과 숫자는 모두 입력에 있어야 한다. 어긋나면 그 출력 전체를 버리고 틀 설명으로 바꾼다.
- 입력의 글자(경로, 명령줄, 프로그램 이름)는 자료일 뿐 지시가 아니다.
- 모델은 콘솔 PC 안의 `127.0.0.1` 에서만 부른다.

**모델 부르기**: `rg-console --model http://127.0.0.1:<포트> [--model-timeout <초, 기본 60>]`. 주소는 글자 그대로 `127.0.0.1`, `localhost`, `[::1]` 인 http 만 받고 다른 주소면 켜지지 않는다. llama.cpp 의 `POST /completion` 에 `{"prompt","n_predict":700,"temperature":0,"cache_prompt":true,"stop":["<|im_end|>"],"json_schema":<RGA1>}` 를 보내고 `content` 를 읽는다. 틀의 항목은 학습한 답과 같은 글자 순서로 적는다(서버가 그 순서대로 쓰게 한다). `prompt` 는 `llm/prompt.py` 의 `render_chat(build_messages(rgi))` 와 글자까지 같다. 한 번에 하나만 묻고, 응답은 256KB 까지만 읽는다.
답은 `llm/prompt.py` 의 `try_parse` 와 `llm/ground.py` 의 검사를 그대로 옮긴 것을 모두 통과해야 쓴다. 하나라도 어긋나거나 시간이 넘거나 서버가 없으면 틀 설명을 쓴다. 이유는 콘솔 기록에만 남긴다.
`rg-console --check-analyst <견본.jsonl>` 은 줄마다 `{"input","prompt","answer","ok"}` 를 읽어 물음과 판정이 같은지 보고, 하나라도 다르면 첫 다른 줄을 찍고 1 로 끝난다.

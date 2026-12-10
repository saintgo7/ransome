### C11. 기록 합성기와 기기 모델 학습 자료

디스크를 건드리지 않고 사건 기록(`.rgl`, C1)을 바로 만든다. 모의기와 같은 행위 묘사를 쓰고, 에이전트가 실제로 내는 시각(모으기 300ms, 1초 상한, 표본 한도 초당 32개·1MB, DELETE 는 바로)을 흉내 낸다.

`python3 -m sim.synth --out <폴더> --spec <묘사.json> [--spec …] --runs <묘사마다 실행 수> --seed N`
- `<폴더>/<실행 번호>.rgl` 과 `<폴더>/runs.jsonl`(줄마다 `{"run":"<이름>","family":"<묘사 이름>","label":1|0,"destroy_ms":[…],"dur_ms":N}`). `destroy_ms` 는 원래 내용이 처음 못 쓰게 된 시각(기록의 t_ms 기준, 파일마다 한 번). 정상 작업은 빈 목록.
- 같은 seed 는 같은 바이트.

**묘사 JSON**: `{"family","label","files":[최소,최대],"dirs":[…],"rate":[…],"ext_mix":{"docx":3,…},"actors":[{…}],"background":{…}}`. `actors` 의 한 항목: `{"kind":"encrypt|archive|backup|copy|delete|edit|transcode|drm|rename|install|sync|note|decoy|command|llm","start_ms":[…],"params":{…}}`.
- `encrypt` 의 params: `mode`(`overwrite|head|stripe|copy_delete`), `keep_head`(바이트. 머리를 남기는 간헐 방식), `order`(`walk|random|small_first|selected`), `rename`(`none|before|after`, 확장자 고정 또는 무작위), `threads`, `pause_ms`, `skip_decoys`(0..1 확률), `note`(`none|first|last|each_dir`).
- 배경: 사용자가 문서를 여닫고 저장하는 일, 브라우저와 업데이트의 쓰기. 공격과 정상 작업이 겹칠 수 있다.
- 내용 값(`ent_head`, `ent_max`, `MAGIC_*`, `TAIL_BAD`)은 파일 형식과 변환에 맞게 정한다: 이미 압축된 형식은 변환 전에도 엔트로피가 높고, 글자 파일은 4~5비트, 압축 형식의 가운데만 바꾸면 매직·꼬리·엔트로피가 모두 그대로다.

**학습 표**: `rgfeat`(harness)가 `.rgl` 에서 250ms 마다 특징 40개를 낸다. 특징을 파이썬으로 다시 계산하지 않는다.
**분할**: 실행 단위, 묘사(family) 단위로 나눈다. 같은 실행의 창이 학습과 평가에 나뉘어 들어가면 안 된다.
**모델**: RGT1(C3). 크기 50KB 이하. 파이썬 평가와 C 평가가 비트 단위로 같아야 한다.
**측정값**: 실행마다 첫 2단계까지 망가진 파일 수(손실)와 시각, 정상 실행의 최고 단계. 정상 작업의 오탐은 "정상 실행 N개 중 n개"로만 쓴다.

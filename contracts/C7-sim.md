### C7. 모의기와 정상 작업 재현기

`python3 -m sim.ransim` 과 `python3 -m sim.benign`. 표준 라이브러리만 쓴다. 리눅스와 윈도의 Python 3.8 이상에서 같은 뜻으로 돈다.

**안전 규칙** (하나라도 어긋나면 아무것도 바꾸지 않고 0 이 아닌 값으로 끝난다)
1. `init <폴더>` 는 없거나 빈 폴더만 받는다. 드라이브 뿌리에서 3단계 이상 깊어야 하고, 사용자 홈 자체·홈의 문서/바탕화면/다운로드/사진 폴더·시스템 폴더이면 거부한다.
2. `init` 이 무작위 32바이트 표식을 담은 `.rg-sandbox` 와 목록 `.rg-manifest.json`(파일마다 상대 경로, 크기, SHA-256, 고정 열쇠)을 만든다.
3. `run` 은 표식과 목록이 있고 서로 맞을 때만 돈다. 목록에 있고 지금 내용의 SHA-256 이 목록과 같은 일반 파일만 바꾼다. 심볼릭 링크·접합점·하드 링크(링크 수 2 이상)는 건드리지 않고, 경로를 열기 직전에 실제 경로가 모래상자 안인지 다시 확인한다.
4. 변환은 목록에 적힌 공개 열쇠로 만든 SHA-256 계수기 흐름과의 XOR 이다. 열쇠가 늘 목록에 있으므로 `restore` 가 언제나 원래대로 돌린다. 중간에 죽어도 `.rg-journal.jsonl`(바꾸기 전에 먼저 적고 fsync)로 되돌린다. 파일 내용은 (seed, 상대 경로)에서 다시 만들 수 있어야 하고, 되돌린 뒤에도 SHA-256 이 안 맞는 파일(쓰는 도중 죽은 파일)은 다시 만들어 채운다. 저널에 없는데 내용이 달라진 파일은 사람이 고친 것이므로 덮어쓰지 않고 실패로 알린다.
5. 네트워크, 하위 프로세스, 레지스트리, 권한 변경, 지속성 코드가 없다.
6. 협박문 자리에는 `[모의 시험 파일]` 로 시작하는 시험 글을 놓는다. 실제 연락처·주소는 없다.
7. 새로 만드는 모든 경로(바꾼 이름, 복사본, 시험 글, zip, 풀린 파일)는 만들기 직전에 실제 경로가 모래상자 안인지 확인하고, 이미 있으면 만들지 않는다(`O_EXCL`. 이름 바꾸기는 대상이 없을 때만).
8. 지우거나 바꾸는 대상은 목록에 있는 파일과 저널에 `created` 로 적힌 파일뿐이다. 폴더는 비었을 때만 지운다.
9. `init` 은 표식 값, 폴더의 실제 경로, 장치·아이노드 번호를 모래상자 밖 등록부(`RG_SIM_REGISTRY`, 없으면 사용자 캐시 폴더의 `rg-sim/registry.json`)에 적고, `run`·`restore`·`benign` 은 등록부와 맞을 때만 돈다. 표식과 목록을 남의 폴더에 만들어 넣어도 통과하지 못한다.

**명령**
- `init <폴더> [--files 200] [--dirs 8] [--seed N] [--age-days 30]` 문서 모양 파일(올바른 머리를 가진 docx xlsx hwp pdf jpg png txt csv)을 만든다. 수정 시각을 과거로 둔다. `--decoys` 는 폴더마다 C6 의 미끼와 같은 이름·내용의 파일 둘을 만들어 목록에 넣는다.
- `run <폴더> --profile <이름|파일.json> [--rate 20] [--limit N] [--truth <파일>] [--seed N]`
- `restore <폴더>` 원래 이름과 내용으로 되돌리고, 목록 전체의 SHA-256 이 맞으면 `RESTORED <n>` 을 내고 0 으로 끝난다.
- `verify <폴더>` 지금 상태를 목록과 견준다(모두 같으면 0).
- `profiles` 내장 프로파일 이름을 줄마다 낸다.

**프로파일 JSON**: `{"name","mode","bytes","stride","order","rename","note","threads","skip_hidden"}`
- `mode`: `overwrite`(제자리 전체), `head`(앞 `bytes`), `stripe`(`stride` 마다 `bytes`), `copy_delete`(새 파일에 쓰고 원본 삭제). 바꿔치기도 되돌릴 수 있어야 한다.
- `order`: `walk` | `random` | `small_first`. `rename`: `none` | `after` | `before` 와 덧붙일 확장자 `ext`. `note`: `none` | `first` | `last` | `each_dir`.
- 내장: `full_rename`(overwrite+after `.locked`+each_dir), `head_only`(head 4096, 이름 유지), `copy_delete`(copy_delete `.enc`+last).

**정답 줄** `--truth`(JSONL, 줄마다 바로 내보냄): `{"wall":<유닉스 ms>,"path_hash":<u32>,"op":"destroy|rename|delete|create|note","rel":"<상대 경로>"}`. `destroy` 는 원래 내용이 처음으로 못 쓰게 된 순간 파일마다 한 번. `path_hash` 는 C1 의 규칙(상대 경로, UTF-8).

**정상 작업** `python3 -m sim.benign <폴더> --task <이름> [--truth]`: 같은 안전 규칙. `zip_make`(문서들을 zip 하나로), `unzip`(그 zip 을 새 폴더로), `copy_tree`(새 폴더로 복사), `bulk_delete`(복사본 폴더를 지움), `edit_docs`(문서 20개를 올바른 형식으로 다시 저장: 임시 파일에 쓰고 바꿔치기). `restore` 로 원래 상태가 된다.

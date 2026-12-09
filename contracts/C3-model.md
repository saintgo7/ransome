### C3. 모델 표 RGT1
`rg_tree` 명세 그대로: 머리 20바이트(`"RGT1"`, u16 버전 1, u16 nfeat, u16 ntrees, u16 0, u32 nnodes, i32 bias_q16) → 뿌리 번호 u16 × ntrees(홀수면 0 채움) → 노드 12바이트(u16 특징 또는 0xFFFF 잎, u16 왼쪽, u16 오른쪽, u16 0, i32 값) → CRC-32. `feat[특징] <= 값` 이면 왼쪽. 자식 번호는 부모보다 크다.
이 제품의 제한: nfeat = 40, ntrees ≤ 64, 깊이 ≤ 5. 출력 = 로짓 Q16(= bias + 잎 합). 파일 이름 `model.rgt`, 꾸러미 서명 대상.

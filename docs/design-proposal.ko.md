# PureVoting 2.0 설계안

> 기준일 2026-12-08 · 기준 커밋 `038e33a`(main, 코드는 `66d37f8`과 같고 문서만 다름) · 계약 `contracts/` v1.2.6 · 범위 결정 D-31 반영(2026-11-27) · 결함 시험 본 실행 반영(2026-11-29, 커밋 `51c43eb`) · 확정 거부 시험 반영(2026-12-01) · 반복 실행(seed 2–3) 반영(2026-12-01, 커밋 `038e33a`)
>
> 이 문서는 그동안의 작업을 따라오지 않은 분이 프로젝트 전체를 한 번에 파악할 수 있도록 쓴 요약입니다.
> 세부 규칙의 기준은 `contracts/`(인터페이스), `docs/decisions.md`(결정 D-01–D-31), `docs/threat-model.md`(위협 모델)이며,
> 이 문서와 다르면 그쪽이 맞습니다. "구현됨"이라고 쓴 항목은 2026-11-24에 코드에서 확인한 것이고(7.3절의 결함 시험은 2026-11-29와 12-01, 7.4절의 확정 거부 시험은 2026-12-01 실행),
> 확인하지 못한 것은 **(미확인)** 으로 표시했습니다. 실행 방법은 `docs/deployment.ko.md`에 있습니다.

## 목차

1. 목적과 범위
2. 전체 구성
3. 핵심 흐름
4. 보안과 표의 비밀
5. 주요 설계 결정 요약
6. 구현 현황
7. 시험과 검증 결과
8. 기능별 코드 위치

---

## 1. 목적과 범위

### 1.1 풀려는 문제

출발점은 NS LAB의 기존 PureVoting입니다. 기존 PureVoting은 인터넷을 끊은 공간의 로컬 Wi-Fi에서만 투표하고 관리자가 QR을 하나씩 스캔하는 방식이라, 외부 공격 경로가 없는 대신 같은 공간에 있는 사람만 투표할 수 있습니다. 이번 프로젝트는 이를 네트워크(원격) 투표로 넓히되, 격리로 얻던 신뢰를 다른 방법으로 확보하는 것이 목표입니다.

그런데 기존 온라인 투표는 서버를 운영하는 한 기관을 전부 믿어야 합니다. 운영자가 명단을 고치거나 표를 바꾸거나 집계를 다르게 발표해도
밖에서는 알 방법이 없고, 운영자는 개표 전에도 표를 열어 볼 수 있습니다.

PureVoting 2.0은 **일회용 링크로 투표하는 온라인 투표 시스템**에 다음 세 가지를 더합니다.

| 장치 | 하는 일 |
|---|---|
| 다기관 감사 원장 | 선거의 모든 중요한 기록(상태 변경, 명단·토큰 집합의 해시, 투표 이벤트 묶음의 머클 루트, 체크포인트, 개표 결과)을 세 기관이 노드를 하나씩 운영하는 사설 블록체인에 남깁니다. 표 자체는 체인에 올리지 않습니다. |
| 규칙 우선 감사 | 규칙 엔진이 체크포인트마다 서버 데이터와 원장 증거를 대조해 R1–R5를 판정하고, 결과(finding)를 서명해 원장에 등록합니다. 판정은 규칙이 하고, 보고서 생성기는 근거를 정리해 설명만 합니다. |
| 세 기관 공동 복호화 | 표를 세 기관 키의 합으로 암호화합니다. 통째의 개인키는 어디에도 없고, 마감 뒤 세 기관이 각자 조각을 내야 **후보별 합계만** 열립니다(D-30). |

블록체인은 표를 처리하거나 집계하는 곳이 아니라, **기록을 나중에 몰래 고칠 수 없게 증거를 남기고 상태 전이·확정 조건을 검사하는 곳**입니다.

### 1.2 범위

| 구분 | 내용 |
|---|---|
| 구현 범위(D-01) | 단일 선택(1인 1표, 후보 1명) 방식의 정상 경로 하나와 결함 주입 시나리오 |
| 필수 시험 | T01(정상), T02(링크 재사용), T04(기간 밖 투표), T05(승인 없는 명단 변경), T08(DB 표 변조), T15(집계 조작) |
| 필수 기능 | 정상 투표, 규칙 R1–R5 |
| 범위에서 제외(D-31) | 기관 서명을 거치는 명단 정정(`ROSTER_AMEND`)·선거 무효(`ELECTION_VOID`), finding 서명 검토와 그에 따른 확정 정족수 |
| 만들지 않음(D-28) | 투표 기간 변경, 승인을 거치는 조기 마감, 링크 재발급, 기관의 체인 직접 제출 경로, 선택 시험(T03·T06·T07·T09–T14·T16) |
| 범위 밖 | 복수 선택·순위 투표, 블라인드 서명, 클라우드 호스팅, 다른 PC에서의 재현 시험(T14) |
| 비용 | 0원. 유료 API·유료 호스팅을 쓰지 않습니다(D-15, D-29). |

### 1.3 MVP의 한계(먼저 밝혀 둘 것)

- **시연은 한 사람이 한 PC에서 세 기관의 노드·키·서비스를 모두 운영합니다.** 독립된 다기관 운영이라고 주장하지 않습니다(D-21, D-03).
- 선관위가 Core와 DB를 운영합니다. 표의 내용은 D-30으로 가렸지만, 누가 투표했는지와 링크–투표권의 연결 가능성은 남습니다(4절).
- 강요·매수 방지(영수증 없는 투표), 대리 투표 방지, 종단간 검증은 제공하지 않습니다.
- Core 내부자가 기권자 몫의 표를 원장 기록까지 맞춰 끼워 넣는 것은 탐지하지 못합니다(위협 모델 E4).
- FAIL이 난 선거는 확정되지 않은 채 남습니다(D-31). FAIL을 풀거나 선거를 무효로 할 방법이 이번 버전에는 없습니다.

---

## 2. 전체 구성

### 2.1 구성도

![PureVoting 2.0 시스템 구조: 신뢰 영역, 구성 요소, 9단계 데이터 흐름](images/architecture.ko.png)

점선 상자는 기관(신뢰 영역)이고, 회색은 운영자(선관위), 파란색은 독립 기관입니다. 실선 화살표는 쓰기·기록, 점선 화살표는 독립 읽기입니다. 번호는 선거 한 번의 순서입니다: ① 명단 등록 → ② 명단 확정과 명단 해시 기록 → ③ 1회용 링크 발송 → ④ 링크 사용과 암호화된 표 제출 → ⑤ 표 이벤트 배치와 머클 루트 기록 → ⑥ 체크포인트 스냅샷 해시 기록 → ⑦ 규칙 엔진 R1–R5 검사 → ⑧ 세 기관 복호화 조각 제출 → ⑨ 확정 관문.

그림은 발표용으로 줄인 것이며, 코드 기준으로 보면 다음이 생략되거나 단순화돼 있습니다.

- **공개 입구:** 투표자와 직원 브라우저는 모두 nginx 웹 서비스(`web/nginx.conf`) 한 곳으로 들어오며, 기관 브라우저는 여기서 원장 게이트웨이의 `/ledger/v1/events`·`/ledger/v1/nodes`를 읽기 전용 키로 읽어 복호화 전에 개표 대상을 원장과 대조합니다.
- **링크 발송기:** 별도 서비스가 아니라 Core 안의 모듈(`core/app/mailer.py`)입니다. CSV는 항상 만들어지고, 메일은 SMTP 설정이 있을 때만 나갑니다.
- **두 스키마:** 실제 이름은 `credential`(자격 영역)과 `ballot`(투표함)입니다. 투표함에 들어가는 것은 투표권 해시 `H(credential)`과 암호화된 표입니다.
- **Core의 직접 읽기:** Core도 고정 노드(참관 기관 노드 1순위)를 직접 읽어 선거 생성 인자를 대조합니다(`core/app/creation_check.py`). Core는 게이트웨이 조회 API로 outbox와 원장 기록도 대조합니다(`core/app/ledger_compare.py`).
- **finding 경로:** 규칙 엔진은 서명한 finding을 게이트웨이를 거쳐 계약에 기록한 뒤, 같은 본문을 Core에 저장합니다(`POST /internal/v1/findings`). Core는 체인 기록의 해시와 같을 때만 저장합니다. 규칙 엔진의 독립성은 Core view가 아니라 고정 노드를 직접 읽는 데서 나옵니다.
- **계약:** 그림의 상태 기계·체크포인트·finding 기록 외에 기관 레지스트리, 투표 이벤트 앵커, 확정 조건 검사도 계약에 있습니다(8.4절).
- **생략된 단계:** 선거 생성(①의 앞), ③ 단계의 토큰 집합 루트 기록, ⑦과 ⑧ 사이의 마감(`CLOSE_FINAL` 체크포인트)이 그림에 없습니다(3절).
- **⑨ 확정 관문:** FAIL만이 아니라 해결 안 된 INCONCLUSIVE, `TALLY` 체크포인트의 R1–R5 finding 누락, 결과 해시 불일치도 거부하며, Core와 계약이 두 번 검사합니다(3.7절).

스마트 계약 `PureVotingLedger`는 세 검증 노드가 이루는 체인 위에 하나 배포됩니다.

### 2.2 구성 요소

| 구성 요소 | 위치 | 하는 일 | 운영 기관(시연) |
|---|---|---|---|
| 투표자 웹 | `web/src/voter/` | 링크의 토큰 읽기, **브라우저에서 투표권 생성**, 표 암호화·제출, 영수증 확인 | 선관위가 제공 |
| 관리자·기관 웹 | `web/src/admin/` | 선거 생성, 명단, 링크 발급, 현황(상태·finding·경보), 개표·확정, **기관별 복호화 화면**, 노드 상태 | 선관위가 제공, 각 기관 계정으로 로그인 |
| 공개 입구 | `web/nginx.conf` | 유일한 외부 입구. 웹 + Core `/v1/` + 게이트웨이 읽기 경로 2개만 통과, 요청 수 제한, 요청 로그 없음 | 선관위 |
| Core API | `core/app/` | 선거 상태 머신, 명단·토큰, redeem·투표 접수, outbox, 체크포인트, view, 암호문 합산·개표, finding 본문 보관 | 선관위 |
| DB | `core/db/` | PostgreSQL 1개, 스키마 2개(`credential`, `ballot`)를 서로 다른 권한으로 소유(D-06) | 선관위 |
| 원장 게이트웨이 | `ledger/gateway/` | 원장 이벤트 검증·기록, 투표 이벤트 배치의 머클 앵커, 거부 기록, finding 기록 중계, 조회 API | 중립 기관(D-26) |
| 사설 체인 | `docker-compose.integration.yml` | PureChain(`purechain-geth` `1.13.15-purechain-1.0.1`, go-ethereum 기반 EVM) 검증 노드 3개, **Clique** 합의, 블록 주기 1초, chain id 기본 424242 | 기관마다 1개(D-03) |
| 스마트 계약 | `ledger/contracts/PureVotingLedger.sol` | 기관 레지스트리, 선거 상태 전이, 체크포인트별 상태, 앵커, 개표·확정 조건, finding 기록 | 체인 |
| 규칙 엔진 | `rules/purevoting_rules/` | 체크포인트마다 R1–R5 판정, finding 서명·등록, 고정 노드 직접 조회 | 참관 기관(D-25) |
| 템플릿 감사 보고서 생성기 | `rules/`, compose `audit-agent` (PR #15, 11-30 병합) | FAIL/INCONCLUSIVE finding의 근거를 읽기 전용으로 모아 보고서 파일 작성(AI 아님, `model.provider = "none"`) | 참관 기관 |

> 참고: 체인은 Hyperledger Besu가 아닙니다. D-02에서 Besu(QBFT)는 선택지 A였고, 확정된 것은 선택지 C인 기존 PureChain(go-ethereum 계열, Clique)입니다.

### 2.3 세 기관의 역할

| 기관 | 운영하는 것 | 권한 |
|---|---|---|
| 선관위 `org_commission` | Core, DB, 웹, 검증 노드 1개 | 운영 기관(`operator_org`). 선거 생성·명단·링크 발급·개표·확정, 복호화 조각 제출 |
| 참관 기관 `org_observer` | 규칙 엔진, 보고서 생성기, 검증 노드 1개(Core와 규칙 엔진이 직접 읽는 **고정 노드** 1순위) | 복호화 조각 제출 |
| 중립 기관 `org_neutral` | 원장 게이트웨이, 검증 노드 1개 | 복호화 조각 제출, 노드 상태 확인 |

- 기관 서명키, 운영 기관, 게이트웨이 계정, 규칙 엔진 서명키는 **체인의 레지스트리**에 각 기관 노드 계정이 직접 등록하고 모든 기관이 확인해야 유효합니다(D-21). 선관위가 다른 기관의 키를 정할 수 없습니다.
- 관리 행위 승인과 finding 서명 검토는 이번 버전 범위에서 제외했습니다(D-31).
- 권한이 한 기관에 몰리지 않도록 나눴습니다. 규칙 엔진은 자기가 감사하는 게이트웨이의 운영 기관이 아니고, Core와 규칙 엔진은 게이트웨이가 알려 주는 값이 아니라 다른 기관의 노드를 직접 읽습니다.

### 2.4 데이터가 저장되는 곳

| 위치 | 저장되는 것 | 저장되지 않는 것 |
|---|---|---|
| Core DB | 명단(개인정보), 토큰 해시, 투표권 해시, 암호화된 표, 영수증 해시, 체크포인트, finding 본문 | 토큰·투표권 원문, 토큰과 투표권을 잇는 키, 복호화 비밀값 |
| 원장 게이트웨이 | 원장 이벤트 본문(해시, 시간 구간, 개수, 가명 `voter_key`, 개표 결과) | 이름, 암호화된 표 |
| 체인 | 선거 상태, 해시와 머클 루트, 체크포인트별 상태, finding 기록(서명 포함), 레지스트리 | 표, 개별 투표 이벤트 |
| 각 기관 | 자기 복호화 열쇠 파일, 자기 서명키 | — |

해시는 RFC 8785 정규화 뒤 SHA-256이고(`contracts/hashing.md`), 모든 모듈이 같은 벡터(`tests/vectors/`)를 재현해야 합니다.

---

## 3. 핵심 흐름

### 3.1 선거 상태

```
DRAFT ─명단 고정→ ROSTER_FROZEN ─시작 시각→ OPEN ─종료 시각 / 전원 투표→ CLOSED ─개표→ TALLIED ─확정→ FINALIZED
```

- 무효 처리(`ELECTION_VOID` → `VOIDED`)는 이번 버전 범위에서 제외했습니다(D-31). 진행할 수 없게 된 선거는 그 상태로 남습니다.
- **엄격 전이**(명단 고정, 마감)는 Core가 즉시 적용하고, 원장이 거부해도 되돌리지 않고 경보를 냅니다.
- **허용 전이**(개시, 확정)는 원장이 수락(ACCEPTED)한 뒤에만 적용합니다(D-12).

### 3.2 선거 생성 · 명단 · 링크 발급

1. 선관위 관리자가 웹에서 선거를 만듭니다. Core가 `ELECTION_CREATED`를 보내고 게이트웨이가 계약에 기록합니다.
   선거 공개키는 등록된 세 기관 공개키의 합이며, 그 해시(`public_key_hash`)가 체인에 고정됩니다.
2. **생성 인자 대조**: Core가 고정 노드를 직접 읽어 계약에 들어간 참여 기관·임계값·기간 등이 자기가 보낸 값과 같은지 확인합니다. 통과해야 다음 단계로 갑니다(D-26).
3. 명단을 올리고 고정합니다(`ROSTER_FROZEN`, 명단 해시 기록).
4. 링크를 발급합니다. 토큰 원문은 한 번 내려받는 CSV(와 설정돼 있으면 메일, D-16)로만 나가고 서버에는 해시만 남습니다.
   링크 형식은 `<VOTER_WEB_URL>/vote/<election_id>#t=<token>`으로, 토큰은 URL fragment라서 서버 요청에 실리지 않습니다.

### 3.3 링크 사용(redeem)과 투표

```
투표자 브라우저: 투표권(credential) = 난수 생성 → 브라우저에 보관
  ── redeem(token, H(credential)) ──→ Core: 토큰 USED 처리 + 투표권 해시 등록 (한 트랜잭션, 서로 다른 스키마)
투표자 브라우저: 후보마다 0/1 ElGamal 암호문 + 유효성 증명 생성
  ── ballot(credential, 암호화된 표) ──→ Core: 증명 검사 → 저장 → 영수증(RECEIVED)
```

- 서버는 투표권 원문을 저장하지 않고, 토큰과 투표권을 잇는 열(column)도 없습니다(D-07).
- 표는 후보별 0 또는 1의 암호문이며, "각 값이 0 또는 1"과 "합이 1"이라는 증명이 붙습니다. 증명은 선거와 `H(credential)`에 묶여 있어 다른 투표권으로 복사한 표는 거부됩니다(`contracts/ballot-elgamal.md`).
- 사용된 링크는 어떤 경우에도 다시 쓸 수 없습니다(D-09). 두 번째 시도는 409로 거부되고 `rejected_attempts`에 남습니다.

### 3.4 outbox · 앵커 · 체크포인트

- Core는 DB 변경과 outbox 기록을 한 트랜잭션으로 처리하고, 워커가 같은 `event_id`로 게이트웨이에 재시도합니다.
- **투표 쪽 이벤트**(`TOKEN_USED`, `BALLOT_RECEIVED`)는 시각을 시간 구간으로 내림하고, 무작위 ID를 쓰고, 구간이 끝난 뒤 순서를 섞어 보냅니다(D-10).
  게이트웨이는 60초 또는 50건 단위 묶음의 **머클 루트만** 체인에 기록(앵커)합니다(D-04). 영수증은 앵커되면 `ANCHORED`가 됩니다.
- 개별 투표 이벤트의 기간·중복 검사는 게이트웨이 소프트웨어가 하고, 계약은 묶음의 시간 범위와 시스템 이벤트를 검사합니다(D-22).
- **체크포인트**는 감사의 기준점입니다. 시간 구간의 정수배 주기, 상태 변경 시, 마감 직후(`CLOSE_FINAL`), 개표 시(`TALLY`)에
  6개 테이블(`roster`, `token_status`, `credential_issuance`, `ballot_receipts`, `admin_actions`, `rejected_attempts`)의 스냅샷 해시와 개수를 원장에 남깁니다(D-14).
  view는 항상 "체크포인트 k 기준"으로 읽고, 같은 k는 언제 읽어도 같은 결과여야 합니다.
- 체인 정보는 블록 위에 D개(기본 2) 이상 쌓인 뒤에만 인정합니다(D-27).

### 3.5 규칙 엔진 R1–R5

체크포인트가 원장에 반영되고 그때까지의 이벤트가 앵커되면 규칙 엔진이 다섯 규칙을 실행하고, 결과를 서명해 게이트웨이를 거쳐 계약에 기록한 뒤 본문을 Core에 저장합니다.
Core는 finding을 숨기거나 바꿀 수 없습니다(본문 해시가 체인 기록과 같아야 저장됨, D-24).

| 규칙 | 검사 내용 | 대표 시험 |
|---|---|---|
| R1 중복·상태 | 같은 토큰·투표권의 중복 수락, 모르는 토큰, 폐기 후 사용 | T02 |
| R2 시간 | 실효 투표 기간 밖에서 수락된 이벤트, 원장이 거부한 기간 밖 이벤트 | T04 |
| R3 개수 | 명단·토큰·투표권·표 개수 관계, view와 원장의 개수 일치, 개표 수 | T04, T15 |
| R4 관리 행위 | 승인 없는 변경, 서명 위조, 중복 실행, 승인 대상과 실행 결과 불일치, 전원 투표 마감 조건 | T05 |
| R5 무결성 | 지난 체크포인트 스냅샷 재계산, 행 단위 원장 대조, 앵커 루트, 계약 상태 대조, 개표의 증명·합계·복호화 조각 검증 | T05, T08, T15 |

- 결과는 PASS / FAIL / INCONCLUSIVE입니다. 원장 지연이나 노드 불통이면 finding 대신 경보(`AUDIT_DELAYED` 등)를 남기거나 INCONCLUSIVE를 내고, 같은 규칙의 이후 PASS가 이를 대체합니다. FAIL은 대체되지 않습니다.
- 규칙 엔진은 DB에 접근하지 않습니다. 개인정보가 없는 Core view와 게이트웨이 조회 API, 고정 노드만 읽습니다(D-13).

### 3.6 마감 → 세 기관의 브라우저 복호화(D-30)

1. 종료 시각이 되면(또는 모든 유권자가 투표해 관리자가 마감하면, 결정 v1.5) Core가 접수를 멈추고 `CLOSE_FINAL` 체크포인트를 커밋합니다.
2. Core가 원장에서 수락된 유효한 표를 **암호문인 채로** 후보별로 더합니다.
3. 각 기관 직원이 자기 계정으로 웹에 로그인해 "우리 기관 복호화" 카드에서 열쇠 파일을 고릅니다. 브라우저 안에서 다음이 실행됩니다(`web/src/crypto/trusteeCheck.ts`).
   - 열쇠 파일은 브라우저에서만 읽고 **서버로 올리지 않습니다.** 파일 안의 공개 기록이 선거의 기관 열쇠 목록에 있는지 확인합니다(다른 기관의 파일은 화면에서 거부).
   - Core의 개표 대상 목록(`tally-input`)을 **원장 게이트웨이에 수락된 `BALLOT_RECEIVED` 집합과 대조**합니다(공개 입구의 `/ledger/v1/events`, 읽기 전용 키).
   - 모든 표의 증명을 다시 검사하고 합계를 직접 다시 계산합니다.
   - 전부 맞을 때만 증명이 붙은 복호화 조각을 보냅니다. 한 선거에 합계 하나에만 조각을 냅니다.
4. 같은 검사를 하는 명령줄 도구(`python -m app.scripts.trustee decrypt`)도 있습니다. 시연 보조 스크립트 `tools/trustees.sh`가 이를 세 기관 몫으로 묶어 실행합니다.

### 3.7 개표와 결과 확정

1. 세 조각이 모이면 선관위 관리자가 개표를 실행합니다. Core가 조각을 합쳐 후보별 득표수를 구하고 `TALLY_PUBLISHED`(`result_hash`, `ballot_set_root`, `final_checkpoint`)를 보냅니다.
   계약은 `final_checkpoint`가 `CLOSE_FINAL` 체크포인트와 같지 않으면 거부합니다(`InvalidFinalCheckpoint`).
2. `TALLY` 체크포인트가 커밋되고 규칙 엔진이 그 체크포인트에서 R1–R5를 실행합니다. R5는 공개된 조각과 증명으로 결과를 다시 계산해 맞춰 봅니다.
3. 관리자가 확정을 요청하면 Core가 먼저 finding 조건(`TALLY` 체크포인트, 그 체크포인트의 R1–R5 기록, 해결 안 된 FAIL/INCONCLUSIVE)을 검사해 어긋나면 409(주로 `FINDINGS_UNREVIEWED`)로 거부하고 원장에 보내지 않습니다(`core/app/tally.py`). 통과해 원장에 보내면 계약이 다시 직접 확인합니다: `TALLY` 체크포인트의 R1–R5 finding이 모두 기록돼 있고, 선거 전체에 대체되지 않은 FAIL/INCONCLUSIVE가 없고, 결과 해시가 개표 때와 같아야 합니다. 통과하면 `FINALIZED`입니다.
4. INCONCLUSIVE는 같은 규칙의 이후 PASS로 대체되면 풀립니다. FAIL은 풀 방법이 없어 그 선거는 `TALLIED`로 남습니다. 기관 서명 검토와 무효 처리는 범위에서 제외했습니다(D-31).

---

## 4. 보안과 표의 비밀

전체 목록은 `docs/threat-model.md`에 있습니다. 여기서는 중요한 것만 정리합니다.

### 4.1 무엇으로 무엇을 막는가

| 위협 | 대응 | 남는 한계 |
|---|---|---|
| 선관위가 개표 전에 표를 열어 봄(S3) | D-30: 통째의 개인키가 없고, 세 기관이 조각을 내야 합계만 열림. Core의 `private_key` 칸은 비어 있음 | 열쇠를 가진 사람이 서로 달라야 효과가 있음. 시연은 한 사람이 세 열쇠를 모두 보관 |
| 시각으로 투표자와 표를 연결(S1) | 시간 구간, 무작위 ID, 순서 섞기, 배치 앵커, 입구에 요청 로그 없음 | 구간당 투표자가 적으면 연결될 수 있음. 구간 크기 기준은 v1.4부터 강제하지 않음 |
| 저장된 데이터로 연결(S2) | 스키마 분리, 잇는 키 없음, 브라우저 생성 투표권, 해시만 저장 | redeem이 한 트랜잭션이라 **DB 최고 관리자는 트랜잭션 메타데이터로 연결 가능**(공개한 한계) |
| 링크 재사용·이중 투표(E1–E3) | redeem 원자 처리, 재활성화 기능 자체가 없음, 게이트웨이 중복 거부, R1 | 링크 사용 뒤 투표권을 잃으면 기권 처리 |
| DB의 표·명단 사후 변조(I1·I2) | 체크포인트 스냅샷 해시, 행 단위 원장 대조, 암호문 해시 검사(R5), 명단 연쇄 검사(R4) | 아직 커밋되지 않은 열린 체크포인트 안의 변경은 탐지가 어려움 |
| 집계 조작(I6) | `ballot_set_root`, `final_checkpoint` = `CLOSE_FINAL`(계약), 조각·증명 재검증(R3/R5), 기관 브라우저의 원장 대조 | 선관위와 게이트웨이 운영 기관이 짜지 않는다는 전제 |
| 게이트웨이 운영자의 위조(I11·I12) | finding은 규칙 엔진 키로 서명되고 계약이 검증. 계약 주소·고정 노드는 배포 설정에 고정. Core가 원장 이벤트를 outbox와 대조 | 전달 지연·차단은 탐지만 함. Core 시스템 이벤트에는 Core 서명이 없음 |
| 공개 주소를 통한 공격(P1) | 입구는 nginx 하나, 내부 경로·API 문서 404, 경로 속임수 400, 사이트 전체 요청 수 제한 | Core 자체의 클라이언트별 제한은 미구현. 외부의 로그인 시도가 직원 로그인을 막을 수 있음(대응: Funnel 끄기) |
| 우발적 포크(I15) | 확정 깊이 D = 2 | 검증 노드 3개 중 2개를 가진 쪽은 체인을 다시 쓸 수 있음(사후 탐지만) |

### 4.2 솔직하게 밝히는 한계

- **선관위가 Core를 운영합니다.** 선관위는 명단(개인정보)과 DB를 갖고 있어 누가 투표했는지 알 수 있고(S5), DB 내부 정보로 링크와 투표권을 연결할 수 있습니다(S2). D-30이 가리는 것은 표의 **내용**이며, 그것도 세 열쇠가 실제로 다른 사람에게 있을 때만입니다.
- **기관 웹 복호화는 불러온 페이지를 믿어야 합니다.** 웹을 제공하는 쪽(시연에서는 선관위 PC)이 열쇠 파일을 빼돌리는 페이지를 줄 수 있습니다. 제대로 나누려면 기관마다 웹을 직접 제공·고정하거나 명령줄 도구를 써야 합니다.
- 웹의 "한 선거에 합계 하나" 기록은 그 브라우저의 localStorage에만 있습니다. 다른 브라우저나 시크릿 창이면 사라집니다.
- 증명(0/1, 합, 복호화 조각)은 직접 구현했고 **외부 감사를 받지 않았습니다.** 군 연산만 libsodium을 씁니다.
- CSV를 내려받은 관리자는 대리 투표를 할 수 있습니다(S4). 영수증 없는 투표가 아니므로 매수·강요를 막지 못합니다(S6).
- Core 내부자가 기권자의 토큰으로 표를 넣으면 개수가 모두 맞아 R1–R5가 잡지 못합니다(E4).
- 키 교체 절차가 없습니다(K1). 기관 한 곳이 복호화 조각을 내지 않으면 개표가 멈춥니다.
- FAIL이 난 선거는 확정되지 않은 채 남습니다(D-31). 무효 처리도 없으므로 그 선거는 `TALLIED`로 남습니다.

### 4.3 하지 않는 주장

운영자·DB 관리자에 대한 완전한 익명성 · 영수증 없는 투표나 강요 방지 · 대리 투표 방지 · Core 내부자의 표 끼워 넣기 탐지 · 종단간 검증 ·
독립된 다기관 운영 · "스마트 계약이 늦은 표를 하나하나 거부한다"(위협 모델 "Claims we must NOT make in the MVP").

---

## 5. 주요 설계 결정 요약

전체와 근거는 `docs/decisions.md`(영어, 기준)와 `docs/decisions.ko.md`에 있습니다.

| ID | 결정 | 한 줄 요약 |
|---|---|---|
| D-01 | 구현 범위 | 단일 선택 정상 경로 1개 + 결함 시나리오. 고급 암호는 설계만(이후 D-30으로 일부 구현) |
| D-02 | 블록체인 플랫폼 | 기존 PureChain 사설 네트워크(go-ethereum 계열 EVM, Solidity). 빈 블록도 계속 만드는 모드 |
| D-03 | 노드 | 검증 노드 3개, 기관마다 1개. 고정 노드는 참관 기관 우선, 선관위 예비 |
| D-04 | 원장 기록 단위 | 시스템 이벤트는 개별 기록, 투표 이벤트는 섞은 배치의 머클 루트만(60초 또는 50건) |
| D-06 | DB | PostgreSQL 1개에 스키마 2개, 권한 분리. 규칙 엔진·보고서 생성기는 DB 접근 없음 |
| D-07 | 익명 투표권 | 브라우저가 투표권을 만들고 서버에는 해시만 등록 |
| D-09 | 링크 분실 | 사용된 링크는 절대 재활성화하지 않음 |
| D-10 | 시각 정밀도 | 투표 쪽 기록은 시간 구간과 체크포인트 번호만. 웹은 구간 60초 고정(v1.4: 크기 기준 강제 안 함) |
| D-11 | 관리 행위 승인 | 명단 정정·무효 등은 요청 기관 외 2개 기관의 서명 필요(v1.5: 전원 투표 시 승인 없이 마감). v1.8: 범위 제외, D-31 |
| D-12 | Core–원장 일관성 | outbox + 순번. 엄격 전이는 즉시 적용, 허용 전이는 원장 수락 후 적용 |
| D-13 | 규칙 엔진 데이터 | 체크포인트 기준 view + 게이트웨이 조회 + 고정 노드 직접 읽기 |
| D-14 | 체크포인트 주기 | 시간 구간의 정수배 + 상태 변경 시 + 마감 직후 + 개표 시 |
| D-15 | AI | 비용 0만 허용. 로컬 무료 모델이 안 되면 AI 없는 템플릿 보고서 |
| D-16 | 링크 전달 | CSV 1회 내려받기 + 설정돼 있으면 메일 발송 |
| D-17 | 인증 | 직원은 JWT(admin/approver/auditor + 기관), 서비스마다 다른 키와 허용 작업표 |
| D-21 | 기관 키 등록 | 각 기관 노드 계정이 체인 레지스트리에 자기 키를 등록. 운영 기관도 전 기관 확인 |
| D-22 | 투표 위반 판정 | 개별 투표 이벤트는 게이트웨이가, 배치 범위와 시스템 이벤트는 계약이 검사 |
| D-24 | 확정 조건 | finding을 원장에 기록, 계약이 확정 시 확인. 서명 검토로 해결하는 부분은 v1.8에서 범위 제외(D-31) |
| D-25 | 규칙 엔진 운영 | 선관위도 게이트웨이 운영 기관도 아닌 기관(참관 기관) |
| D-26 | 게이트웨이 운영 | 중립 기관. 서명된 기록은 위조 불가, 생성 인자는 Core와 R5가 노드에서 대조 |
| D-27 | 확정 깊이 | 블록 위에 D = 2개 이상 쌓인 정보만 인정 |
| D-28 | 일정 압축 | 데모 11-19, M3 11-26, 전부 11-30까지. 선택 기능은 만들지 않음 |
| D-29 | 공개 접속 | 스택은 PC 한 대. nginx `web`이 유일한 입구, Tailscale Funnel로 필요할 때만 HTTPS 공개 |
| D-30 | 표의 비밀 | 세 기관 키의 합으로 암호화한 지수형 ElGamal 표, 후보별 합계만 조각으로 복호화. v1.7: 기관별 계정과 브라우저 복호화 |
| D-31 | 이번 버전의 범위 | 기관 서명을 거치는 명단 정정·무효와 finding 서명 검토(확정 정족수 포함)를 범위에서 제외. 선거 흐름에 필요하지 않음(팀장 결정) |

D-08(봉인 상자 암호화)과 D-23(선관위 단독 키 보관, 개표 뒤 공개)은 `BALLOT_SCHEME=SEALED_BOX_V1`로 되돌릴 때만 적용되는 이전 방식이며, 그 구현은 팀장 PC의 `sealedbox-baseline` 태그로 보관돼 있습니다(GitHub에는 올리지 않음). main 코드에도 이전 방식이 선택지로 남아 있으며 `core/app/config.py`의 기본값은 `SEALED_BOX_V1`입니다. compose 파일이 `BALLOT_SCHEME=ELGAMAL_ED25519_V1`을 넘기므로 시연과 시험은 모두 ElGamal로 실행했습니다.

---

## 6. 구현 현황

2026-11-24, main(`18ca1bf`)의 코드를 직접 확인한 결과입니다.

### 6.1 구현됨

| 영역 | 구현된 것 | 확인한 곳 |
|---|---|---|
| Core | 선거 생성·삭제, 명단 등록·조회·고정, 링크 발급(CSV·메일), redeem, 투표 접수(증명 검사), 영수증 조회, 전원 투표 마감(`:close`), 개표 입력·복호화 조각 접수, 개표, 확정, 직원 로그인, 감사용 view·경보·finding 조회 | `core/app/routes_public.py`, `routes_staff.py` |
| Core 내부 API | 선거·체크포인트 목록, view(`?checkpoint=k`), finding 본문 저장·조회, 감사 경보 | `core/app/routes_internal.py` |
| Core 기반 | outbox, 체크포인트·스냅샷, 생성 인자 대조, outbox–원장 대조, 메일 발송 | `outbox.py`, `lifecycle.py`, `creation_check.py`, `ledger_compare.py`, `mailer.py` |
| 웹(투표자) | 투표 화면(ElGamal 암호화), 영수증 확인 | `web/src/voter/`, `web/src/crypto/` |
| 웹(직원) | 로그인, 선거 만들기, 명단·링크 단계, 선거 목록·상세(FAIL 내용, 경보, 복호화 진행), 기관별 복호화 카드, 노드 3개 상태 카드 | `web/src/admin/` (`OrgPanels.tsx` 등) |
| 공개 입구 | `/v1/` 중계, `/ledger/v1/{events,nodes}` GET 중계, 내부 경로 차단, 요청 수 제한, CSP | `web/nginx.conf` |
| 스마트 계약 | 레지스트리(기관 서명키, 운영 기관, 규칙 엔진 서명키, 게이트웨이 계정 + 확인), `createElection`, `freezeRoster`, `setTokenSetRoot`, `openElection`, `closeElection`(예정 마감·전원 투표), `commitCheckpoint`, `commitAnchor`, `publishTally`, `finalizeElection`, finding 기록(`relayFindingRecord`, `submitFindingRecord`)과 PASS에 의한 대체 | `ledger/contracts/PureVotingLedger.sol` |
| 원장 게이트웨이 | 이벤트 접수·검증, finding 기록, 검증(`/v1/verify`), 거부·앵커·체인·기관·노드 조회 | `ledger/gateway/gw_server.py` |
| 규칙 엔진 | R1–R5 전체, ElGamal 개표 검증(증명·합계·조각), 전원 투표 마감 검사, 서명·등록, 상주 워커 | `rules/purevoting_rules/` (`engine.py`, `admin_audit.py`, `tally_elgamal.py`, `live_worker.py`) |
| 감사 보고서 생성기 | FAIL/INCONCLUSIVE finding마다 템플릿 보고서(AI 아님), 읽기 전용 근거 조회(조사당 20회 한도), 재시작 뒤 중복 생성 방지, 평가 도구. PR #15로 11-30 병합, 시연 스택에서 12-01부터 실행 | `rules/README_AUDIT_REPORTS.md`, compose `audit-agent` |
| 도구 | 체인 초기화, 레지스트리 설정, 기관 열쇠 생성·복호화 보조, 계약 검증 | `tools/` |
| CI | 계약·Core·원장·규칙·웹 워크플로 | `.github/workflows/` |

### 6.2 설계는 있으나 구현되지 않음

| 항목 | 설계 근거 | 현재 상태 |
|---|---|---|
| Core의 보고서 저장(`audit-reports`), `service-logs`, outbox 재개(`outbox:resume`) | `contracts/core-api.openapi.yaml` | Core에 경로 없음 |
| Core의 클라이언트별 요청 제한 | D-29 | 입구(nginx)의 사이트 전체 제한만 있음 |

기관 서명을 거치는 명단 정정·무효와 finding 서명 검토는 이 표가 아니라 범위 제외(D-31, 6.3절)입니다. 그래서 동작하는 경로는 **"FAIL이 없는 정상 선거의 확정"** 과 **"결함이 있으면 규칙 엔진이 FAIL을 내고 확정이 거부됨"** 이고, FAIL이 난 선거는 확정되지 않은 채 `TALLIED`로 남습니다.

### 6.3 만들지 않기로 했거나 향후 과제

- D-31로 뺀 것(2026-11-27): 기관 서명·제안·승인을 거치는 명단 정정(`ROSTER_AMEND`)·선거 무효(`ELECTION_VOID`)와 승인 화면, finding 서명 검토(`FINDING_REVIEWED`)와 검토 화면, 그에 따른 확정 정족수. 이번 버전의 선거 흐름(생성 → 명단 → 링크 → 투표 → 마감 → 세 기관 복호화 → 개표 → 감사 → 확정)에 필요하지 않다고 보아 범위에서 제외했습니다(팀장 결정).
- D-28로 뺀 것: 투표 기간 변경, 조기 마감(계약이 `EarlyCloseNotImplemented`로 거부), 링크 재발급, 기관의 체인 직접 제출(승인·검토), 선택 시험.
- 향후 과제: 블라인드 서명(운영자에 대한 비연결성), Core 시스템 이벤트 서명, 키 교체 절차, 로컬 AI 모델을 쓰는 감사 에이전트(B2), 기관별 웹 분리 제공, 증명 구현의 외부 검토.
- **기관별 분산 운영(향후 과제):** 지금은 한 PC에서 세 기관의 검증 노드와 키를 모두 운영합니다(1.3절). 계약·레지스트리·감사 규칙은 기관별 운영을 전제로 설계했으므로(D-03, D-21) 바꿀 필요가 없을 것으로 봅니다(다기관 배포로는 시험하지 않음). 바뀌는 것은 주로 배포 방식입니다.
  - 각 기관이 자기 서버에서 노드 계정·노드 키·서명키·복호화 열쇠를 직접 만들어 자기만 보관합니다(지금의 `chain-init`처럼 한 곳에서 몰아 만들지 않음).
  - 세 기관이 genesis(서명자 3명, 블록 주기)를 함께 정합니다. 노드는 자동 탐색 없이(`--nodiscover`) 정해진 상대와만 연결하므로, 각 노드의 enode 주소(공인 주소와 P2P 포트, 지금은 `tools/chain_node.sh`의 30303)를 서로 static peer로 등록하고 그 포트를 방화벽에서 엽니다.
  - 게이트웨이와 규칙 엔진은 원격 노드 주소를 쓰도록 설정만 바꿉니다. 규칙 엔진은 운영 기관이 아닌 기관의 노드를 읽습니다(D-03).
  - 공개 접속은 시연용 Tailscale Funnel(D-29) 대신 정식 도메인과 인증서를 쓰는 서버로 바꿉니다.

### 6.4 문서와 코드가 어긋난 곳

이 문서를 쓰며 확인한, 오래된 문서 표기입니다. 코드가 맞습니다.

| 문서 | 내용 | 실제 |
|---|---|---|
| `README.md` 3행 | "rule-first AI audit agent" | 감사 보고서 생성기는 AI를 쓰지 않는 템플릿 방식(D-15, `model.provider = "none"`) |
| `README.md` 4, 8행 | "contracts v1.0 frozen", 결정 "D-01–D-29" | 계약 v1.2.6, 결정은 D-31까지 |
| `docs/data-flow.ko.md` 6, 22–23, 43, 48, 54, 56, 72, 97–99행 | 게이트웨이·웹 암호화·앵커·finding 기록·확정 조건이 "미구현"(기준일 11-06), 표는 봉인 상자 | 모두 구현됨, 기본 방식은 ElGamal. 95행(명단 정정·무효 서명)과 "검토 정족수"는 범위에서 제외(D-31) |
| `docs/decisions.ko.md` 342행, `docs/decisions.md` 526행 | "R5는 아직 증명·합계·조각을 검증하지 않음" | `rules/purevoting_rules/tally_elgamal.py`에 구현됨 |
| `docs/decisions.ko.md` 30, 169행, `docs/decisions.md` 26행 | 전원 투표 마감의 R4 검사는 "예정" | `rules/purevoting_rules/admin_audit.py` 453행부터 구현됨 |
| `docs/system-design.ko.md` 155행 | "선관위가 개인키를 공개" | 기본 방식(D-30)에는 통째의 개인키가 없음 |
| `docs/threat-model.md` 4행, `docs/test-plan.md` 7행 | "설계만, 구현·시험된 것 없음" | 7절 참고 |
| `web/README.md` 20, 25행 | 표는 봉인 상자, 승인·검토 화면은 11-14–11-17 예정 | 기본은 ElGamal, 승인·검토 화면은 범위에서 제외(D-31) |
| `ledger/README.md` 1행 | "stage 3a: contract skeleton" | 계약은 확정·finding 기록까지 구현 |
| `tests/scenarios/SETUP_T05_T08.md` 43행 | `roster_chain_breaks`·`root_mismatches`가 미구현 | 규칙 엔진에 구현됨 |
| `contracts/README.md` 1행 | 제목이 "v1.1" | 계약 최신판은 v1.2.6(`contracts/CHANGELOG.md`) |
| `.env.example` 9행 | `MAILHOG_UI_PORT` | 어느 compose 서비스도 쓰지 않음(D-16: MailHog 미사용) |

---

## 7. 시험과 검증 결과

### 7.1 진행 경과(11-19 이후)

| 날짜 | 내용 |
|---|---|
| 11-19 | M2 데모 진행 |
| 11-20 | 기관별 웹 화면 설계 결정(D-30 v1.7, 계약 v1.2.6)과 구현. 11-24에 커밋 `3fe1107`: 기관별 계정(선관위 admin, 참관·중립 approver), 브라우저 복호화, nginx `/ledger/v1/{events,nodes}`를 읽기 전용 키로 읽는 노드 3개 상태 카드 |
| 11-20–11-24 | 시연 스택에서 종단간 확인, 결함 시험 실행(아래) |
| 11-24 | PR #10(T01 라벨 + B1 표), PR #13(T02/T04 라벨) 병합 |
| 11-27 | PR #14(T15 라벨) 병합, 범위 결정 D-31, 실험 방식 결정 v1.9(D-28) |
| 11-29 | 결함 시험 본 실행: 15개 변형, 시연 설정, seed 1(7.3절) |
| 11-30 | PR #15(템플릿 감사 보고서 + 평가 도구) 병합 |
| 12-01 | 확정 거부 시험(E2): T08a·T08b(7.4절). 시간에 민감한 6개 변형 반복 실행(seed 2–3, 7.3절) |

### 7.2 종단간 확인(시연 스택)

두 번 확인했습니다.

- **11-20 실행:** 세 기관의 복호화를 화면과 같은 검사 코드(`checkWithFile`)로 node에서 실행해 조각을 냈고, 개표 결과(A 1표 / B 2표)가 실제로 낸 표와 같았습니다. 이 선거는 모든 체크포인트의 R1–R5 PASS를 거쳐 **FINALIZED**까지 갔습니다.
- **11-24 실행:** 세 기관 계정이 각자 브라우저(헤드리스 Chrome)의 화면에서 열쇠 파일 선택 → 검사 → 조각 제출을 했고, 개표 결과 **A 2표 / B 1표**가 실제로 낸 표와 같았습니다(결과 확정은 11-20 실행에서 확인했으므로 생략).
- approver 계정은 개표·확정 호출에서 **403**을 받습니다.
- 다른 기관의 열쇠 파일은 화면에서 거부됩니다.

### 7.3 결함 시험

**한 줄 요약:** 15개 변형을 시연 설정에서 한 번씩 실행했고, **15개 모두 라벨과 일치**했습니다(9개는 정해 둔 900초 안에 판정이 오지 않아, 판정이 나온 뒤 같은 판정 코드로 다시 판정). 결함을 넣은 13개는 모두 Core·Gateway·계약에서 막혔거나 규칙 엔진이 잡았습니다.

**실행 조건**

| 항목 | 값 |
|---|---|
| 실행일 | 2026-11-29 15:16–17:23 (KST) |
| 코드 | main `51c43eb` (Core·Gateway·규칙 엔진 이미지를 실행 직전 11-29 15:09에 이 커밋으로 빌드) |
| 설정 | 시연(`demo`): 투표자 100명, 시간 구간 60초 × 10, 체크포인트 간격 60초 |
| seed | 1 (seed는 투표자 순서와 선택만 바꿈) |
| 스택 | 시연 스택: 검증 노드 3개, Ledger Gateway, 규칙 엔진(R1–R5, AI 없음) |
| 방식 | 4개씩(마지막 묶음은 3개) 1분 간격으로 시작, 한 묶음이 끝나면 다음 묶음 |

**라벨:** 정답 라벨은 규칙 엔진을 만들지 않은 팀원(Harits)이 작성했고(`tests/scenarios/<id>/expected.json`), 모두 실행 전에 커밋됐습니다(T05·T08 11-14, T01 11-16, T02·T04 11-17, T15 11-18). 실행 후 라벨은 바꾸지 않았습니다. "일치"는 규칙별 결과(PASS/FAIL)와, 라벨이 0이 아니어야 한다고 적은 관측값(규칙 엔진이 센 항목) 목록이 정확히 같다는 뜻입니다.

**결과: 공격별로 어디서 막거나 잡았나**

| 변형 | 넣은 결함 | 막은 곳 / 잡은 규칙 | 라벨과 비교 |
|---|---|---|---|
| T01 | 없음(정상 투표) | 이상 없음, R1–R5 PASS | 일치 |
| T02 | 이미 쓴 링크로 다시 투표 | Core가 409로 거부(R1이 거부 기록 확인), R1–R5 PASS | 일치 |
| T04-core | 시작 전에 링크 사용 | Core가 거부, R1–R5 PASS | 일치 |
| T04-lastbucket | 마지막 시간 구간의 투표(받아야 함) | 정상 수락, R1–R5 PASS | 일치 |
| T04-injected | 기간 밖 `TOKEN_USED`를 outbox(Core가 원장에 보낼 기록을 쌓아 두는 표)에 직접 넣음 | Gateway가 거부(`ELECTION_NOT_OPEN`), outbox에 남은 기록을 R2·R3가 잡음(FAIL) | 일치 |
| T05-api | 명단 고정 후 API로 명단 변경 | Core가 409로 거부, R1–R5 PASS | 일치 |
| T05-db-add | 체크포인트 뒤 DB에 투표자 한 명 직접 추가 | R4·R5 FAIL (명단 체인 끊김, 원장 루트 불일치) | 일치 |
| T08a | 이미 체크포인트에 들어간 투표 행의 `receipt_hash` 변경 | R5 FAIL (행과 원장 불일치) | 일치 |
| T08b | 봉인된 표 1바이트 변경, 해시는 그대로 | R5 FAIL (봉인 해시 불일치) | 일치 |
| T08c | 봉인된 표 1바이트 변경, 해시도 새로 계산 | R5 FAIL (행과 원장 불일치) | 일치 |
| T15a-results | 개표 결과에서 표 하나 누락 | R3·R5 FAIL (개표 결과 불일치) | 일치 |
| T15a-aggregate | 암호문 합계에서 표 하나 누락 | R3·R5 FAIL (복호화 조각 검증 실패) | 일치 |
| T15b | 한 후보의 득표를 다른 후보로 이동 | R5 FAIL (결과 불일치) | 일치 |
| T15c | `ballot_set_root`에 가짜 표 추가 | R5 FAIL (표 집합 루트 불일치) | 일치 |
| T15d | `final_checkpoint`를 하나 앞당김 | 계약이 거부(Gateway 결과 `REJECTED INVALID_STATE_TRANSITION`), R1–R5 PASS | 일치 |

**읽을 때 주의할 점**

- **처음 FAIL로 기록된 9개:** 시나리오 스크립트는 규칙 엔진의 판정(finding)을 900초까지 기다립니다. 규칙 엔진의 판정이 늦어져(`AUDIT_DELAYED` 경보), 9개(T04-lastbucket, T08a–c, T15a 2개, T15b–d)는 그 시간 안에 판정이 오지 않아 처음에 FAIL로 기록됐습니다. 9개 모두 사유는 "판정 없음"이었고 R1–R5가 아직 정해지지 않은 상태였습니다. 처음에는 4개 동시 실행을 원인으로 보았으나, 3개씩 돌린 seed 2–3(아래)에서도 12회 모두 같은 일이 있어 동시 실행 수만으로는 설명되지 않습니다. 원인은 확인하지 않았습니다. 판정이 모두 저장된 뒤 15개 전부를 같은 판정 코드(`T01/setup.py`의 판정 함수)로 다시 판정했고(처음 PASS였던 6개 포함), 15개 모두 라벨과 일치했습니다.
- **판정까지 걸린 시간:** 결함부터 판정까지의 시간은 이번에 따로 측정·보고하지 않았습니다(9개는 900초를 넘김). 시연 PC 한 대에서 여러 선거를 동시에 돌린 조건입니다.
- **한 번씩 실행:** 설계된 결함이라 같은 결함을 여러 번 돌려도 통계적 의미가 없어서(결정 D-28 v1.9), 정밀도·재현율과 seed별 통계는 내지 않습니다. 결과가 실행 시각에 달린 변형의 2회 반복(seed 2–3)은 12-01에 따로 했습니다(아래 '반복 실행').
- **원인 코드:** 이번 판정은 규칙 결과와 관측 키만 비교했습니다. B1 원인 표에 따른 원인 코드는 따로 비교하지 않았습니다.
- **이전 실행:** 11-24에는 짧은 사용자 지정 기간(설정 `custom`)으로 T02·T04·T15의 9개를 실행해 모두 일치했습니다. 위 결과는 그 실행을 시연 설정으로 대신합니다.
**반복 실행(seed 2–3, 12-01)**

결과가 실행 시각에 달린 6개 변형(T04-lastbucket, T15a-aggregate, T15a-results, T15b, T15c, T15d)을 seed 2와 3으로 한 번씩 더 돌렸습니다(모두 12회). 조건은 위와 같고(시연 설정, 시연 스택), 코드는 main `038e33a`, 실행은 12-01 18:08–20:20(KST)에 3개씩 묶어 했습니다.

| 변형 | seed 2 | seed 3 | 규칙 결과 |
|---|---|---|---|
| T04-lastbucket | 일치 | 일치 | R1–R5 PASS |
| T15a-aggregate | 일치 | 일치 | R3·R5 FAIL |
| T15a-results | 일치 | 일치 | R3·R5 FAIL |
| T15b | 일치 | 일치 | R5 FAIL |
| T15c | 일치 | 일치 | R5 FAIL |
| T15d | 일치 | 일치 | R1–R5 PASS(계약이 거부) |

- 12회 모두 seed 1과 같은 이유로 900초 안에 판정이 오지 않아 처음에는 FAIL로 기록됐고, 판정이 저장된 뒤 같은 판정 코드로 다시 판정해 **12회 모두 라벨과 일치**했습니다. seed 3의 T15b·T15c·T15d는 첫 재판정 때도 판정이 아직 없어서, 나중에 한 번 더 재판정했습니다.
- seed 1까지 합치면 **27회 실행 중 27회 일치**이고, 그중 21회는 900초 대기를 넘겨 나중에 재판정한 것입니다. 판정 지연의 원인 확인과 단축은 남은 과제입니다.

- **기록:** 실행 기록(커밋, seed, 설정, 선거 ID, 실행 당시의 finding과 판정), 다시 판정한 결과 요약, 다시 판정 뒤 저장된 finding 전체, 이미지 ID는 팀장 PC에 보관했습니다. 저장소에는 올리지 않았습니다. 처음 FAIL이었던 9개의 실행 기록에는 처음 판정이 그대로 남아 있고, 최종 판정은 다시 판정한 결과 요약에 있습니다. 저장된 finding으로 오프라인에서 다시 판정해도 같은 결과가 나옵니다.

### 7.4 확정 거부 시험(E2)

결함이 있는 선거는 개표까지 가도 확정되지 않아야 합니다(3.7절). 12-01에 시연 스택에서 T08a·T08b를 끝까지 이어 돌려 확인했습니다. 조건은 7.3절과 같습니다(이미지 `51c43eb` 빌드, 시연 설정, seed 1). 감사 보고서 생성기만 main `66d37f8`에서 빌드해 함께 실행했습니다.

순서: 시나리오 실행(`tests/scenarios/<id>/setup.py`) → 마감 → 세 기관의 복호화 조각 → 관리자 개표 → 개표 체크포인트의 R1–R5 → 관리자 확정 요청 → 30초 뒤 상태 확인.

| | T08a | T08b |
|---|---|---|
| 시나리오 판정(체크포인트 4) | 라벨과 일치, 문제 0건 | 라벨과 일치, 문제 0건 |
| 개표 | 표 3장 중 유효 2장, 기준 체크포인트 12 | 같음 |
| 개표 체크포인트 13 | R1–R4 PASS, R5 FAIL | 같음 |
| FAIL finding | R5, 체크포인트 2–13에서 12건 | 같음 |
| 확정 요청 | **409 `FINDINGS_UNREVIEWED`**(해결 안 된 FAIL/INCONCLUSIVE 12건) | 같음 |
| 요청 뒤 상태 | `TALLIED` 그대로 | 같음 |

- Core가 먼저 거부했기 때문에 확정 트랜잭션은 보내지지 않았습니다. 계약의 `finalizeElection` 거부(되돌림)는 이번에 확인하지 않았습니다.
- Anik이 12-01에 보낸 증거 묶음에 따르면, Anik의 로컬 배포에서도 11-30에 T05로 같은 거부(409 `FINDINGS_UNREVIEWED`)가 나왔습니다. 팀장이 다시 실행해 확인하지는 않았고, 별도 배포라 위 결과와 합치지 않습니다.
- 각 1회 실행입니다. 실행 기록·로그·스크립트는 팀장 PC에 보관했습니다.

### 7.5 자동 시험과 PR

| 항목 | 상태 |
|---|---|
| 규칙 엔진 시험 | 636건 통과(PR #15를 합친 기준) |
| 웹 시험 | 51건 통과(해시·ElGamal 공유 벡터, 기관 복호화 검사 포함) |
| PR #10, #13 | 11-24 병합 |
| PR #14 (T15 라벨) | 11-27 병합. 설명 문구 후속 수정은 PR #16(열림, 라벨 값은 그대로) |
| PR #15 (템플릿 감사 보고서 + 평가 도구) | 11-30 병합. 남은 문제 1건: 계약을 다시 배포하면 감사 보고서 생성기가 저장된 상태의 배포 식별값(`AUDIT_DEPLOYMENT_ID`)이 달라 시작을 거부하고 재시작을 반복함. 상태 볼륨(`audit-agent-state`)을 지우기 전까지 계속되며(`rules/purevoting_rules/audit_store.py`), 후속 수정 대상 |
| PR #7 (Docker 증거 수집 보조) | 12-08 닫음: PR #12·#15와 통합 실행이 대신함 |

체인 측정(`ledger/measurements/README.md`, 11-08 한 PC에서 2회): 블록 주기 1초, 검증 노드 1개를 꺼도 체인 지속, 2개를 끄면 정지, 관측된 reorg 깊이 0. 관측값이며 증명된 상한이 아닙니다.

---

## 8. 기능별 코드 위치

이 절은 주요 기능이 저장소의 어느 파일에 있는지 정리한 것입니다. 경로는 저장소 루트 기준이며, main의 `git ls-files`로 모두 존재를 확인했습니다. 함수·클래스 이름은 찾아가기 쉽도록 적은 것이고, 줄 번호는 바뀔 수 있어 적지 않았습니다. 범위에서 제외했거나 구현되지 않은 항목은 6.2–6.3절에서 이미 밝힌 것만 표시했습니다.

### 8.1 Core API (`core/`)

| 기능 | 파일 | 주요 함수·항목 |
|---|---|---|
| 앱 시작, 백그라운드 루프(스케줄러 1초, outbox 1초, outbox–원장 대조 30초), `/healthz`·`/readyz` | `core/app/main.py` | `scheduler_tick`, `lifespan`, `readyz`(DB·체인 설정·마이그레이션 확인) |
| 설정(환경 변수) | `core/app/config.py` | `Settings`(`gateway_url`, 서비스 키, `pinned_node_url`, `confirmation_depth`, `creation_check_mode`, `ballot_scheme`, `all_voted_close`, SMTP) |
| 공개 경로(투표자·개표·로그인) | `core/app/routes_public.py` | `public_election`, `redeem`(`/v1/credentials:redeem`), `ballots`(`/v1/ballots`), `tally_input`, `decryption_share`, `receipt`·`_resolve_anchor`(게이트웨이에 앵커 여부 조회), `login` |
| 직원 경로(선거·명단·링크·개표·확정·감사 조회) | `core/app/routes_staff.py` | `create_election`, `delete_election`, `replace_roster`, `read_roster`, `freeze`, `close`, `issue_tokens`, `run_tally`, `get_tally`, `finalize`, `staff_view`, `staff_alerts`, `staff_findings` |
| 내부 경로(규칙 엔진·보고서 생성기·게이트웨이용) | `core/app/routes_internal.py` | `list_elections`, `list_checkpoints`, `read_view`(`?checkpoint=k`), `read_view_row`, `store_finding`, `list_findings`, `get_finding`, `raise_audit_alert`, `list_audit_alerts` |
| 요청·응답 모델 | `core/app/models.py`, `core/app/schemas.py` | `ElectionCreate`, `RosterIn`, `IssueIn`(`CSV`/`EMAIL`), `RedeemIn`, `BallotIn`, `ShareIn`, `AlertIn`; 계약 JSON Schema 검사(`schemas.errors`) |
| 선거 생성, `config_hash`, 선거 공개키(세 기관 키의 합) | `core/app/elections.py` | `create`, `config_hash`(`public_key_hash` 포함), `trustee_records`, `to_public`, `to_staff`, `delete` |
| 생성 인자 대조(고정 노드 직접 읽기, D-26) | `core/app/creation_check.py`, `core/app/chain.py` | `check`, `expected`, `compare`, `chain_config_diff`; `NodeReader.read_election`(`electionState`·`electionGovernance`, 확정 깊이 D) |
| 명단 등록·조회·고정, 명단 해시 | `core/app/elections.py`, `core/app/hashing.py` | `replace_roster`, `read_roster`, `freeze`(`ROSTER_FROZEN`); `roster_hash` |
| 일회용 링크 발급, 토큰 집합 루트, CSV | `core/app/elections.py`, `core/app/ids.py` | `issue_tokens`(`TOKEN_BATCH_ISSUED`), `to_csv`, `IssueCache`(CSV 15분 메모리 보관); `token128`; `hashing.token_set_root` |
| 링크 메일 발송(D-16) | `core/app/mailer.py` | `configured`, `message`, `send_links`(STARTTLS, 재연결 한도, 45초 마감) |
| redeem(토큰 USED + 투표권 해시 등록을 한 트랜잭션으로) | `core/app/voting.py` | `redeem`(→ `ballot.register_nullifier`, `TOKEN_USED`) |
| 투표 접수, ElGamal 0/1·합 증명 검사, 영수증 | `core/app/voting.py`, `core/app/elgamal.py` | `cast`(→ `elgamal.verify_ballot`, `ballot.cast_ballot`, `BALLOT_RECEIVED`), `receipt`; `encrypt_ballot`, `parse_ballot`, `verify_ballot` |
| 자격–투표 분리(스키마 2개, 잇는 키 없음, D-06·D-07) | `core/db/init/00_roles.sh`, `core/db/init/10_schema.sql` | 역할 `pv2_credential`·`pv2_ballot`·`pv2_core`; 스키마 `credential`(명단·토큰 해시·outbox·체크포인트 등), `ballot`(`credential_issuance`, `ballot_receipts`); `ballot.register_nullifier`·`ballot.cast_ballot`(SECURITY DEFINER), Core는 `ballot` 표에 쓰기 권한 없음 |
| 원장 이벤트 생성(시스템 이벤트 순번, 투표 이벤트는 구간 시각·무작위 ID) | `core/app/ledger.py` | `emit_system`, `emit_voter`, `_next_seq` |
| outbox 전달·순서(구간 단위, 투표 이벤트 섞기, 엄격/허용 전이 처리) | `core/app/outbox.py`, `core/app/gateway.py` | `next_unit`(`SystemRandom().shuffle`), `deliver`, `apply_outcome`, `deliver_all`, `STRICT_KEPT`; `GatewayClient.submit_events` |
| 선거 상태 전이(개시, 주기 체크포인트, 예정 마감) | `core/app/lifecycle.py`, `core/app/store.py` | `schedule_open`, `advance`, `close`(`ELECTION_CLOSED` → `STATE_CHANGE` → `CLOSE_FINAL`); `set_status`, `load_election` |
| 체크포인트(PERIODIC / STATE_CHANGE / CLOSE_FINAL / TALLY), 스냅샷 해시 | `core/app/lifecycle.py`, `core/app/views.py`, `core/app/hashing.py` | `commit_checkpoint`, `tables_hash`; `SNAPSHOT_TABLES`(6개 표); `snapshot_hash` |
| 체크포인트 k 기준 view | `core/app/views.py`, `core/app/routes_internal.py` | `roster`, `token_status`, `credential_issuance`, `ballot_receipts`, `admin_actions`, `rejected_attempts`, `election_config`, `read`; `view_page` |
| 전원 투표 마감(ALL_VOTED, 결정 v1.5) | `core/app/elections.py`, `core/app/lifecycle.py` | `close_all_voted`, `all_voters_have_tokens`, `lifecycle.close`(사유 `ALL_VOTED`), 설정 `ALL_VOTED_CLOSE` |
| 개표: 암호문 합산(합계만 복호화), 복호화 조각 접수·검증, 결과 계산 | `core/app/tally.py`, `core/app/elgamal.py` | `elgamal_aggregate`, `tally_input`, `submit_share`, `_elgamal_votes`, `count`, `run_tally`(`TALLY_PUBLISHED`), `_final_checkpoint`; `aggregate`, `verify_share`, `combine` |
| 기관 복호화 키 등록·명령줄 복호화 | `core/app/scripts/register_trustee.py`, `core/app/scripts/trustee.py`, `core/app/elgamal.py` | `register_trustee.main`; `trustee.keygen`, `ledger_view`, `check`, `decrypt`; `trustee_keygen`, `verify_trustee_key`, `joint_key`, `decryption_share` |
| 확정 게이트(409 `FINDINGS_UNREVIEWED`) | `core/app/tally.py` | `check_finalizable`, `finalize`, `on_finalized` |
| finding 본문 저장(체인 기록 해시와 같을 때만, D-24) | `core/app/findings.py`, `core/app/gateway.py` | `store`, `to_stored`; `GatewayClient.finding_record` |
| outbox–원장 대조(게이트웨이 위조 탐지) | `core/app/ledger_compare.py` | `compare`, `compare_all` |
| 감사 경보·거부 기록·멱등 키 | `core/app/store.py`, `core/app/routes_internal.py` | `raise_alert`, `record_rejection`, `claim_idempotency_key`; `alerts_of` |
| 직원 계정·인증·역할(D-17) | `core/app/auth.py`, `core/app/scripts/create_staff.py`, `core/app/routes_staff.py` | `hash_password`, `issue_token`(JWT), `require_staff`(`admin`/`approver`/`auditor`), `require_service`(서비스 키); `create_staff.main`; `ADMIN`, `ANY_STAFF` |
| 해시 규격(RFC 8785 + SHA-256, 머클, 서명 다이제스트) | `core/app/hashing.py` | `canonical`, `Hc`, `merkle_root`, `set_root`, `leaf_hash`, `receipt_hash`, `ballot_set_root`, `finding_digest` |
| 트랜잭션·시간·ID 보조 | `core/app/tx.py`, `core/app/timeutil.py`, `core/app/ids.py`, `core/app/db.py`, `core/app/errors.py` | `run`, `run_election`; `floor_bucket`, `ceil_bucket`; `ulid`, `random_id` |
| DB 스키마·마이그레이션 | `core/db/init/10_schema.sql`, `core/db/migrations/001_elgamal.sql`, `core/db/tests/smoke.sql` | ElGamal 이전 DB용 열·표 추가(`trustees`, `decryption_shares`) |
| 개발용 가짜 게이트웨이·데모 흐름 | `core/devtools/fake_gateway.py`, `core/devtools/demo_flow.py` | compose `--profile mock`의 `ledger-gateway` |
| 요청 수 제한 | `web/nginx.conf` | Core 자체 제한은 없음(6.2절). 입구의 `limit_req_zone`(login, voter, receipt, ledger) |

### 8.2 웹 (`web/`)

| 기능 | 파일 | 주요 함수·항목 |
|---|---|---|
| 경로 구성 | `web/src/App.tsx`, `web/src/main.tsx`, `web/src/Home.tsx` | `/vote/:electionId`, `/receipt`, `/admin/login`, `/admin`, `/admin/new`, `/admin/elections/:electionId` |
| 투표자: 링크 토큰 읽기, 브라우저 투표권 생성, redeem, 투표 | `web/src/voter/VotePage.tsx`, `web/src/api/real.ts` | `VotePage`, `randomCredential`; `getPublicElection`, `redeemToken`, `submitBallot` |
| 투표자: 브라우저 암호화 | `web/src/crypto/seal.ts`, `web/src/crypto/elgamal.ts` | `sealBallot`(ElGamal 분기); `encryptBallot`(0/1·합 증명) |
| 투표자: 영수증 확인 | `web/src/voter/ReceiptLookup.tsx`, `web/src/api/real.ts` | `ReceiptLookup`; `getReceipt` |
| 직원 로그인·화면 틀 | `web/src/admin/Login.tsx`, `web/src/admin/AdminLayout.tsx` | `Login`, `AdminLayout`; `real.login`, `currentAccount` |
| 선거 만들기·목록 | `web/src/admin/CreateElection.tsx`, `web/src/admin/ElectionList.tsx` | `CreateElection`, `ElectionList` |
| 명단 올리기·고정, 링크 발급(CSV·메일) | `web/src/admin/RosterSteps.tsx` | `RosterCard`(`parseCsv`, `freezeRoster`), `LinkDeliveryCard`(`issueTokens`) |
| 선거 상세: 상태, 다음 할 일, 전원 투표 마감, 개표·확정, finding·경보, 복호화 진행 | `web/src/admin/ElectionDetail.tsx`, `web/src/admin/findingText.ts` | `NextAction`, `CloseWhenAllVoted`, `FindingRow`, `AlertsCard`, `DecryptionProgress`; `findingKo`, `observedKo`, `ALERT_KO` |
| 기관별 화면: 할 일 카드, 노드 3개 상태, 기관 복호화 카드 | `web/src/admin/OrgPanels.tsx` | `OrgTasksCard`, `NodesCard`(`/ledger/v1/nodes`), `LedgerKeyInput`(읽기 전용 키), `TrusteeCard` |
| 기관 복호화 검사(열쇠 파일은 브라우저에서만, 원장 대조, 증명·합계 재계산, 조각 생성) | `web/src/crypto/trusteeCheck.ts`, `web/src/api/real.ts` | `readTrusteeFile`, `checkTallyInput`, `checkWithFile`, `remember`(localStorage), `shareFor`; `getTallyInput`, `ledgerView`(`/ledger/v1/events`), `submitShare` |
| 해시(공유 벡터와 같은 규격) | `web/src/crypto/hashing.ts` | `H`, `canonical`, `merkleRoot`, `setRoot`, `receiptHash` |
| API 연결(실제/목) | `web/src/api/index.ts`, `web/src/api/real.ts`, `web/src/api/mock.ts`, `web/src/api/types.ts` | `VITE_API_MODE` |
| 공개 입구(nginx, D-29) | `web/nginx.conf`, `web/pv_proxy.conf`, `web/Dockerfile` | `/v1/` 중계, `/ledger/v1/(events|nodes)` GET만, `/internal`·API 문서 404, 요청 수 제한 |

### 8.3 원장 게이트웨이 (`ledger/gateway/`)

| 기능 | 파일 | 주요 함수·항목 |
|---|---|---|
| HTTP 서버, 경로, 서비스 키 인증(쓰기 권한 분리) | `ledger/gateway/gw_server.py` | `load_config`, `make_handler`, `caller`(core/rule/agent/auditor 키), `handle_any`(`POST /v1/events`는 Core 키만, `POST /v1/finding-records`는 규칙 엔진 키만), `route_get`, `NOT_IMPLEMENTED`(proposals·reviews 501) |
| 이벤트 접수·형식 검사, 시스템 이벤트 순번 | `ledger/gateway/gw_engine.py` | `Engine.submit`, `_check_shape`, `_submit_system`, `_admit_system`, `_reject_system` |
| 투표 이벤트의 기간·중복 검사(D-22), 거부 기록 | `ledger/gateway/gw_engine.py` | `_submit_voter`(`ELECTION_NOT_OPEN` 등), `_make_rejection`, `_pending_rejections` |
| 투표 이벤트 배치(60초 또는 50건)·머클 루트 앵커 | `ledger/gateway/gw_engine.py`, `ledger/gateway/pv_hash.py` | `_batcher`, `_anchor_batch`, `_send_anchor`(`commitAnchor`), `_finalize_anchor`, `_anchor_failed`, `flush`; `merkle_root` |
| 이벤트 → 계약 호출, 트랜잭션 전송·확정 깊이 대기, 되돌림 처리 | `ledger/gateway/gw_engine.py`, `ledger/gateway/gw_chain.py`, `ledger/gateway/gw_abi.py` | `_call_for`, `_worker`, `_process_event`, `_finalize_event`, `_handle_revert`, `_poller`; `ChainClient.build_tx`·`send_raw`·`is_confirmed`; `calldata`, `decode_result` |
| finding 기록 중계 | `ledger/gateway/gw_engine.py` | `record_finding`, `_check_finding_body`(→ 계약 `relayFindingRecord`) |
| 앵커 거부 시 Core에 경보 | `ledger/gateway/gw_engine.py` | `_notify_core`(`ANCHOR_REJECTED` → `/internal/v1/audit-alerts`) |
| 조회 API(이벤트, 증명, 거부, 앵커, finding 기록, 체인, 기관, 선거 상태, 노드), 검증 | `ledger/gateway/gw_views.py` | `list_events`, `get_event`, `proof`, `verify`(`/v1/verify`), `list_rejections`, `list_anchors`, `anchor_leaves`, `list_finding_records`, `chain_info`, `organizations`, `election_state`, `nodes`, `health` |
| 로컬 저장(SQLite) | `ledger/gateway/gw_store.py` | `Store` |
| 해시·서명 다이제스트 | `ledger/gateway/pv_hash.py` | `canonical`, `Hc`, `set_root`, `finding_digest` |
| 배포 | `ledger/gateway/Dockerfile`, `ledger/gateway/compose-snippet.yml` | |

### 8.4 스마트 계약 (`ledger/contracts/PureVotingLedger.sol`)

| 기능 | 주요 함수·항목 |
|---|---|
| 기관 레지스트리(각 기관 노드 계정이 등록, 전 기관 확인, D-21) | `registerOrgSigner`, `setOperatorOrg`/`confirmOperatorOrg`, `setRuleEngineSigner`/`confirmRuleEngineSigner`, `setGatewayAccount`/`confirmGatewayAccount`, `orgSigner`, `operatorOrg`, `ruleEngineSigner`, `gatewayAccount` |
| 게이트웨이 계정만 쓰기 | `onlyGateway` |
| 선거 상태 머신 | `createElection`, `freezeRoster`(명단 해시), `setTokenSetRoot`, `openElection`, `closeElection`(조기 마감은 `EarlyCloseNotImplemented`), `publishTally`, `finalizeElection`; 이벤트 `StateChanged` |
| 체크포인트(사유 4종, `CLOSE_FINAL`·`TALLY`는 한 번만) | `commitCheckpoint`, `electionStateAtCheckpoint` |
| 투표 이벤트 배치 앵커 | `commitAnchor`, `anchorCount`, `anchorAt`; 이벤트 `AnchorCommitted` |
| finding 기록과 서명 검사(레지스트리의 규칙 엔진 키와 대조) | `relayFindingRecord`(게이트웨이), `submitFindingRecord`(누구나, 클라이언트 없음), `_recordFinding`, `_checkRuleEngineSignature`(EIP-191 `ecrecover`), `_supersede`, `_hasHigherPass`, `findingRecord`; 이벤트 `FindingRecorded` |
| 개표 결과 기록(최종 체크포인트 = `CLOSE_FINAL`) | `publishTally`(`InvalidFinalCheckpoint`) |
| 확정 조건 | `finalizeElection`, `_requireFindingsFinal`(`FindingsMissing`, `FindingsUnresolved`), `ResultHashMismatch`, `TallyCheckpointMissing` |
| 조회 | `electionState`, `electionGovernance` |

### 8.5 체인 노드·초기화·레지스트리 설정

| 기능 | 파일 | 주요 함수·항목 |
|---|---|---|
| 검증 노드 3개 생성(계정, 노드 키, genesis, static peer) | `tools/chain_init_job.py` | `genesis`(Clique, 블록 주기 1초), `enode_id`, `main` |
| 검증 노드 실행(봉인 시작 순서 처리) | `tools/chain_node.sh` | `SEAL_AFTER`, P2P 30303 |
| 계약 배포·레지스트리 등록 | `tools/registry_setup_job.sh`, `ledger/tools/setup_registry.py` | `CHAIN_ID`·`CONTRACT_ADDRESS`·`PINNED_NODE_URL`를 env에 기록 |
| 데모 키 생성 | `ledger/tools/gen_keys.py` | `.env`의 `<set>` 줄 채우기 |
| 서명 보조(keccak, secp256k1) | `ledger/tools/ethsign.py` | `keccak256`, `address` |
| 체인 측정·거부 시연 | `ledger/tools/measure_chain.py`, `ledger/tools/demo_failures.py`, `ledger/measurements/README.md` | 블록 주기, 노드 중단, reorg 깊이 |
| 네트워크·원장 결정 문서 | `ledger/NETWORK.md`, `ledger/DECISIONS.md`, `ledger/README.md` | |

### 8.6 규칙 엔진 (`rules/purevoting_rules/`)

| 기능 | 파일 | 주요 함수·항목 |
|---|---|---|
| 규칙 실행 진입점, 관측 키 정의 | `rules/purevoting_rules/engine.py` | `evaluate_rule`, `evaluate_all`, `OBSERVED_KEYS`, `MissingEvidence` |
| R1 중복·상태 | `rules/purevoting_rules/engine.py` | `_r1`(`accepted_duplicate_tokens`, `accepted_duplicate_nullifiers`, `unknown_tokens`, `used_then_revoked`, `refused_duplicates`) |
| R2 시간 | `rules/purevoting_rules/engine.py` | `_r2`(`events_before_start`, `events_after_end`, `ledger_rejected_window`, `events_after_close_final`) |
| R3 개수 | `rules/purevoting_rules/engine.py` | `_r3`(`count_relationship_violations`, `checkpoint_voter_event_mismatches`, 개표 수) |
| R4 관리 행위·명단 연쇄·전원 투표 마감 조건 | `rules/purevoting_rules/admin_audit.py` | `audit_admin`, `_Audit`(`unapproved_changes`, `roster_chain_breaks`, `target_mismatches`, `invalid_signatures`, ALL_VOTED 검사) |
| R5 무결성(스냅샷 재계산, 행–원장 대조, 암호문 해시, 개표) | `rules/purevoting_rules/integrity_local.py`, `rules/purevoting_rules/tally_elgamal.py`, `rules/purevoting_rules/elgamal.py` | `audit_local`(`tables_mismatched`, `row_ledger_mismatches`, `sealed_hash_mismatches`, `root_mismatches`, `tally_*`); `audit_elgamal`(증명·합계·복호화 조각) |
| R5 체인 대조(계약 상태, 거버넌스, 앵커 루트·누락) | `rules/purevoting_rules/chain_audit.py` | `audit_chain`, `replay_state`, `gateway_anchor_omissions`(`chain_state_mismatch`, `governance_mismatch`, `anchors_mismatch`, `events_unanchored`) |
| 고정 노드 직접 읽기(`head - D` 블록, 노드 순서대로) | `rules/purevoting_rules/live_chain.py` | `ChainPins`, `PinnedChain.collect`, `ChainVisibility`, `ChainReadUnavailable` |
| Core view·게이트웨이 조회 입력 수집 | `rules/purevoting_rules/live_inputs.py` | `LiveInputs`(`/internal/v1/views/*`, `/v1/events`, `/v1/rejections`, `/v1/anchors`, `/v1/events/{id}/proof`) |
| 상주 워커(폴링, 판정 시점, 재시도, 경보) | `rules/purevoting_rules/live_worker.py`, `rules/purevoting_rules/scheduler.py` | `Worker.poll`, `PollJournal`(`due`, `confirmed_anchor_omissions`), `_alert`(`AUDIT_DELAYED` 등), `main`; `run_decision` |
| finding 작성·검증 | `rules/purevoting_rules/findings.py`, `rules/purevoting_rules/models.py` | `build_finding`, `validate_submission`, `new_finding_id` |
| finding 서명(EIP-191) | `rules/purevoting_rules/signing.py` | `EIP191Signer.sign_digest`, `verify_signature` |
| finding 등록(게이트웨이) 후 본문 저장(Core) | `rules/purevoting_rules/live_publish.py`, `rules/purevoting_rules/storage.py` | `deliver`(`POST /v1/finding-records` → `POST /internal/v1/findings`), `FindingStore`(`pending`, `mark_registered`, `mark_stored`) |
| 해시 규격 | `rules/purevoting_rules/hashing.py`, `rules/purevoting_rules/vector_check.py` | `canonical`, `finding_record_digest`, `roster_hash`, `snapshot_hash` |
| 로컬 시뮬레이션 | `rules/run_simulation.py`, `rules/purevoting_rules/publication.py`, `rules/purevoting_rules/fixtures.py`, `rules/purevoting_rules/reporting.py` | `LocalServices`, `LocalPublicationSimulator` |

### 8.7 템플릿 감사 보고서 생성기 (compose `audit-agent`)

| 기능 | 파일 | 주요 함수·항목 |
|---|---|---|
| 상주 워커(FAIL/INCONCLUSIVE finding마다 보고서) | `rules/purevoting_rules/audit_agent.py` | `AuditWorker`, `main` |
| 읽기 전용 근거 조회(조사당 20회 한도, Core·게이트웨이) | `rules/purevoting_rules/audit_evidence.py` | `EvidenceClient`, `EvidenceSession`, `validate_report_live` |
| 보고서 작성(템플릿, B1 원인 표) | `rules/purevoting_rules/audit_report.py`, `rules/config/b1-cause-map.pr10.json` | `build_report`, `load_mapping`, `select_cause`, `validate_report` |
| 보고서 저장·중복 생성 방지·배포 식별값 확인 | `rules/purevoting_rules/audit_store.py` | `ReportStore`, `_markdown`, `_atomic_export` |
| 설명 문서 | `rules/README_AUDIT_REPORTS.md`, `rules/README_WORKER.md`, `rules/README_R4_R5.md`, `rules/README_EVALUATION.md`, `rules/README_SIMULATION.md` | |

### 8.8 규칙 엔진 평가·개발 도구 (`rules/devtools/`)

| 기능 | 파일 |
|---|---|
| 판정 결과 수집(GET만) | `rules/devtools/collect_rule_evidence.py` |
| 라벨 대비 평가 | `rules/devtools/evaluate_rule_runs.py` |
| 보고서 검증 | `rules/devtools/validate_audit_reports.py`, `rules/devtools/audit_report_smoke.py`, `rules/devtools/audit_smoke_gateway.py` |
| 로컬 EVM으로 계약 조회 함수 확인 | `rules/devtools/check_chain_evm.py`, `rules/devtools/requirements-evm.txt` |
| 워커 연기 시험 | `rules/devtools/worker_smoke.py`, `rules/devtools/compose.worker-smoke.yml` |

### 8.9 인터페이스 규격 (`contracts/`)

| 파일 | 정의하는 것 |
|---|---|
| `contracts/README.md` | 공통 규칙, 선거 상태 머신, 체크포인트, 감사 규칙 R1–R5와 관측 키 |
| `contracts/core-api.openapi.yaml` | Core 공개·직원·내부 API(`/v1/*`, `/internal/v1/*`) |
| `contracts/ledger-gateway.openapi.yaml` | 게이트웨이 API(이벤트, 앵커, 거부, finding 기록, 조회) |
| `contracts/ledger-events.schema.json` | 원장 이벤트 종류별 형식 |
| `contracts/finding.schema.json` | finding 제출·저장 형식 |
| `contracts/audit-report.schema.json` | 감사 보고서 형식 |
| `contracts/common.schema.json` | 공통 형식(ID, 시각, 원인 코드 등) |
| `contracts/hashing.md` | 정규화·해시·머클·서명 다이제스트 규격 |
| `contracts/chain-interface.md` | 계약 함수·이벤트와 원장 이벤트의 대응 |
| `contracts/ballot-elgamal.md` | ElGamal 표, 증명, 복호화 조각, R5 검증 |
| `contracts/CHANGELOG.md` | 계약 판 변경 이력(v1.2.6) |
| `contracts/examples/` | 스키마별 맞는 예·틀린 예 |
| `tests/vectors/hash-vectors.json`, `tests/vectors/elgamal-vectors.json` | 모든 모듈이 재현해야 하는 공유 벡터 |
| `tools/validate_contracts.py`, `tools/make_hash_vectors.py`, `tools/make_elgamal_vectors.py` | 규격 검사, 벡터 생성 |

### 8.10 시험과 실험

| 기능 | 파일 | 비고 |
|---|---|---|
| 결함 시험 공통 흐름·판정 함수 | `tests/scenarios/T01/setup.py` | `run`, `judge`, `at_checkpoint`, `main`(다른 변형이 재사용) |
| 결함 주입 도구(DB·API·outbox) | `tests/scenarios/tamper.py` | `duplicate_redeem`(T02), `redeem_before_start`(T04-core), `wait_last_bucket`·`check_last_bucket`(T04-lastbucket), `inject_outside_window`(T04-injected), `roster_put_after_freeze`(T05-api), `roster_insert`(T05-db-add), `row_edit`(T08a–c) |
| 개표 조작 도구 | `tests/scenarios/tally_tamper.py` | `make_hook`(T15a-results, T15a-aggregate, T15b, T15c, T15d), `_move_vote` |
| 변형별 실행 스크립트와 정답 라벨 | `tests/scenarios/<id>/setup.py`, `tests/scenarios/<id>/expected.json` | `<id>` = `T01`, `T02`, `T04-core`, `T04-injected`, `T04-lastbucket`, `T05-api`, `T05-db-add`, `T08a`, `T08b`, `T08c`, `T15a-aggregate`, `T15a-results`, `T15b`, `T15c`, `T15d` |
| 라벨 설명·실행 안내 | `tests/scenarios/README.md`, `tests/scenarios/LABELS_T02_T04.md`, `tests/scenarios/LABELS_T05_T08.md`, `tests/scenarios/LABELS_T15.md`, `tests/scenarios/SETUP_T02_T04.md`, `tests/scenarios/SETUP_T05_T08.md`, `tests/scenarios/SETUP_T15.md`, `tests/scenarios/T01/README.md` | 시험 절차 전체는 `docs/test-plan.md` |
| 확정 거부(E2) | 실행 스크립트는 저장소에 없음(7.4절) | 같은 거부의 자동 시험: `core/tests/test_flow_db.py`의 `test_tally_and_finalize`(409 `FINDINGS_UNREVIEWED`), 계약 쪽: `ledger/tests/test_finalize_e2e.py` |
| Core 단위·DB 시험 | `core/tests/test_flow_db.py`, `core/tests/test_elgamal.py`, `core/tests/test_hash_vectors.py`, `core/tests/test_units.py`, `core/tests/test_mailer.py`, `core/tests/test_sql_parses.py`, `core/tests/test_health.py` | |
| 원장 시험 | `ledger/tests/test_ledger.py`, `ledger/tests/test_gateway_e2e.py`, `ledger/tests/test_findings_e2e.py`, `ledger/tests/test_finalize_e2e.py`, `ledger/tests/test_ethsign.py`, `ledger/tests/check_interface.py`, `ledger/gateway/tests/test_hash_vectors.py` | |
| 규칙 엔진 시험 | `rules/tests/` (`test_engine.py`, `test_admin_audit.py`, `test_chain_audit.py`, `test_tally_elgamal.py`, `test_live_worker.py`, `test_audit_report.py` 등 시험 파일 21개) | |
| 웹 시험 | `web/tests/hash-vectors.test.ts`, `web/tests/elgamal-vectors.test.ts`, `web/tests/trustee.test.ts`, `web/tests/finding-text.test.ts` | |
| CI | `.github/workflows/contracts.yml`, `.github/workflows/core.yml`, `.github/workflows/ledger.yml`, `.github/workflows/rules.yml`, `.github/workflows/web.yml` | |

### 8.11 배포

| 기능 | 파일 | 주요 항목 |
|---|---|---|
| 기본 스택 | `docker-compose.yml` | `db`(PostgreSQL 16.4, `track_commit_timestamp=off`), `core`(`BALLOT_SCHEME=ELGAMAL_ED25519_V1`), `web`(nginx, 유일한 입구), `ledger-gateway`(`--profile mock`: 가짜 게이트웨이) |
| 통합(시연) 스택 | `docker-compose.integration.yml` | `node-commission`, `node-observer`, `node-neutral`, 실제 `ledger-gateway`(`node-neutral`로 전송), `rule-engine`, `audit-agent` |
| 한 번만 실행하는 작업 | `docker-compose.integration.yml` | `chain-init`(`tools/chain_init_job.py`), `contract-build`(solc 0.8.28), `registry-setup`(`tools/registry_setup_job.sh`), `staff-setup`(`app.scripts.create_staff`, 선관위 admin 1개) |
| 기관 복호화 키 생성·등록, 세 기관 복호화 묶음 실행(시연 보조) | `tools/trustees.sh` | `keygen`, `decrypt <election>` |
| 이미지 | `core/Dockerfile`, `web/Dockerfile`, `ledger/gateway/Dockerfile`, `rules/Dockerfile` | |
| 환경 변수 예시 | `.env.example` | 서비스 키(`CORE_KEY`, `RULE_KEY`, `AGENT_KEY`, `GATEWAY_KEY`, `AUDITOR_KEY`), 서명키, 노드 계정 키, `PINNED_NODE_URL`, 배치·구간 설정 |
| 실행 안내 | `docs/deployment.ko.md` | |

---

## 참고 문서

| 문서 | 내용 |
|---|---|
| `docs/deployment.ko.md` | 빌드·설정·실행·공개 방법 |
| `docs/system-design.md` (+ `.ko`) | 처음의 전체 설계안(10-18 기준, 일부 표기는 6.4절 참고) |
| `docs/decisions.md` (+ `.ko`) | 결정 D-01–D-31과 변경 이력 |
| `docs/threat-model.md` | 자산, 위협, 대응, 하지 않는 주장 |
| `docs/test-plan.md` | T01–T16의 절차와 통과 기준, B1 원인 표 |
| `docs/schedule.md` | 마일스톤과 담당별 날짜 |
| `docs/roles/` | 담당별 역할 설계(Core·웹, 원장, 규칙 엔진) |
| `contracts/README.md`, `contracts/CHANGELOG.md` | 인터페이스 공통 규칙, 상태 머신, 감사 규칙, 변경 이력 |
| `contracts/ballot-elgamal.md` | ElGamal 표, 증명, 복호화 조각, R5 검증 규격 |

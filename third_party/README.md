# third_party

`ocudu/` = OCUDU submodule (`https://gitlab.com/ocudu/ocudu.git`), 기준 커밋 `dev@ef6f83ce1c`
(`ef6f83ce1c0eeb2833f14efbf5f290d7c23ae94d`, 2026-09-25 "radio: review radio metrics decorator").
이 안의 코드는 직접 수정하지 않는다. `scripts/build.sh` 가 커밋 일치·무수정 여부를 매번 확인한다.

```bash
git submodule update --init third_party/ocudu   # clone 후 1회
```

기준 커밋 변경은 decision-log 에 먼저 기록한 뒤, `scripts/build.sh` 의 `OCUDU_PIN` 과 submodule 을 같이 올린다.

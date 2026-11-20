# 측정 소스와 Linux 빌드

Ubuntu 24.04.5/aarch64, Linux 6.8.0-47-generic, Clang/LLVM 18.1.3, 컨테이너 CPU 4개·메모리 6 GiB를 사용했다. OCUDU 프로젝트의 Linux 빌드 의존성이 있는 환경에서 아래를 실행한다. 프로젝트 main `f74d43b`에 팀원 PR 다섯 개의 하니스 파일 15개를 더했다. OCUDU 자체는 submodule의 기존 pin `ef6f83c`다. [PR별 파일·버전·SHA-256](source.snapshot.json)

PR 체크아웃의 루트에서 시작하고, 소스와 빌드 디렉터리에는 새 절대 경로를 지정한다.

```sh
export TOOLS="$(pwd)/docs/roles/R3-rlc/deep-coverage"
export SRC=/tmp/ocudu-replay-source
export COV=/tmp/ocudu-replay-coverage
git clone --no-checkout https://github.com/ocudu-fuzz/OCUDU_Fuzz.git "$SRC"
git -C "$SRC" switch --detach f74d43b5efb6c4321ba9122cace919a0b5c2463d
git -C "$SRC" submodule update --init third_party/ocudu
python3 - "$SRC" "$TOOLS/source.snapshot.json" <<'PY'
import hashlib, json, pathlib, shutil, subprocess, sys
repo, spec = map(pathlib.Path, sys.argv[1:])
snapshot = json.loads(spec.read_text())
def git(*args):
    return subprocess.check_output(["git", "-C", repo, *args])
assert git("rev-parse", "HEAD").decode().strip() == snapshot["base_commit"]
assert git("-C", "third_party/ocudu", "rev-parse", "HEAD").decode().strip() == snapshot["ocudu_commit"]
for pr in sorted({row["pr"] for row in snapshot["imports"]}):
    git("fetch", "origin", f"refs/pull/{pr}/head")
for row in snapshot["imports"]:
    data = git("show", row["commit"] + ":" + row["path"])
    assert hashlib.sha256(data).hexdigest() == row["sha256"], row["path"]
    dst = repo / row["path"]
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(data)
shutil.copyfile(spec, repo / "source.snapshot.json")
PY
git -C "$SRC" add -- harness source.snapshot.json
git -C "$SRC" -c user.name=Measurement -c user.email=measurement@localhost commit -m 'Coverage measurement sources'
cd "$SRC"
export OCUDU_FUZZ_EXTRA_LAYERS="$SRC/harness/rlc/um_rx_seq;$SRC/harness/rlc/am_rx;$SRC/harness/mac/ul_rx;$SRC/harness/rlc/am_tx"
OCUDU_FUZZ_SKIP_KNOWN=1 REQUIRE_FIELD_AWARE=ON ASSERT_LEVEL=NONE JOBS=4 \
  BUILD_MODE=coverage BUILD_DIR="$COV" bash scripts/build.sh
```

실측 소스의 로컬 커밋은 `77914fe0442b97afa191b88c91f1ab96e724739c`였다. 위 명령으로 새로 만든 커밋의 ID는 작성 시각·작성자에 따라 달라진다. `collect_deep.py`는 각 실행에서 소스 HEAD가 그 실행의 build_info와 일치하는지 검증한다. 측정에는 원본 OCUDU와 프로젝트의 기존 공통 러너를 사용했다. 커버리지 빌드에서 생성한 22개 하니스 중 14개는 기존 파서, 8개는 추가 경로다.

## OAI 실행

지난주 확인한 고정 OAI 체크아웃과 LLVM 18이 있는 Linux 셸에서 실행한다. `OAI`는 프로젝트 최상위 디렉터리다. [고정 소스](https://github.com/OPENAIRINTERFACE/openairinterface5g/commit/cb98db5b5d2d95c86673821bfc9fa1be9e225b97)

```sh
test "$(git -C "$OAI" rev-parse HEAD)" = cb98db5b5d2d95c86673821bfc9fa1be9e225b97
bash "$TOOLS/oai-paired/oai-paired.sh" "$OAI" "$TOOLS/oai-paired/oai-paired.c" /tmp/oai-paired-new
```

세 조건마다 새 프로세스·새 프로파일을 사용한다. 전달 횟수 또는 payload가 예상값과 다르면 프로그램이 실패한다. 원본 로그와 JSON export·프로파일은 지정한 출력 디렉터리에 남는다.

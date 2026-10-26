// 코퍼스 검증 도구 (owner: R2): 시드 디렉터리의 각 파일을 mac_resolve + mutate로 통과시켜
// (a) resolve가 첫 subheader R/F/LCID를 찾고 (b) mutate가 결정론적이며 크래시 없이 도는지 확인.
// 사용: ./corpus_check <schema.json> <seed_dir>
#include "ocudu_mutate/mutate.h"
#include "ocudu_mutate_mac/mac_resolve.h"

#include <cstdio>
#include <dirent.h>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

using namespace ocudu_mutate;

static std::vector<uint8_t> read_file(const std::string& p)
{
  std::ifstream f(p, std::ios::binary);
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

int main(int argc, char** argv)
{
  if (argc < 3) { std::printf("usage: corpus_check <schema.json> <seed_dir>\n"); return 2; }
  std::ifstream sf(argv[1]);
  std::stringstream ss; ss << sf.rdbuf();
  Schema mac = make_mac_schema(ss.str());

  DIR* d = opendir(argv[2]);
  if (!d) { std::printf("dir 못 엶: %s\n", argv[2]); return 2; }

  int files = 0, fail = 0;
  struct dirent* e;
  while ((e = readdir(d)) != nullptr) {
    std::string name = e->d_name;
    if (name.size() < 4 || name.substr(name.size() - 4) != ".bin") continue;
    std::string path = std::string(argv[2]) + "/" + name;
    std::vector<uint8_t> pdu = read_file(path);
    ++files;

    // (a) resolve: 첫 subheader R/F/LCID 존재
    auto rf = mac.resolve(pdu.data(), pdu.size());
    bool rflcid = false;
    for (auto& r : rf) if (r.name == "LCID" && r.bit_offset == 2) rflcid = true;
    // (b) mutate 결정론 + 무크래시 (seed 2개)
    auto run = [&](uint64_t seed) {
      std::vector<uint8_t> b = pdu; b.resize(pdu.size() + 512);
      Rng rng(seed);
      size_t n = mutate(b.data(), pdu.size(), pdu.size() + 512, mac, rng);
      b.resize(n); return b;
    };
    bool det = (run(42) == run(42));

    bool ok = rflcid && det;
    if (!ok) ++fail;
    std::printf("  %-32s len=%-4zu resolved=%-3zu %s%s\n", name.c_str(), pdu.size(), rf.size(),
                rflcid ? "R/F/LCID✓ " : "NO-LCID ", det ? "det✓" : "DET-FAIL");
  }
  closedir(d);
  std::printf("\ncorpus_check: %d files, %d fail\n", files, fail);
  return fail ? 1 : 0;
}

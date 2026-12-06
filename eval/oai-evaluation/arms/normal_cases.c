/* Coverage benchmarking over 2,304 ordinary UM/SN12 fixtures. */
#include "nr_rlc_entity.h"
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum shape { REJECTED, FULL, FIRST, LAST };
static uint64_t trials, counts[4], delivered, first_reassembled, mismatches;

struct observation {
  unsigned n;
  int length;
  unsigned char bytes[2];
};

static void observe(void *ctx, nr_rlc_entity_t *entity, char *data, int size)
{
  struct observation *o = ctx;
  (void)entity;
  ++o->n;
  o->length = size;
  if (size > 0 && size <= 2) memcpy(o->bytes, data, (size_t)size);
}

static void finish(void)
{
  fprintf(stderr, "ARM_OBS %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
          " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
          trials, counts[REJECTED], counts[FULL], counts[FIRST], counts[LAST],
          delivered, first_reassembled, mismatches);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
  (void)argc; (void)argv;
  return atexit(finish);
}

static enum shape ordinary_fixture(const uint8_t *in, size_t size)
{
  if (size == 2 && in[0] == 0) return FULL;
  if (size == 3 && in[0] == 0x40 && in[1] < 4) return FIRST;
  if (size == 5 && in[0] == 0x80 && in[1] < 4 && in[2] == 0 && in[3] == 1) return LAST;
  return REJECTED;
}

int LLVMFuzzerTestOneInput(const uint8_t *in, size_t size)
{
  ++trials;
  enum shape shape = ordinary_fixture(in, size);
  ++counts[shape];
  if (shape == REJECTED) return -1;
  /* Match ordinary fixture bytes exactly. No arbitrary buffer reaches OAI. */
  uint8_t sn = shape == FULL ? 0 : in[1], payload = in[size - 1];
  uint8_t full[] = {0, payload};
  uint8_t first[] = {0x40, sn, shape == LAST ? 'A' : payload};
  uint8_t last[] = {0x80, sn, 0, 1, payload};
  struct observation obs = {0};
  nr_rlc_entity_t *um = new_nr_rlc_entity_um(65536, 65536, observe, &obs, 50, 12);
  um->set_time(um, 1);
  if (shape == FULL) {
    um->recv_pdu(um, (char *)full, sizeof full);
  } else {
    um->recv_pdu(um, (char *)first, sizeof first);
    if (shape == LAST) um->recv_pdu(um, (char *)last, sizeof last);
  }
  um->set_time(um, 51);
  um->delete_entity(um);
  if (obs.n > 0) ++delivered;
  int correct;
  if (shape == FIRST) correct = obs.n == 0;
  else if (shape == FULL) correct = obs.n == 1 && obs.length == 1 && obs.bytes[0] == payload;
  else correct = obs.n == 1 && obs.length == 2 && obs.bytes[0] == 'A' && obs.bytes[1] == payload;
  if (!correct) ++mismatches;
  if (shape == LAST && correct && !first_reassembled) first_reassembled = trials;
  return 0;
}

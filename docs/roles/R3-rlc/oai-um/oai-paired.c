#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "nr_rlc_entity.h"

struct observation {
    unsigned calls;
    bool data_ok;
};

static void observe(void *context, nr_rlc_entity_t *entity, char *data, int length)
{
    (void)entity;
    struct observation *result = context;
    ++result->calls;
    result->data_ok = result->data_ok && length == 4 && memcmp(data, "ABCD", 4) == 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    bool full = strcmp(argv[1], "full") == 0;
    bool split = strcmp(argv[1], "split") == 0;
    bool empty = strcmp(argv[1], "setup") == 0;
    if (!(full || split || empty)) return 2;
    struct observation observed = {0, true};
    nr_rlc_entity_t *um = new_nr_rlc_entity_um(65536, 65536, observe, &observed, 50, 12);
    um->set_time(um, 1);
    char unsplit[] = {0, 'A', 'B', 'C', 'D'};
    char first[] = {0x40, 0, 'A', 'B'};
    char last[] = {(char)0x80, 0, 0, 2, 'C', 'D'};
    if (full) um->recv_pdu(um, unsplit, sizeof unsplit);
    if (split) {
        um->recv_pdu(um, first, sizeof first);
        if (observed.calls != 0) {
            um->delete_entity(um);
            return 1;
        }
        um->recv_pdu(um, last, sizeof last);
    }
    bool passed = observed.calls == (empty ? 0U : 1U) && observed.data_ok;
    um->set_time(um, 51);
    um->delete_entity(um);
    passed = passed && observed.calls == (empty ? 0U : 1U) && observed.data_ok;
    printf("%s callbacks=%u payload_match=%s result=%s\n", argv[1], observed.calls,
           empty ? "n/a" : (observed.data_ok ? "yes" : "no"), passed ? "pass" : "fail");
    return passed ? 0 : 1;
}

// Fixed, offline OAI UM SN12 regression. See run.sh for the pinned receive path.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nr_rlc_ue_manager.h"
#include "LOG/log.h"

static nr_rlc_ue_manager_t *nr_rlc_ue_manager;
static unsigned now;
static uint64_t get_nr_rlc_current_time(void) { return now; }
#define T(...) ((void)0)
#define LOG_I(...) ((void)0)
#define AssertFatal(ok, ...) assert(ok)
#include "dispatch.inc"

enum { LCID = 4, DRB = 1 };
struct endpoint {
    uint16_t id;
    char tag;
    nr_rlc_entity_t *entity;
    unsigned count;
};

static void deliver(void *ctx, nr_rlc_entity_t *entity, char *data, int size)
{
    struct endpoint *ep = ctx;
    assert(entity == ep->entity);
    assert(size > 0 && size <= 4);
    printf("OBS %c %u %u ", ep->tag, ep->id, now);
    for (int i = 0; i < size; ++i) printf("%02x", (unsigned char)data[i]);
    putchar('\n');
    ++ep->count;
}

static void attach(struct endpoint *ep)
{
    nr_rlc_manager_lock(nr_rlc_ue_manager);
    nr_rlc_ue_t *ue = nr_rlc_manager_get_ue(nr_rlc_ue_manager, ep->id);
    ep->entity = new_nr_rlc_entity_um(65536, 65536, deliver, ep, 50, 12);
    nr_rlc_ue_add_drb_rlc_entity(ue, DRB, ep->entity);
    ue->lcid2rb[LCID-1] = (nr_lcid_rb_t){.type = NR_LCID_DRB, .choice.drb_id = DRB};
    nr_rlc_manager_unlock(nr_rlc_ue_manager);
}

static void receive(const struct endpoint *target, unsigned at, uint8_t *data, size_t size)
{
    assert(at >= now);
    now = at;
    nr_rlc_data_ind_t indication = {.ch = LCID, .buf = data, .len = size};
    nr_mac_rlc_data_ind(0, target->id, true, &indication, 1);
}

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    const char *mode = argv[1];
    bool solo = strcmp(mode, "solo") == 0, idle = strcmp(mode, "idle") == 0;
    bool complete = strcmp(mode, "complete") == 0, missing = strcmp(mode, "missing") == 0;
    bool duplicate = strcmp(mode, "duplicate") == 0;
    bool rejected = strcmp(mode, "rejected") == 0;
    if (!(solo || idle || complete || missing || duplicate || rejected)) return 2;
    bool swapped = strcmp(argv[2], "swapped") == 0;
    if (!swapped && strcmp(argv[2], "ordinary") != 0) return 2;
    struct endpoint a = {.id = swapped ? 102 : 101, .tag = 'A'};
    struct endpoint b = {.id = swapped ? 101 : 102, .tag = 'B'};
    nr_rlc_ue_manager = new_nr_rlc_ue_manager(NR_RLC_OP_MODE_MONO_GNB);
    if (!solo && !swapped) attach(&a);
    attach(&b);
    if (!solo && swapped) attach(&a);

    uint8_t b_full[] = {0, 'b'}, b_first[] = {0x40, 0, 'B', '1'};
    uint8_t b_last[] = {0x80, 0, 0, 2, 'B', '2'}, b_final[] = {0, 'z'};
    uint8_t a_first[] = {0x40, 0, 'A', '1'}, a_last[] = {0x80, 0, 0, 2, 'A', '2'};
    uint8_t a_tail_after_gap[] = {0x80, 0, 0, 4, 'A', '3'}, a_final[] = {0, 'a'};
    bool active_a = !solo && !idle;
    receive(&b, 1, b_full, sizeof b_full);
    if (active_a && !rejected) receive(&a, 2, a_first, sizeof a_first);
    receive(&b, 3, b_first, sizeof b_first);
    if (rejected) {
        uint8_t header_without_payload[] = {0};
        nr_rlc_statistics_t before, after;
        a.entity->get_stats(a.entity, &before);
        receive(&a, 4, header_without_payload, sizeof header_without_payload);
        a.entity->get_stats(a.entity, &after);
        printf("AREJECT %u %u %u\n", before.rxpdu_dd_pkts, after.rxpdu_dd_pkts, a.count);
    }
    if (duplicate) receive(&a, 4, a_first, sizeof a_first);
    if (missing) receive(&a, 5, a_tail_after_gap, sizeof a_tail_after_gap);
    if (complete || duplicate) receive(&a, 5, a_last, sizeof a_last);
    receive(&b, 6, b_last, sizeof b_last);
    if (active_a) receive(&a, 60, a_final, sizeof a_final);
    receive(&b, 61, b_final, sizeof b_final);

    nr_rlc_statistics_t stat;
    b.entity->get_stats(b.entity, &stat);
    printf("BSTATS %u %u\n", stat.rxpdu_pkts, stat.rxpdu_bytes);
    nr_rlc_manager_lock(nr_rlc_ue_manager);
    if (!solo) nr_rlc_manager_remove_ue(nr_rlc_ue_manager, a.id);
    nr_rlc_manager_remove_ue(nr_rlc_ue_manager, b.id);
    nr_rlc_manager_unlock(nr_rlc_ue_manager);
    return 0;
}

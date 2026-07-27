/*
 * necp_race_trigger.h — NECP flow-registration UAF race TRIGGER (header)
 *
 * Target: iOS 26.5.2 (23F84), iPhone18,2 / iPhone17,2, kernelcache.release.v54
 *
 * STATUS: TRIGGER, not exploit. See necp_race_trigger.c top comment for the full
 * caveat. On a production PAC + kalloc_type build this will NOT leak without a
 * heap groom; it surfaces the UAF only under KASAN or on a dev-fused build.
 *
 * Selectors verified against ../decomp/necp_client_action.c this session:
 *   NECP_CLIENT_ACTION_REMOVE_FLOW          = 0x12
 *   NECP_CLIENT_ACTION_GET_FLOW_STATISTICS  = 0x1b
 */
#ifndef NECP_RACE_TRIGGER_H
#define NECP_RACE_TRIGGER_H

#include <stdint.h>
#include <sys/cdefs.h>

__BEGIN_DECLS

/* Volatile counters — read by the UI wrapper for display. */
extern volatile unsigned long g_read_attempts;
extern volatile unsigned long g_read_success;
extern volatile unsigned long g_read_einval;
extern volatile unsigned long g_read_other;
extern volatile unsigned long g_anomaly;
extern volatile int g_race_done;

/*
 * race_run_for_seconds(seconds)
 *   Opens /dev/necp, sets up a flow (if add_flow ABI captured — see TODO in .c),
 *   spawns reader + remover threads, runs for `seconds`, joins, closes.
 *   Returns 0 on clean start, -1 on fd open failure (most likely cause: the app
 *   lacks the private necp entitlement -> EPERM at the MACF gate ae9a804).
 */
int race_run_for_seconds(int seconds);

/* Non-blocking poll for completion (used by UI timer). */
int race_is_done(void);

__END_DECLS

#endif

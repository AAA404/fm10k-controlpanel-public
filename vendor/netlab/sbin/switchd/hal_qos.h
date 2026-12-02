#ifndef SWITCHD_HAL_QOS_H
#define SWITCHD_HAL_QOS_H

#include <stdbool.h>

/* Synchronize all eight FM_MTU_LIST (FM10000_MTU_TABLE) entries to the maximum
 * configured user-port FM_PORT_MAX_FRAME_SIZE and recalculate auto-pause
 * watermarks when FM_MTU_LIST changes. When reapply_overrides is true, active
 * direct watermark overrides tracked by hal_qos are replayed afterward. */
int hal_qos_sync_mtu_table(int sw, bool reapply_overrides);

#endif

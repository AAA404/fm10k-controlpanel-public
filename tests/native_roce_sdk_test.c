/* Exercise the production SDK adapter without initializing any device. */
#include "../vendor/netlab/sbin/switchd/hal_qos.c"
#include <assert.h>

static fm_uint32 actual_map[8];
static fm_uint32 actual_dscp[64];
static fm_uint32 mtu_table[8];
static fm_int port_max_frame[30];
static fm_uint32 port_swpri_source[30];
static fm_bool port_swpri_dscp_pref[30];
static fm_uint32 port_def_pri[30], port_def_swpri[30];
static int cardinal_count = 30, writes, auto_pause_recalcs, fail_read, fail_after_write, drop_write;
static fm_bool automatic = TRUE;
static fm_uint32 pause_on, pause_off;
static int multiple_destinations;
static fm_uint32 pc3_smp = 2;
static fm_uint64 shared_smp_pause_cfg[2];

static void recalculate_auto_pause_watermarks(void) {
    fm_uint32 max_mtu = 0;
    for (int i = 0; i < 8; i++)
        if (mtu_table[i] > max_mtu) max_mtu = mtu_table[i];
    if (!max_mtu) max_mtu = 16383;
    /* Exact IES 4.3.2 GetWmParamsLossless formula (192B segments, 49152B pause buffer). */
    fm_uint32 global_this_smp = (24576U - 256U) / 2U;
    fm_uint32 overshoot = ((fm_uint32)cardinal_count * max_mtu + 191U) / 192U;
    fm_uint32 shared_smp_wm = global_this_smp - overshoot;
    fm_uint32 pause_buf_segs = 49152U / 192U;
    fm_uint32 on_segs = shared_smp_wm - (fm_uint32)cardinal_count * pause_buf_segs;
    pause_on = on_segs * 192U;
    pause_off = (on_segs / 2U) * 192U;
    auto_pause_recalcs++;
}

void nl_log_write(nl_log_level level, const char *file, int line, const char *format, ...) {
    (void)level; (void)file; (void)line; (void)format;
}
void hal_pfc_watchdog_get(int sw, int port, hal_pfc_wd_status *status) {
    (void)sw; (void)port; if (status) memset(status, 0, sizeof(*status));
}
bool nl_ifid_is_user_port(int port) { return port >= 1 && port <= 24; }
fm_status fmGetLogicalPortAttribute(fm_int sw, fm_int port, fm_int attr, void *out) {
    assert(!sw && port == 13 && attr == FM_LPORT_DEST_MASK);
    fm_portmask *mask = out;
    mask->maskWord[0] = (1U << 20) | (multiple_destinations ? 1U << 21 : 0);
    return FM_OK;
}
fm_status fmReadUncachedUINT64Mult(fm_int sw, fm_uint reg, fm_int n, fm_uint64 *out) {
    assert(!sw && n == 2);
    if (fail_read) return FM_FAIL;
    if (reg == 0xE60910U) {
        out[0] = shared_smp_pause_cfg[0];
        out[1] = shared_smp_pause_cfg[1];
        return FM_OK;
    }
    assert(reg == 0xE61400U + 4U * 20);
    out[0] = (fm_uint64)0x1234 << 48; out[1] = (fm_uint64)10 << 32;
    return FM_OK;
}
fm_status fmReadUncachedUINT32(fm_int sw, fm_uint reg, fm_uint32 *out) {
    assert(!sw && (reg == 0xE612C0U + 20 || reg == 0xE60800U + 20));
    *out = reg == 0xE60800U + 20 ? 8 : 2;
    return FM_OK;
}
fm_status fmGetPortQOS(fm_int sw, fm_int port, fm_int attr, fm_int index, void *out) {
    assert(!sw && port == 13);
    if (fail_read) return FM_FAIL;
    switch (attr) {
    case FM_QOS_PC_RXMP_MAP:
        assert(index == 3);
        *(fm_uint32 *)out = pc3_smp;
        return FM_OK;
    case FM_QOS_TX_TC_USAGE:
        assert(index == 3 || index == 7);
        *(fm_uint32 *)out = index == 7 ? 192 : 0;
        return FM_OK;
    case FM_QOS_RX_SMP_USAGE:
        *(fm_uint32 *)out = 0;
        return FM_OK;
    case FM_QOS_TC_PC_MAP:
        *(fm_uint32 *)out = 3;
        return FM_OK;
    case FM_QOS_SHARED_PAUSE_ENABLE:
        /* Simulate the IES 4.3.2 bug: shifts by logical port (13) instead of physPort (20). */
        *(fm_uint32 *)out = (fm_uint32)(((shared_smp_pause_cfg[0] >> port) & 1ULL) |
                                        (((shared_smp_pause_cfg[1] >> port) & 1ULL) << 1));
        return FM_OK;
    default:
        assert(false);
    }
}

fm_status fmSetPortQOS(fm_int sw, fm_int port, fm_int attr, fm_int index, void *value) {
    assert(!sw && port == 13 && attr == FM_QOS_PC_RXMP_MAP && index == 3);
    writes++;
    if (!drop_write) pc3_smp = *(fm_uint32 *)value;
    return fail_after_write ? FM_FAIL : FM_OK;
}

fm_status fmGetCardinalPortList(fm_int sw, fm_int *count, fm_int *ports, fm_int capacity) {
    assert(sw == 0 && capacity >= cardinal_count);
    *count = cardinal_count;
    for (int i = 0; i < *count; i++) ports[i] = i;
    return FM_OK;
}
fm_status fmGetPortAttribute(fm_int sw, fm_int port, fm_int attr, void *out) {
    assert(sw == 0 && port >= 0 && port < 30);
    switch (attr) {
    case FM_PORT_MAX_FRAME_SIZE: *(fm_int *)out = port_max_frame[port]; return FM_OK;
    case FM_PORT_SWPRI_SOURCE: *(fm_uint32 *)out = port_swpri_source[port]; return FM_OK;
    case FM_PORT_SWPRI_DSCP_PREF: *(fm_bool *)out = port_swpri_dscp_pref[port]; return FM_OK;
    case FM_PORT_DEF_PRI: *(fm_uint32 *)out = port_def_pri[port]; return FM_OK;
    case FM_PORT_DEF_SWPRI: *(fm_uint32 *)out = port_def_swpri[port]; return FM_OK;
    case FM_PORT_RX_PAUSE: *(fm_bool *)out = FALSE; return FM_OK;
    case FM_PORT_RX_CLASS_PAUSE: *(fm_uint32 *)out = 8; return FM_OK;
    case FM_PORT_TX_PAUSE_MODE: *(fm_uint32 *)out = FM_PORT_TX_PAUSE_CLASS_BASED; return FM_OK;
    case FM_PORT_TX_CLASS_PAUSE: *(fm_uint32 *)out = 8; return FM_OK;
    case FM_PORT_SMP_LOSSLESS_PAUSE: *(fm_uint32 *)out = 2; return FM_OK;
    case FM_PORT_TX_PAUSE: *(fm_uint32 *)out = 65535; return FM_OK;
    case FM_PORT_TX_PAUSE_RESEND_TIME: *(fm_uint32 *)out = 12538; return FM_OK;
    default: assert(false);
    }
}
fm_status fmSetPortAttribute(fm_int sw, fm_int port, fm_int attr, void *value) {
    assert(sw == 0 && port >= 1 && port <= 24);
    switch (attr) {
    case FM_PORT_DEF_PRI: port_def_pri[port] = *(fm_uint32 *)value; return FM_OK;
    case FM_PORT_DEF_SWPRI: port_def_swpri[port] = *(fm_uint32 *)value; return FM_OK;
    case FM_PORT_SWPRI_DSCP_PREF: port_swpri_dscp_pref[port] = *(fm_bool *)value; return FM_OK;
    case FM_PORT_SWPRI_SOURCE: port_swpri_source[port] = *(fm_uint32 *)value; return FM_OK;
    default: assert(false);
    }
}
fm_status fmGetSwitchAttribute(fm_int sw, fm_int attr, void *out) {
    assert(sw == 0 && attr == FM_MTU_LIST);
    fm_mtuEntry *entry = out;
    assert(entry->index < 8);
    entry->mtu = mtu_table[entry->index];
    return FM_OK;
}
fm_status fmSetSwitchAttribute(fm_int sw, fm_int attr, void *value) {
    assert(sw == 0 && attr == FM_MTU_LIST);
    fm_mtuEntry *entry = value;
    assert(entry->index < 8 && entry->mtu <= 16383);
    if (!drop_write) mtu_table[entry->index] = entry->mtu;
    return fail_after_write ? FM_FAIL : FM_OK;
}
fm_status fmGetSwitchQOS(fm_int sw, fm_int attr, fm_int index, void *out) {
    assert(sw == 0);
    if (fail_read) return FM_FAIL;
    switch (attr) {
    case FM_AUTO_PAUSE_MODE: *(fm_bool *)out = automatic; break;
    case FM_QOS_PRIV_WM: *(fm_uint32 *)out = 4669440; break;
    case FM_QOS_SHARED_PAUSE_ON_WM: *(fm_uint32 *)out = pause_on; break;
    case FM_QOS_SHARED_PAUSE_OFF_WM: *(fm_uint32 *)out = pause_off; break;
    case FM_QOS_TC_SMP_MAP: *(fm_uint32 *)out = actual_map[index]; break;
    case FM_QOS_DSCP_SWPRI_MAP: assert(index >= 0 && index < 64); *(fm_uint32 *)out = actual_dscp[index]; break;
    default: assert(false);
    }
    return FM_OK;
}
fm_status fmSetSwitchQOS(fm_int sw, fm_int attr, fm_int index, void *value) {
    assert(sw == 0);
    if (attr == FM_AUTO_PAUSE_MODE) {
        assert(index == 0 && *(fm_bool *)value == TRUE);
        recalculate_auto_pause_watermarks();
        return FM_OK;
    }
    if (attr == FM_QOS_DSCP_SWPRI_MAP) {
        assert(index >= 0 && index < 64);
        writes++;
        if (!drop_write) actual_dscp[index] = *(fm_uint32 *)value;
        return fail_after_write ? FM_FAIL : FM_OK;
    }
    assert(attr == FM_QOS_TC_SMP_MAP && index >= 0 && index < 8);
    writes++;
    if (!drop_write) actual_map[index] = *(fm_uint32 *)value;
    return fail_after_write ? FM_FAIL : FM_OK;
}

int main(void) {
    for (int i = 0; i < 8; i++) {
        actual_map[i] = FM_QOS_TC_SMP_0;
        mtu_table[i] = 16383; /* Real IES 4.3.2 FM10000_MTU_TABLE boot default. */
    }
    for (int p = 0; p < 30; p++) port_max_frame[p] = 1540;
    recalculate_auto_pause_watermarks();
    assert(pause_on == 368640 && pause_off == 184320);

    /* Unsynchronized 16383-byte boot MTU table must fail readiness until synced. */
    assert(hal_qos_roce_buffer_ready(0) != FM_OK);
    int recalcs_before = auto_pause_recalcs;
    assert(hal_qos_sync_mtu_table(0, false) == FM_OK);
    assert(auto_pause_recalcs == recalcs_before + 1);
    for (int i = 0; i < 8; i++) assert(mtu_table[i] == 1540);
    assert(pause_on == 813888 && pause_off == 406848);
    assert(!hal_qos_roce_buffer_ready(0));
    /* Repeat sync with unchanged MTU is a fast no-op. */
    assert(hal_qos_sync_mtu_table(0, false) == FM_OK && auto_pause_recalcs == recalcs_before + 1);

    /* Raising a port to 9216B jumbo MTU (max_frame=9240) invalidates until synced. */
    port_max_frame[1] = 9240;
    assert(hal_qos_roce_buffer_ready(0) != FM_OK);
    assert(hal_qos_sync_mtu_table(0, false) == FM_OK);
    for (int i = 0; i < 8; i++) assert(mtu_table[i] == 9240);
    assert(pause_on == 582912 && pause_off == 291456);
    assert(!hal_qos_roce_buffer_ready(0));

    /* Lowering back to 1540B and enabling TC3->SMP1 auto-syncs FM_MTU_LIST. */
    port_max_frame[1] = 1540;
    assert(!hal_qos_tc_smp_set(0, 3, 1));
    for (int i = 0; i < 8; i++) assert(mtu_table[i] == 1540);
    assert(pause_on == 813888 && pause_off == 406848);

    int value = -1;
    assert(!hal_qos_tc_smp_get(0, 3, &value) && value == 1);
    assert(!hal_qos_tc_smp_set(0, 3, 0));
    fail_after_write = 1;
    assert(hal_qos_tc_smp_set(0, 3, 1) == FM_FAIL);
    assert(actual_map[3] == FM_QOS_TC_SMP_1); /* engine must compensate */
    fail_after_write = 0;
    assert(!hal_qos_tc_smp_set(0, 3, 0));
    drop_write = 1;
    assert(hal_qos_tc_smp_set(0, 3, 1) != FM_OK);
    drop_write = 0;
    int before = writes;
    automatic = FALSE;
    assert(hal_qos_tc_smp_set(0, 3, 1) != FM_OK && writes == before);
    automatic = TRUE;
    pause_on = 6291264; /* lossy defaults are not valid PFC thresholds */
    assert(hal_qos_tc_smp_set(0, 3, 1) != FM_OK && writes == before);
    pause_on = pause_off;
    assert(hal_qos_roce_buffer_ready(0) != FM_OK);
    recalculate_auto_pause_watermarks();
    cardinal_count = 31;
    assert(hal_qos_roce_buffer_ready(0) != FM_OK);
    cardinal_count = 30;
    fail_read = 1;
    assert(hal_qos_tc_smp_get(0, 3, &value) == FM_FAIL);
    assert(hal_qos_tc_smp_set(0, 3, 1) == FM_FAIL && writes == before);
    fail_read = 0;
    assert(!hal_qos_dscp_set(0, 26, 3) && !hal_qos_dscp_set(0, 48, 6));
    int dscp[64];
    assert(hal_qos_dscp_list(0, dscp) == 64 && dscp[26] == 3 && dscp[48] == 6 && dscp[0] == 0);
    before = writes;
    assert(hal_qos_dscp_set(0, 64, 3) != FM_OK && hal_qos_dscp_set(0, 26, 16) != FM_OK && writes == before);
    drop_write = 1;
    assert(hal_qos_dscp_set(0, 26, 5) != FM_OK && actual_dscp[26] == 3);
    drop_write = 0; fail_after_write = 1;
    assert(hal_qos_dscp_set(0, 26, 5) != FM_OK && actual_dscp[26] == 5);
    fail_after_write = 0; fail_read = 1;
    assert(hal_qos_dscp_list(0, dscp) < 0);
    fail_read = 0;

    /* [PFC-H2] DSCP trust must exclude FM_PORT_SWPRI_VPRI1 so tagged non-IP frames cannot leak. */
    assert(!hal_qos_interface_set(0, 13, HAL_QOS_TRUST_DSCP, 0));
    assert(port_swpri_source[13] == (FM_PORT_SWPRI_DSCP | FM_PORT_SWPRI_ISL_TAG));
    assert(!(port_swpri_source[13] & FM_PORT_SWPRI_VPRI1));
    assert(port_swpri_dscp_pref[13] == TRUE);
    hal_qos_interface_entry iface = {0};
    assert(!hal_qos_interface_get(0, 13, &iface) && iface.trust_mode == HAL_QOS_TRUST_DSCP);
    /* Legacy DSCP|VPRI1 state must not read back as DSCP so drift repair rewrites it. */
    port_swpri_source[13] = FM_PORT_SWPRI_DSCP | FM_PORT_SWPRI_VPRI1 | FM_PORT_SWPRI_ISL_TAG;
    assert(!hal_qos_interface_get(0, 13, &iface) && iface.trust_mode != HAL_QOS_TRUST_DSCP);

    /* [PFC-M1] Direct CM_SHARED_SMP_PAUSE_CFG read when logical (13) != physical (20). */
    shared_smp_pause_cfg[0] = (1ULL << 13); /* stale/unrelated logical-bit noise */
    shared_smp_pause_cfg[1] = (1ULL << 20); /* real SMP1 enable on physical port 20 */
    hal_qos_flow_control_entry flow = {0};
    assert(!hal_qos_flow_control_get(0, 13, &flow));
    assert(flow.shared_pause_enable_mask == 2);

    assert(!hal_qos_pause_state_get(0, &flow) && flow.pause_state_status == 0);
    assert(flow.rx_pause_quanta[3] == 0x1234 && flow.rx_pause_quanta[6] == 10);
    assert(flow.paused_class_mask == 0x48 && flow.generated_smp_pause_mask == 2 && flow.cnp_tc_usage == 192);
    assert(flow.rx_class_mask_hardware == 8);
    fail_read = 1;
    assert(hal_qos_pause_state_get(0, &flow) != 0 && flow.paused_class_mask == -1 && flow.rx_pause_quanta[3] == -1);
    fail_read = 0; multiple_destinations = 1;
    assert(hal_qos_pause_state_get(0, &flow) != 0);
    assert(!hal_qos_pfc_pc3_smp_set(0, 13, 1) && pc3_smp == 1);
    drop_write = 1;
    assert(hal_qos_pfc_pc3_smp_set(0, 13, 2) != FM_OK && pc3_smp == 1);
    drop_write = 0; fail_after_write = 1;
    assert(hal_qos_pfc_pc3_smp_set(0, 13, 2) == FM_FAIL && pc3_smp == 2);
    fail_after_write = 0;
    assert(!hal_qos_pfc_pc3_smp_set(0, 13, 0) && pc3_smp == 0); /* exact compensation */
    before = writes;
    assert(hal_qos_pfc_pc3_smp_set(0, 13, 3) != FM_OK && before == writes);
    puts("RoCE SDK MTU sync, DSCP isolation, shared-pause physPort guard, and write gating passed");
    return 0;
}

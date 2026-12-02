"""Focused C-level unit tests for audited native daemon fixes."""
from pathlib import Path
import json
import os
import re
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def extract_c_function(source: str, signature_prefix: str) -> str:
    idx = source.index(signature_prefix)
    start = source.rfind("\n", 0, idx) + 1
    brace = source.index("{", start)
    depth = 1
    pos = brace + 1
    while depth:
        depth += (source[pos] == "{") - (source[pos] == "}")
        pos += 1
    return source[start:pos]


def test_mgmtd_routes_allow_bpdu_guard_clear_for_panel_user(tmp_path):
    routes_src = (ROOT / "vendor/netlab/sbin/mgmtd/routes.c").read_text()
    fn = extract_c_function(routes_src, "bool mgmtd_panel_request_allowed(")
    probe = tmp_path / "mgmtd_routes_probe.c"
    binary = tmp_path / "mgmtd_routes_probe"
    probe.write_text(
        """
        #ifndef _GNU_SOURCE
        #define _GNU_SOURCE
        #endif
        #include <assert.h>
        #include <stdbool.h>
        #include <stdint.h>
        #include <string.h>
        #include <sys/types.h>
        #include <pwd.h>
        typedef uint16_t u16;
        typedef struct { uid_t peer_uid; } nl_conn;
        typedef struct { u16 daemon_id; u16 method; } mgmtd_route;
        enum {
            NL_DAEMON_CONFIGD = 1,
            NL_DAEMON_SWITCHD = 5,
            NL_DAEMON_STPD = 16,
            NL_CONFIGD_PANEL_VALIDATE = 100,
            NL_CONFIGD_PANEL_RECOVER = 106,
            NL_SWITCHD_DYNAMIC_MAC_CLEAR = 53,
            NL_SWITCHD_FM10K_FAN_MANUAL = 132,
            NL_SWITCHD_FM10K_EYE_CONTROL = 137,
            NL_STPD_SHOW_MONITOR = 1,
            NL_STPD_CLEAR_BPDU_GUARD = 2,
            NL_STPD_SHOW_STATE = 3,
            NL_STPD_RELOAD = 4,
        };
        static struct passwd fake_pw = { .pw_name = "fm10k-web", .pw_uid = 999 };
        static int fake_getpwnam_r(const char *name, struct passwd *pwd,
                                   char *buf, size_t buflen, struct passwd **result) {
            (void)buf; (void)buflen;
            if (strcmp(name, "fm10k-web") == 0) {
                *pwd = fake_pw;
                *result = pwd;
                return 0;
            }
            *result = NULL;
            return 0;
        }
        #define getpwnam_r fake_getpwnam_r
        """
        + fn
        + """
        int main(void) {
            nl_conn web = { .peer_uid = 999 };
            nl_conn other = { .peer_uid = 1000 };
            nl_conn root = { .peer_uid = 0 };
            mgmtd_route clear_guard = { .daemon_id = NL_DAEMON_STPD, .method = NL_STPD_CLEAR_BPDU_GUARD };
            mgmtd_route stpd_reload = { .daemon_id = NL_DAEMON_STPD, .method = NL_STPD_RELOAD };
            assert(mgmtd_panel_request_allowed(&web, &clear_guard));
            assert(!mgmtd_panel_request_allowed(&web, &stpd_reload));
            assert(!mgmtd_panel_request_allowed(&other, &clear_guard));
            assert(!mgmtd_panel_request_allowed(&root, &clear_guard));
            fake_pw.pw_uid = 0;
            assert(!mgmtd_panel_request_allowed(&root, &clear_guard));
            return 0;
        }
        """
    )
    subprocess.run(["cc", "-std=c11", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", str(probe), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True, timeout=5)


def test_mgmtd_audit_filters_view_polls_and_rotates(tmp_path):
    mgmtd_src = (ROOT / "vendor/netlab/sbin/mgmtd/main.c").read_text()
    path_fn = extract_c_function(mgmtd_src, "static void mgmtd_audit_log_path(")
    filter_fn = extract_c_function(mgmtd_src, "static bool should_audit_request(")
    audit_fn = extract_c_function(mgmtd_src, "static void audit_request(")
    probe = tmp_path / "mgmtd_audit_probe.c"
    binary = tmp_path / "mgmtd_audit_probe"
    probe.write_text(
        """
        #ifndef _GNU_SOURCE
        #define _GNU_SOURCE
        #endif
        #include <assert.h>
        #include <fcntl.h>
        #include <stdbool.h>
        #include <stdint.h>
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #include <sys/stat.h>
        #include <time.h>
        #include <unistd.h>
        typedef uint16_t u16;
        typedef uint32_t u32;
        typedef uint64_t u64;
        typedef int32_t s32;
        #define MGMTD_AUDIT_LOG "/tmp/unused-mgmtd-audit.log"
        #define MGMTD_AUDIT_LOG_MAX_BYTES 256UL
        typedef enum {
            MGMTD_ACCESS_VIEW = 0,
            MGMTD_ACCESS_CONFIG,
            MGMTD_ACCESS_COMMIT,
            MGMTD_ACCESS_CLEAR,
            MGMTD_ACCESS_ADMIN,
        } mgmtd_access;
        typedef struct {
            uid_t peer_uid;
            gid_t peer_gid;
            pid_t peer_pid;
            bool peer_schema_known;
            u16 peer_schema_version;
        } nl_conn;
        typedef struct {
            bool ok;
            u16 daemon_id;
            u16 method;
            const char *daemon_name;
            const char *description;
            mgmtd_access access;
        } mgmtd_route;
        static const char *mgmtd_access_name(mgmtd_access a) {
            switch (a) {
            case MGMTD_ACCESS_VIEW: return "view";
            case MGMTD_ACCESS_CONFIG: return "config";
            case MGMTD_ACCESS_COMMIT: return "commit";
            case MGMTD_ACCESS_CLEAR: return "clear";
            case MGMTD_ACCESS_ADMIN: return "admin";
            }
            return "unknown";
        }
        """
        + path_fn + "\n" + filter_fn + "\n" + audit_fn
        + """
        int main(void) {
            nl_conn conn = { .peer_uid = 999, .peer_gid = 999, .peer_pid = 42,
                             .peer_schema_known = true, .peer_schema_version = 1 };
            mgmtd_route view_r = { .ok = true, .daemon_id = 5, .method = 120,
                                   .daemon_name = "switchd", .description = "port-snapshot",
                                   .access = MGMTD_ACCESS_VIEW };
            mgmtd_route clear_r = { .ok = true, .daemon_id = 16, .method = 2,
                                    .daemon_name = "stpd", .description = "clear-bpdu-guard",
                                    .access = MGMTD_ACCESS_CLEAR };
            mgmtd_route bad_r = { .ok = false, .daemon_id = 16, .method = 99,
                                  .daemon_name = NULL, .description = NULL,
                                  .access = MGMTD_ACCESS_ADMIN };

            /* Successful VIEW poll is not written to mgmtd-audit.log. */
            assert(!should_audit_request(&view_r, 0));
            audit_request(1, &conn, &view_r, 0, 10, 1);

            /* Failed VIEW, clear/mutation, and unrouted requests ARE audited. */
            assert(should_audit_request(&view_r, -1));
            assert(should_audit_request(&clear_r, 0));
            assert(should_audit_request(&bad_r, 0));

            audit_request(2, &conn, &view_r, -2002, 10, 2);
            audit_request(3, &conn, &clear_r, 0, 20, 3);
            /* Now active log is >256 bytes; next write rotates sessions 2-3 to .1 and opens fresh active log */
            audit_request(4, &conn, &clear_r, 0, 20, 3);
            return 0;
        }
        """
    )
    subprocess.run(["cc", "-std=c11", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", str(probe), "-o", str(binary)], check=True)
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    subprocess.run([str(binary)], check=True, timeout=5, env={**os.environ, "NETLAB_CONFIG_DIR": str(cfg_dir)})
    active = cfg_dir / "mgmtd-audit.log"
    rotated = cfg_dir / "mgmtd-audit.log.1"
    assert active.exists() and rotated.exists()
    assert stat.S_IMODE(active.stat().st_mode) == 0o600
    assert stat.S_IMODE(rotated.stat().st_mode) == 0o600
    rot_text = rotated.read_text()
    act_text = active.read_text()
    assert "session=1 " not in (rot_text + act_text)
    assert "session=2 " in rot_text and "result=-2002" in rot_text
    assert "session=3 " in rot_text and "clear-bpdu-guard" in rot_text
    assert "session=4 " in act_text and "session=2 " not in act_text


def test_stpd_ieee_8021w_path_costs_and_lag_scaling(tmp_path):
    stpd_src = (ROOT / "vendor/netlab/sbin/stpd/main.c").read_text()
    fns = "\n".join(
        extract_c_function(stpd_src, sig)
        for sig in (
            "static int stpd_speed_mbps_path_cost(",
            "static u64 stpd_speed_to_mbps(",
            "static int stpd_speed_path_cost(",
            "static u64 stpd_port_speed_mbps(",
            "int stpd_port_path_cost(",
            "static int stpd_fm10k_epl_lane_to_port(",
            "static void load_interface_speed_path_costs(",
        )
    )
    probe = tmp_path / "stpd_cost_probe.c"
    binary = tmp_path / "stpd_cost_probe"
    probe.write_text(
        """
        #include <assert.h>
        #include <stdbool.h>
        #include <stdint.h>
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #include "stp_config_text.h"
        typedef uint32_t u32;
        typedef uint64_t u64;
        #define STPD_MAX_PORTS 128
        #define STPD_DEFAULT_PORT_COST 2000
        #define STP_AGGREGATE_BASE 64
        #define STP_AGGREGATE_COUNT 64
        typedef struct {
            int epl_port;
            int lane;
            u64 default_speed;
            u64 line_rate;
            int rstp_cost;
        } nl_port_entry;
        static int g_cfg_port_path_cost[STPD_MAX_PORTS];
        static u64 g_cfg_port_speed_mbps[STPD_MAX_PORTS];
        static u32 fake_lag_masks[STP_AGGREGATE_COUNT];
        static bool nl_ifid_get_by_logical_port(int port, nl_port_entry *out) {
            if (port < 1 || port > 24) return false;
            static const int epls[6] = {0, 1, 2, 5, 6, 7};
            memset(out, 0, sizeof(*out));
            out->epl_port = epls[(port - 1) / 4];
            out->lane = (port - 1) % 4;
            out->default_speed = 100000000000ULL;
            out->line_rate = 100000000000ULL;
            out->rstp_cost = 200;
            return true;
        }
        static int ifname_to_port(const char *name) {
            int idx = -1;
            if (sscanf(name, "et-0/0/%d", &idx) == 1 && idx >= 0 && idx < 24)
                return idx + 1;
            return -1;
        }
        static u32 stp_port_scope_mask(int port) {
            if (port >= STP_AGGREGATE_BASE && port < STP_AGGREGATE_BASE + STP_AGGREGATE_COUNT)
                return fake_lag_masks[port - STP_AGGREGATE_BASE];
            return 0;
        }
        void nl_config_file_path(char *out, size_t cap, const char *name) {
            (void)name;
            if (out && cap) out[0] = '\\0';
        }
        void stp_port_name(int port, char *out, size_t cap) {
            snprintf(out, cap, "et-0/0/%d", port - 1);
        }
        """
        + fns
        + """
        int main(void) {
            /* Standard IEEE 802.1w 32-bit costs */
            assert(stpd_speed_path_cost("1g") == 20000);
            assert(stpd_speed_path_cost("10g") == 2000);
            assert(stpd_speed_path_cost("25g") == 800);
            assert(stpd_speed_path_cost("40g") == 500);
            assert(stpd_speed_path_cost("100g") == 200);

            /* Parse panel port-groups (100g, 40g, split 10g/25g) + interface speed */
            char xml[] =
                "<netlab-config><chassis><fm10k-panel>"
                "<port-group><epl>0</epl><mode>split</mode>"
                "<lane><index>0</index><speed>10</speed></lane>"
                "<lane><index>1</index><speed>25</speed></lane>"
                "<lane><index>2</index><speed>10</speed></lane>"
                "<lane><index>3</index><speed>25</speed></lane>"
                "</port-group>"
                "<port-group><epl>1</epl><mode>40g</mode></port-group>"
                "<port-group><epl>2</epl><mode>100g</mode></port-group>"
                "<port-group><epl>5</epl><mode>100g</mode></port-group>"
                "</fm10k-panel></chassis><interfaces>"
                "<interface><name>et-0/0/0</name><speed>10g</speed></interface>"
                "<interface><name>et-0/0/1</name><speed>25g</speed></interface>"
                "</interfaces></netlab-config>";
            load_interface_speed_path_costs(xml, g_cfg_port_path_cost, g_cfg_port_speed_mbps, STPD_MAX_PORTS);
            assert(stpd_port_path_cost(1) == 2000);
            assert(stpd_port_path_cost(2) == 800);
            assert(stpd_port_path_cost(3) == 2000);
            assert(stpd_port_path_cost(4) == 800);
            assert(stpd_port_path_cost(5) == 500);
            assert(stpd_port_path_cost(9) == 200);
            assert(stpd_port_path_cost(13) == 200);

            /* LAG bandwidth scaling: ae0 = 2x100G (ports 9,13) -> 100; ae1 = 2x25G (ports 2,4) -> 400; ae2 = 2x10G (ports 1,3) -> 1000 */
            fake_lag_masks[0] = (1U << 8) | (1U << 12);
            fake_lag_masks[1] = (1U << 1) | (1U << 3);
            fake_lag_masks[2] = (1U << 0) | (1U << 2);
            assert(stpd_port_path_cost(64) == 100);
            assert(stpd_port_path_cost(65) == 400);
            assert(stpd_port_path_cost(66) == 1000);

            /* Explicit path-cost override wins over auto-cost */
            g_cfg_port_path_cost[64] = 1234;
            assert(stpd_port_path_cost(64) == 1234);
            return 0;
        }
        """
    )
    subprocess.run(
        [
            "cc", "-std=c11", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror",
            "-I", str(ROOT / "vendor/netlab/sbin/stpd"),
            "-I", str(ROOT / "vendor/netlab/include"),
            str(probe),
            str(ROOT / "vendor/netlab/sbin/stpd/stp_config_text.c"),
            "-o", str(binary),
        ],
        check=True,
    )
    subprocess.run([str(binary)], check=True, timeout=5)


def test_igmpv3_report_detected_and_counted_with_monotonic_resume(tmp_path):
    igmp_src = (ROOT / "vendor/netlab/sbin/l2d/igmp_snooping.c").read_text()
    assert "nl_port_scope_on_resume_monotonic(resume_listener_timers);" in igmp_src
    assert "nl_port_scope_on_resume(" not in igmp_src
    assert 'igmpv3-ignored=\\"%llu\\"' in igmp_src

    csum_fn = extract_c_function(igmp_src, "static u16 checksum16(")
    parse_fn = extract_c_function(igmp_src, "static int frame_igmp_group(")
    probe = tmp_path / "igmp_v3_probe.c"
    binary = tmp_path / "igmp_v3_probe"
    probe.write_text(
        """
        #include <arpa/inet.h>
        #include <assert.h>
        #include <stdbool.h>
        #include <stdint.h>
        #include <stdio.h>
        #include <string.h>
        typedef uint8_t u8;
        typedef uint16_t u16;
        typedef uint32_t u32;
        static bool l2_parse_igmp_group(const char *text, u32 *out_ip, u8 out_mac[6]) {
            struct in_addr addr;
            if (inet_pton(AF_INET, text, &addr) != 1) return false;
            u32 ip = ntohl(addr.s_addr);
            if ((ip & 0xf0000000U) != 0xe0000000U) return false;
            *out_ip = ip;
            out_mac[0] = 0x01; out_mac[1] = 0x00; out_mac[2] = 0x5e;
            out_mac[3] = (u8)((ip >> 16) & 0x7f);
            out_mac[4] = (u8)((ip >> 8) & 0xff);
            out_mac[5] = (u8)(ip & 0xff);
            return true;
        }
        """
        + csum_fn + "\n" + parse_fn
        + """
        static int build_igmp_frame(u8 *buf, const u8 dst_mac[6], u32 dst_ip, u8 type, u32 grp, bool corrupt_igmp) {
            memset(buf, 0, 64);
            memcpy(buf, dst_mac, 6);
            buf[12] = 0x08; buf[13] = 0x00;
            u8 *ip = buf + 14;
            ip[0] = 0x45;
            ip[2] = 0x00; ip[3] = 28; /* 20 IP + 8 IGMP */
            ip[8] = 1; /* TTL=1 */
            ip[9] = 2; /* IGMP */
            ip[12] = 192; ip[13] = 168; ip[14] = 1; ip[15] = 10;
            ip[16] = (u8)(dst_ip >> 24); ip[17] = (u8)(dst_ip >> 16);
            ip[18] = (u8)(dst_ip >> 8); ip[19] = (u8)dst_ip;
            u16 ip_csum = checksum16(ip, 20);
            ip[10] = (u8)(ip_csum >> 8); ip[11] = (u8)ip_csum;
            u8 *igmp = ip + 20;
            igmp[0] = type;
            igmp[4] = (u8)(grp >> 24); igmp[5] = (u8)(grp >> 16);
            igmp[6] = (u8)(grp >> 8); igmp[7] = (u8)grp;
            u16 g_csum = checksum16(igmp, 8);
            if (corrupt_igmp) g_csum ^= 0x00ffU;
            igmp[2] = (u8)(g_csum >> 8); igmp[3] = (u8)g_csum;
            return 14 + 28;
        }
        int main(void) {
            u8 frame[64], type = 0, mac[6] = {0};
            char group[16] = {0};
            u32 group_ip = 0;

            /* Valid IGMPv3 Membership Report (0x22) -> returns 2 */
            const u8 v3_mac[6] = {0x01, 0x00, 0x5e, 0x00, 0x00, 0x16};
            int n = build_igmp_frame(frame, v3_mac, 0xe0000016U, 0x22, 0x00000001U, false);
            assert(frame_igmp_group(frame, n, &type, group, &group_ip, mac) == 2 && type == 0x22);

            /* Corrupt-checksum IGMPv3 -> returns -1 (invalid) */
            n = build_igmp_frame(frame, v3_mac, 0xe0000016U, 0x22, 0x00000001U, true);
            assert(frame_igmp_group(frame, n, &type, group, &group_ip, mac) == -1);

            /* Valid IGMPv2 Membership Report (0x16) -> returns 0 */
            const u8 v2_mac[6] = {0x01, 0x00, 0x5e, 0x01, 0x01, 0x01};
            n = build_igmp_frame(frame, v2_mac, 0xef010101U, 0x16, 0xef010101U, false);
            assert(frame_igmp_group(frame, n, &type, group, &group_ip, mac) == 0 && type == 0x16);

            /* Valid IGMP Membership Query (0x11) -> returns 1 (ignored non-report) */
            const u8 q_mac[6] = {0x01, 0x00, 0x5e, 0x00, 0x00, 0x01};
            n = build_igmp_frame(frame, q_mac, 0xe0000001U, 0x11, 0, false);
            assert(frame_igmp_group(frame, n, &type, group, &group_ip, mac) == 1);
            return 0;
        }
        """
    )
    subprocess.run(["cc", "-std=c11", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", str(probe), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True, timeout=5)


def test_daemon_condvars_use_monotonic_clock():
    for rel in (
        "vendor/netlab/sbin/l2d/main.c",
        "vendor/netlab/sbin/ifd/main.c",
        "vendor/netlab/sbin/chassisd/main.c",
    ):
        text = (ROOT / rel).read_text()
        assert "CLOCK_REALTIME" not in text, f"{rel} still references CLOCK_REALTIME"
        assert "pthread_condattr_setclock(&attr, CLOCK_MONOTONIC)" in text
        assert "clock_gettime(CLOCK_MONOTONIC, &deadline)" in text


def test_eye_scan_underflow_guard_and_preempt_window(tmp_path):
    eye_adapter = (ROOT / "vendor/netlab/sbin/switchd/fm10k_eye.c").read_text()
    preempt_fn = extract_c_function(eye_adapter, "int fm10k_eye_preempt(")
    assert "tries<22000" in preempt_fn and "now-begin>20000" in preempt_fn

    probe = tmp_path / "eye_underflow_probe.c"
    binary = tmp_path / "eye_underflow_probe"
    probe.write_text(
        """
        #include "fm10k_eye_scan.h"
        #include <assert.h>
        #include <stdio.h>
        #include <string.h>
        int main(void) {
            fm10k_eye_scan s;
            memset(&s, 0, sizeof(s));
            s.state = EYE_COMPLETE;
            memcpy(s.id, "0123456789abcdef0123456789abcdef", 33);
            s.x_points = 33; s.y_points = 32; s.x_resolution = 16; s.x_step = 4; s.y_step = 8;
            s.dwell_bits = 100000; s.columns_done = 0;
            s.started_ms = 5000;
            s.updated_ms = 1000; /* simulate clock < started_ms */
            char out[4096];
            assert(fm10k_eye_format(&s, 0, out, sizeof(out)) == 0);
            assert(strstr(out, "\\"elapsed_ms\\":0") != NULL);
            return 0;
        }
        """
    )
    subprocess.run(
        [
            "cc", "-std=c11", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", "-pedantic",
            "-I", str(ROOT / "hardware/native"),
            str(ROOT / "hardware/native/fm10k_eye_scan.c"),
            str(probe), "-o", str(binary),
        ],
        check=True,
    )
    subprocess.run([str(binary)], check=True, timeout=5)


def test_chassisd_disables_unsupported_switchd_polls_in_native_mode(tmp_path):
    chassis_src = (ROOT / "vendor/netlab/sbin/chassisd/main.c").read_text()
    probe = tmp_path / "chassisd_poll_probe.c"
    binary = tmp_path / "chassisd_poll_probe"
    # Replace main() name and stub IPC/log/platform calls to exercise real poll_* functions.
    probe.write_text(
        """
        #ifndef _GNU_SOURCE
        #define _GNU_SOURCE
        #endif
        #include <assert.h>
        #include <stdbool.h>
        #include <stdint.h>
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #define main chassisd_daemon_main
        #include "../vendor/netlab/sbin/chassisd/main.c"
        #undef main

        static int rpc_calls;
        static int rpc_switch_sensors;
        static int rpc_temp;
        static int rpc_board_env;
        static s32 forced_ec;
        static const char *fake_sock;

        void nl_log_write(nl_log_level level, const char *file, int line, const char *format, ...) {
            (void)level; (void)file; (void)line; (void)format;
        }
        const char *nl_ipc_socket_path_from_env(const char *name, const char *fallback) {
            (void)name;
            return fake_sock ? fake_sock : fallback;
        }
        bool nl_platform_board_get(nl_board_profile *out) {
            memset(out, 0, sizeof(*out));
            out->configured = true;
            return true;
        }
        bool nl_platform_identity_get(nl_platform_identity *out) {
            memset(out, 0, sizeof(*out));
            return false;
        }
        int nl_daemon_run(nl_daemon_config *cfg) { (void)cfg; return 0; }
        nl_msg_hdr *nl_msg_alloc(u32 payload_len) { (void)payload_len; return NULL; }
        void nl_msg_free(nl_msg_hdr *msg) { (void)msg; }
        nl_status nl_send(nl_conn *conn, nl_msg_hdr *msg) { (void)conn; (void)msg; return NL_OK; }
        nl_status nl_send_response(nl_conn *conn, u64 req_id, s32 ec) { (void)conn; (void)req_id; (void)ec; return NL_OK; }
        int nl_rpc_call_ex(const char *sock, nl_daemon_id from, nl_daemon_id to,
                           nl_rpc_method method, u64 tx_id,
                           const u8 *req, int req_len,
                           u8 *resp, int resp_sz, int timeout_ms, s32 *ec_out) {
            (void)sock; (void)from; (void)to; (void)tx_id;
            (void)req; (void)req_len; (void)resp; (void)resp_sz; (void)timeout_ms;
            rpc_calls++;
            if (method == NL_SWITCHD_SWITCH_SENSORS_GET) rpc_switch_sensors++;
            if (method == NL_SWITCHD_TEMPERATURE_GET) rpc_temp++;
            if (method == NL_SWITCHD_BOARD_ENV_GET) rpc_board_env++;
            if (ec_out) *ec_out = forced_ec;
            return 1;
        }

        int main(int argc, char **argv) {
            assert(argc == 2);
            fake_sock = argv[1];
            sensor_state sensors[MAX_SENSORS];
            int count = 0;
            sensor_source_state sw_src, board_src;

            /* 1. Native mode: zero unsupported switchd RPCs */
            memset(&g_chassis, 0, sizeof(g_chassis));
            setenv("NETLAB_FM10K_NATIVE", "1", 1);
            poll_switchd_sensors(sensors, &count, &sw_src);
            poll_board_i2c_sensors(sensors, &count, &board_src);
            assert(rpc_calls == 0);
            assert(!sw_src.present && !board_src.present);
            assert(strcmp(source_status(&sw_src), "unavailable") == 0);
            assert(strcmp(source_status(&board_src), "unavailable") == 0);

            /* 2. Non-native mode returning NL_ERR_CAPABILITY_INSUFFICIENT: latch & stop polling */
            unsetenv("NETLAB_FM10K_NATIVE");
            memset(&g_chassis, 0, sizeof(g_chassis));
            forced_ec = NL_ERR_CAPABILITY_INSUFFICIENT;
            poll_switchd_sensors(sensors, &count, &sw_src);
            poll_board_i2c_sensors(sensors, &count, &board_src);
            assert(rpc_switch_sensors == 1 && rpc_temp == 1 && rpc_board_env == 1);
            assert(!sw_src.present && !board_src.present);

            /* Second poll must not issue any further RPCs */
            poll_switchd_sensors(sensors, &count, &sw_src);
            poll_board_i2c_sensors(sensors, &count, &board_src);
            assert(rpc_switch_sensors == 1 && rpc_temp == 1 && rpc_board_env == 1);
            return 0;
        }
        """
    )
    fake_sock = tmp_path / "switchd.sock"
    fake_sock.write_text("")
    subprocess.run(
        [
            "cc", "-std=c11", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror",
            *(["-Wno-error=format-truncation"] if sys.platform == "linux" else []),
            "-I", str(ROOT / "vendor/netlab/include"),
            "-I", str(ROOT / "tests"),
            str(probe), "-pthread", "-o", str(binary),
        ],
        check=True,
    )
    subprocess.run([str(binary), str(fake_sock)], check=True, timeout=5)


def test_obt_qualification_fail_closed_and_structured_reasons(tmp_path):
    probe = tmp_path / "obt_qual_probe.c"
    binary = tmp_path / "obt_qual_probe"
    probe.write_text(
        """
        #define FM10K_SAMPLING_FIXTURE_ONLY
        #include "native_sampling_test.c"
        #include "fm10k_monitor.h"
        #include <assert.h>
        #include <stdio.h>
        #include <string.h>

        static void set_checksum(uint8_t id[96]) {
            unsigned sum = 0;
            for (int i = 0; i < 95; ++i) sum += id[i];
            id[95] = (uint8_t)(sum & 0xff);
        }

        int main(void) {
            fm10k_bus b = {.context = &f, .read = read_bytes, .write = write_bytes,
                           .enter = enter, .leave = leave, .delay_ms = delay};
            fm10k_monitor m;
            char out[16384];
            reset();
            fm10k_monitor_init(&m, &b);

            /* 1. No identity read yet -> identity_unavailable */
            assert(fm10k_monitor_format(&m, 1000, 100, out, sizeof(out)) > 0);
            assert(strstr(out, "\\"rx_power_qualification_reason\\":\\"identity_unavailable\\""));

            /* 2. Valid checksum, FCI vendor, unverified 10124588-211 -> fail-closed unqualified_part_number */
            memset(m.identity[0], ' ', 96);
            m.identity[0][12] = 0x34;
            memcpy(m.identity[0] + 24, "FCI MergeOptics ", 16);
            memcpy(m.identity[0] + 43, "10124588-211", 12);
            set_checksum(m.identity[0]);
            m.identity_valid[0] = m.identity_fresh[0] = true;
            m.identity_sample_ms[0] = 1000; m.identity_at[0] = 100;
            assert(fm10k_monitor_format(&m, 1000, 100, out, sizeof(out)) > 0);
            assert(strstr(out, "\\"rx_power_quality\\":\\"unqualified\\""));
            assert(strstr(out, "\\"rx_power_qualification_reason\\":\\"unqualified_part_number\\""));

            /* 3. Valid checksum, other vendor -> unsupported_vendor */
            memcpy(m.identity[0] + 24, "Generic Vendor  ", 16);
            set_checksum(m.identity[0]);
            assert(fm10k_monitor_format(&m, 1000, 100, out, sizeof(out)) > 0);
            assert(strstr(out, "\\"rx_power_qualification_reason\\":\\"unsupported_vendor\\""));

            /* 4. Bad checksum -> identity_checksum_failed */
            m.identity[0][95] ^= 1;
            assert(fm10k_monitor_format(&m, 1000, 100, out, sizeof(out)) > 0);
            assert(strstr(out, "\\"rx_power_qualification_reason\\":\\"identity_checksum_failed\\""));

            /* 5. Verified 10124588-24A -> qualified */
            memcpy(m.identity[0] + 24, "FCI MergeOptics ", 16);
            memcpy(m.identity[0] + 43, "10124588-24A", 12);
            set_checksum(m.identity[0]);
            assert(fm10k_monitor_format(&m, 1000, 100, out, sizeof(out)) > 0);
            assert(strstr(out, "\\"rx_power_qualification_reason\\":\\"qualified\\""));
            return 0;
        }
        """
    )
    subprocess.run(
        [
            "cc", "-std=c11", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", "-pedantic",
            "-I", str(ROOT / "hardware/native"),
            "-I", str(ROOT / "tests"),
            str(ROOT / "hardware/native/fm10k_board.c"),
            str(ROOT / "hardware/native/fm10k_monitor.c"),
            str(probe), "-lm", "-o", str(binary),
        ],
        check=True,
    )
    subprocess.run([str(binary)], check=True, timeout=5)



def test_stpd_clear_bpdu_guard_handler(tmp_path):
    stpd_src = (ROOT / "vendor/netlab/sbin/stpd/main.c").read_text()
    fn = extract_c_function(stpd_src, "static void clear_bpdu_guard(")
    probe = tmp_path / "stpd_clear_guard_probe.c"
    binary = tmp_path / "stpd_clear_guard_probe"
    probe.write_text(
        """
        #include <assert.h>
        #include <pthread.h>
        #include <stdbool.h>
        #include <stdint.h>
        #include <stdio.h>
        #include <string.h>
        typedef uint32_t u32;
        typedef int32_t s32;
        typedef int nl_conn;
        typedef struct { uint32_t payload_len; char payload[128]; } nl_msg_hdr;
        enum { FM_STP_STATE_FORWARDING = 3, NL_ERR_RPC_BUSY = 1003 };
        typedef struct {
            bool guard_blocked;
            bool protocol_blocked;
            long guard_blocked_at;
            char guard_last_error[64];
        } stp_port_stats;
        static struct { pthread_mutex_t lock; stp_port_stats ports[32]; } g_stp;
        static bool scope_busy;
        static int forward_calls;
        static int mac_clear_calls;
        static s32 last_code;
        static char last_text[256];
        static int ifname_to_port(const char *s) {
            int idx = -1, n = -1;
            if (sscanf(s, "et-0/0/%d%n", &idx, &n) == 1 && n == (int)strlen(s) && idx >= 0 && idx < 24)
                return idx + 1;
            return -1;
        }
        static u32 stp_port_scope_mask(int port) { return port >= 1 && port <= 24 ? (1U << (port - 1)) : 0; }
        static bool nl_port_scope_enter_mask(u32 mask) { (void)mask; return !scope_busy; }
        static void nl_port_scope_leave_mask(u32 mask) { (void)mask; }
        static stp_port_stats *find_port_stats_locked(int port) {
            return port >= 1 && port <= 24 ? &g_stp.ports[port] : NULL;
        }
        static int set_port_stp_state_all_vlans(int port, int vlan, int state, char *err, size_t err_sz) {
            (void)port; (void)vlan; (void)err; (void)err_sz;
            assert(state == FM_STP_STATE_FORWARDING);
            forward_calls++;
            return 0;
        }
        static void clear_dynamic_macs_for_port(int port, int vlan, const char *reason) {
            (void)port; (void)vlan; (void)reason;
            mac_clear_calls++;
        }
        static void send_text_response(nl_conn *c, nl_msg_hdr *m, s32 code, const char *text) {
            (void)c; (void)m;
            last_code = code;
            snprintf(last_text, sizeof(last_text), "%s", text);
        }
        """
        + fn
        + """
        static void call_clear(const char *payload) {
            nl_msg_hdr m;
            memset(&m, 0, sizeof(m));
            m.payload_len = (uint32_t)strlen(payload);
            memcpy(m.payload, payload, m.payload_len);
            clear_bpdu_guard(NULL, &m);
        }
        int main(void) {
            pthread_mutex_init(&g_stp.lock, NULL);

            /* 1. Reject malformed & trailing-junk payloads */
            call_clear("interface=et-0/0/0 junk");
            assert(last_code == -1);
            call_clear("bad=payload");
            assert(last_code == -1);

            /* 2. Busy port scope returns NL_ERR_RPC_BUSY without clearing state */
            g_stp.ports[1].guard_blocked = true;
            scope_busy = true;
            call_clear("interface=et-0/0/0");
            assert(last_code == NL_ERR_RPC_BUSY && g_stp.ports[1].guard_blocked && forward_calls == 0);
            scope_busy = false;

            /* 3. Valid clear restores forwarding & clears dynamic MACs */
            call_clear("interface=et-0/0/0");
            assert(last_code == 0 && !g_stp.ports[1].guard_blocked && forward_calls == 1 && mac_clear_calls == 1);
            assert(strstr(last_text, "BPDU guard cleared on et-0/0/0") != NULL);

            /* 4. If protocol_blocked is also set, clearing BPDU guard must NOT force forwarding */
            g_stp.ports[2].guard_blocked = true;
            g_stp.ports[2].protocol_blocked = true;
            call_clear("interface=et-0/0/1");
            assert(last_code == 0 && !g_stp.ports[2].guard_blocked && forward_calls == 1 && mac_clear_calls == 2);
            pthread_mutex_destroy(&g_stp.lock);
            return 0;
        }
        """
    )
    subprocess.run(["cc", "-std=c11", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", str(probe), "-pthread", "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True, timeout=5)

"""Real RPC admission/dispatcher with deterministic SDK boundary stubs."""
from pathlib import Path
import json
import re
import subprocess

def fun(s,name):
 a=s.index(name);a=s.rfind('\n',0,a)+1;b=s.index('{',a);depth=1;c=b+1
 while depth:
  depth+=(s[c]=='{')-(s[c]=='}');c+=1
 return s[a:c]

def test_rejected_mutators_preserve_stp_snapshot(tmp_path):
    root = Path(__file__).resolve().parents[1]
    s = (root / 'vendor/netlab/sbin/switchd/rpc_server.c').read_text()
    mut = fun(s, 'static bool stp_snapshot_invalidating_mutator(')
    pres = fun(s, 'static bool stp_snapshot_rejection_preserves_cache(')
    admit = fun(s, 'static bool hal_rpc_admit(')
    methods = sorted(set(re.findall(r'NL_SWITCHD_[A-Z0-9_]+', mut + admit + fun(s, 'void hal_rpc_dispatch('))))
    head=r'''
    #include <stdbool.h>
    #include <stdio.h>
    typedef int nl_rpc_method; typedef int nl_conn;
    typedef struct {int method,daemon_id,request_id,tx_id,payload_len;const char *payload;} nl_msg_hdr;
    typedef struct {int request_format,max_request_len,flags;} nl_rpc_contract;
    struct sdk_context {void *hw_tracker;};
    enum {
        NL_DAEMON_SWITCHD=1,NL_DAEMON_CONFIGD=2,NL_DAEMON_STPD=3,NL_DAEMON_L2D=4,NL_DAEMON_LACPD=5,
        NL_RPC_CONTRACT_TX_ID_REQUIRED=1,
        NL_ERR_MALFORMED_REQUEST=11,NL_ERR_TX_ID_REQUIRED=12,NL_ERR_INVALID_VALUE=13,
        NL_ERR_RPC_BUSY=1003,NL_ERR_COMMIT_LOCKED=1004,NL_ERR_PRE_STATE_MISSING=1005,
        NL_ERR_CAPABILITY_INSUFFICIENT=2002,NL_ERR_SDK_CALL_FAILED=3001
    };
    '''+ 'enum {'+','.join(methods)+',NL_SWITCHD_READ_TEST};\n'+r'''
    static int bound,valid,supported,observable,required,ready,invalidations,calls,error,lease_calls,lease_status,flip,inner_status;
    static unsigned generation;
    static nl_rpc_contract contract;
    #define NL_LOG_WARN(...) ((void)0)
    static const nl_rpc_contract *nl_rpc_contract_lookup(int d,int m){(void)d;(void)m;contract.flags=required;return &contract;}
    static bool nl_rpc_contract_payload_valid(int f,const char*p,int n,int max){(void)f;(void)p;(void)n;(void)max;return valid;}
    static void nl_send_response(nl_conn*c,int r,int s){(void)c;(void)r;error=s;}
    static bool fm10k_native_profile(void){return true;}
    static bool fm10k_native_ready(void){return ready;}
    static bool fm10k_native_bound(void){return bound;}
    static bool sdk_native_rpc_supported(int m){(void)m;return supported;}
    static bool sdk_native_rpc_observable(int m){(void)m;return observable;}
    static bool sdk_native_protocol_runtime(int m){
        return m==NL_SWITCHD_STP_RUNTIME_SET || m==NL_SWITCHD_LAG_ADD_PORT ||
               m==NL_SWITCHD_LAG_DEL_PORT || m==NL_SWITCHD_L2_PLAN_APPLY;
    }
    static bool l2_transaction_scoped_mutator(int m){return m!=NL_SWITCHD_READ_TEST;}
    static int hw_state_tracker_begin_l2_mutation(void*p){(void)p;lease_calls++;if(flip)bound=0;return lease_status;}
    static void hw_state_tracker_end_l2_mutation(void*p){(void)p;}
    static void stp_snapshot_rpc_cache_invalidate(void){invalidations++;generation++;}
    '''
    tail=r'''
    static void run(const char*name,int scenario){
     bound=1;valid=supported=ready=1;observable=required=invalidations=calls=error=lease_calls=lease_status=flip=inner_status=0;generation=7;
     nl_msg_hdr m={.method=NL_SWITCHD_STP_RUNTIME_SET,.daemon_id=NL_DAEMON_STPD,.request_id=1,.tx_id=1,.payload="x",.payload_len=1};struct sdk_context ctx={.hw_tracker=(void*)1};
     switch(scenario){
     case 0:bound=0;break;
     case 1:valid=0;break;
     case 2:supported=0;break;
     case 3:break;
     case 4:bound=0;m.method=NL_SWITCHD_L2_PLAN_APPLY;m.daemon_id=NL_DAEMON_CONFIGD;break;
     case 5:m.method=NL_SWITCHD_VLAN_CREATE;flip=1;break;
     case 6:m.method=NL_SWITCHD_VLAN_CREATE;lease_status=5002;break;
     case 7:bound=0;observable=1;m.method=NL_SWITCHD_READ_TEST;break;
     case 8:inner_status=NL_ERR_RPC_BUSY;break;
     case 9:inner_status=NL_ERR_COMMIT_LOCKED;break;
     case 10:m.method=NL_SWITCHD_LAG_ADD_PORT;m.daemon_id=NL_DAEMON_LACPD;inner_status=NL_ERR_RPC_BUSY;break;
     case 11:m.method=NL_SWITCHD_L2_PLAN_APPLY;m.daemon_id=NL_DAEMON_L2D;inner_status=NL_ERR_RPC_BUSY;break;
     case 12:m.method=NL_SWITCHD_L2_PLAN_APPLY;m.daemon_id=NL_DAEMON_CONFIGD;inner_status=NL_ERR_COMMIT_LOCKED;break;
     case 13:inner_status=NL_ERR_SDK_CALL_FAILED;break;
     }
     hal_rpc_dispatch(&ctx,0,&m);
     printf("{\"case\":\"%s\",\"invalidations\":%d,\"dispatch_calls\":%d,\"error\":%d,\"generation_unchanged\":%s}\n",name,invalidations,calls,error,generation==7?"true":"false");
    }
    int main(void){
     const char*n[]={
      "unbound_stp","malformed","unsupported","admitted_stp","config_replay",
      "bound_changes_after_lease","lease_denied","unbound_read",
      "post_bind_stp_rpc_busy","post_bind_stp_commit_locked",
      "post_bind_lag_rpc_busy","post_bind_l2d_plan_rpc_busy",
      "config_plan_commit_locked","post_bind_stp_sdk_failed"
     };
     for(int i=0;i<14;i++)run(n[i],i);
     return 0;
    }
    '''
    inner = (
        'static void hal_rpc_dispatch_inner(struct sdk_context*c,nl_conn*n,nl_msg_hdr*m,int*st,bool*inv){'
        '(void)c;(void)inv;if(!hal_rpc_admit(n,m)){if(st)*st=NL_ERR_CAPABILITY_INSUFFICIENT;return;}'
        'calls++;if(st)*st=inner_status;if(inner_status)nl_send_response(n,m->request_id,inner_status);}\n'
    )
    source = head + mut + '\n' + pres + '\n' + admit + '\n' + inner + fun(s, 'void hal_rpc_dispatch(') + '\n' + tail
    path, binary = tmp_path / 'probe.c', tmp_path / 'probe'
    path.write_text(source)
    subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', str(path), '-o', str(binary)], check=True)
    result = subprocess.run([str(binary)], check=True, capture_output=True, text=True, timeout=5)
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    assert [r['invalidations'] for r in rows] == [0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    assert [r['dispatch_calls'] for r in rows] == [0, 0, 0, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1]
    assert [r['error'] for r in rows] == [2002, 11, 2002, 0, 0, 2002, 5002, 0, 1003, 1004, 1003, 1003, 1004, 3001]
    assert [r['generation_unchanged'] for r in rows] == [True, True, True, False, False, True, True, True, True, True, True, True, True, False]

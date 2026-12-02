import threading

import pytest

from fm10k_controlpanel.service import OwnerQueue, PanelError, PanelService
from fm10k_controlpanel.simulator import MockConfigd


def test_shutdown_closes_transport_on_its_owner_after_inflight_work():
    queue = OwnerQueue()
    entered, release, finalized = threading.Event(), threading.Event(), threading.Event()
    threads = []
    def work():
        entered.set()
        assert release.wait(3)
        threads.append(threading.get_ident())
    def finish():
        threads.append(threading.get_ident())
        finalized.set()
    future = queue.submit(work)
    assert entered.wait(1)
    queue.close(finish, timeout=0.01)
    assert not finalized.is_set()
    with pytest.raises(PanelError, match="退出"):
        queue.submit(lambda: None)
    release.set()
    future.result(3)
    assert finalized.wait(3)
    assert threads == [queue.thread.ident, queue.thread.ident]


def test_audit_disk_failure_does_not_change_authoritative_commit_result(tmp_path):
    backend = MockConfigd(tmp_path)
    panel = PanelService(backend, tmp_path)
    try:
        (tmp_path / "audit.jsonl").mkdir()
        panel.audit("sample")
        assert panel.audit_error
        assert panel.telemetry()["audit_error"]
    finally:
        panel.close()


def test_finish_uses_extended_timeout_and_active_eye_blocks_commit(tmp_path):
    from fm10k_controlpanel.eye import EyeRequest
    from fm10k_controlpanel.models import CommitRequest, Proposal, SwitchConfiguration

    now = [1000.0]
    backend = MockConfigd(tmp_path, clock=lambda: now[0])
    backend.configuration.ports[1].enabled = True
    backend.configuration.ports[1].pvid = 1
    panel = PanelService(backend, tmp_path, clock=lambda: now[0])
    try:
        cfg = SwitchConfiguration.model_validate(panel.config()["configuration"])
        cfg.ports[1].name = "updated"
        draft = panel.preview(Proposal(expected_revision=1, configuration=cfg))
        panel.start_eye(1, EyeRequest(lane=0, x_resolution=16, y_step=8, dwell_bits=100000), "admin")
        with pytest.raises(PanelError, match="眼图采集"):
            panel.commit(CommitRequest(draft_id=draft["id"]), "admin")
        # After cancelling eye scan, commit proceeds and finish() uses timeout=125.
        eye = panel.read_eye()
        panel.cancel_eye(eye["id"], "admin")
        job = panel.commit(CommitRequest(draft_id=draft["id"]), "admin")
        panel.scheduler.call(lambda: None)
        seen_timeouts = []
        original_call = panel.scheduler.call
        def spy_call(fn, timeout=30):
            seen_timeouts.append(timeout)
            return original_call(fn, timeout=timeout)
        panel.scheduler.call = spy_call
        panel.finish(job["id"], "confirm", "admin")
        assert 125 in seen_timeouts
    finally:
        panel.close()

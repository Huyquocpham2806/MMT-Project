"""Unit tests cho agent/timekeeper.py (Khoi A - Duong, Luong L2/L3/L5/M6)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from agent.timekeeper import VALID_EVENT_TYPES, Timekeeper, TimePolicy

VN_TZ = timezone(timedelta(hours=7))
EVENT_KEYS = {
    "ts",
    "device_id",
    "child_id",
    "type",
    "subject",
    "duration_sec",
    "policy_id",
}


class FakeClock:
    """Dong ho gia lap cho phep dieu khien rieng monotonic va wall_clock."""

    def __init__(self, start_utc: datetime) -> None:
        self.mono = 1000.0
        self.wall = start_utc.astimezone(UTC)

    def advance(self, seconds: float) -> None:
        """Tua ca hai dong ho tien len binh thuong."""
        self.mono += seconds
        self.wall += timedelta(seconds=seconds)

    def tamper_wall(self, delta_seconds: float) -> None:
        """Gia lap tre chinh dong ho Windows lui hoac tien."""
        self.wall += timedelta(seconds=delta_seconds)


def _assert_valid_events(events: list[dict]) -> None:
    """Kiem tra moi event tuan thu dung schema 7 truong trong AGENTS.md."""
    for ev in events:
        assert set(ev.keys()) == EVENT_KEYS
        assert ev["type"] in VALID_EVENT_TYPES
        assert ev["ts"].endswith("Z")
        assert isinstance(ev["duration_sec"], int) and ev["duration_sec"] >= 0
        for forbidden in ("http://", "https://", "/", "?", "&"):
            assert forbidden not in ev["subject"].lower()


def _make_policy_dict(**overrides: object) -> dict:
    """Tao Policy JSON dung chuan CONTRACT.md v1.0."""
    base: dict = {
        "policy_id": "pol_01",
        "policy_version": 1,
        "child_id": "ch_01",
        "age_group": "6-11",
        "set_by": "Mẹ",
        "daily_quota_min": {"weekday": 3, "weekend": 120},
        "schedule": [[1 if 14 <= slot < 42 else 0 for slot in range(48)] for _ in range(7)],
        "warnings_min": [10, 5, 1],
        "grace_sec": 60,
        "offline": {"mode": "fail_open_limited", "after_days": 3},
    }
    base.update(overrides)
    return base


def test_quota_3_min_grace_60s_and_lock() -> None:
    """Tieu chi F1: dat quota 3 phut -> an han 60s -> khoa dung han."""
    # Thu 2 08:00 gio VN (= 01:00 UTC) -> nam trong khung cho phep 07:00-21:00.
    clock = FakeClock(datetime(2026, 11, 16, 1, 0, 0, tzinfo=UTC))
    tk = Timekeeper(
        device_id="dev_01",
        policy=_make_policy_dict(daily_quota_min={"weekday": 3, "weekend": 5}),
        monotonic_fn=lambda: clock.mono,
        wall_clock_fn=lambda: clock.wall,
        local_tz=VN_TZ,
    )

    # Dung 2 phut (120s) -> con 1 phut -> phat canh bao.
    clock.advance(120)
    r1 = tk.tick()
    assert r1.state == "active"
    assert r1.remaining_sec == pytest.approx(60.0)
    assert not r1.should_lock_now
    assert any(ev["type"] == "quota_warning" and ev["subject"] == "quota_1m" for ev in r1.events)
    _assert_valid_events(r1.events)

    # Dung them 60s (du 3 phut) -> bat dau 60s an han, CHUA khoa ngay.
    clock.advance(60)
    r2 = tk.tick()
    assert r2.state == "grace"
    assert r2.remaining_sec == 0.0
    assert not r2.should_lock_now
    assert r2.last_block is not None
    assert r2.last_block["set_by"] == "Mẹ"
    assert any(ev["subject"] == "grace_period" for ev in r2.events)
    _assert_valid_events(r2.events)

    # Sau 30s an han van o trang thai grace.
    clock.advance(30)
    r3 = tk.tick()
    assert r3.state == "grace"
    assert not r3.should_lock_now

    # Sau them 30s (du 60s an han) -> khoa may va ghi event locked.
    clock.advance(30)
    r4 = tk.tick()
    assert r4.state == "locked"
    assert r4.should_lock_now
    assert any(ev["type"] == "locked" and ev["subject"] == "quota_exhausted" for ev in r4.events)
    _assert_valid_events(r4.events)

    status = tk.get_status()
    assert status["remaining_min"] == 0.0
    assert status["state"] == "locked"
    assert status["last_block"] is not None
    assert all(status["last_block"][k] for k in ("subject", "reason", "set_by"))


def test_schedule_7x48_blocks_outside_allowed_hours() -> None:
    """Tieu chi F1: ngoai khung gio 7x48 phai khoa ngay (<= 5 giay)."""
    # Thu 2 21:05 gio VN (= 14:05 UTC) -> o 42 (21:00-21:30) co gia tri 0.
    clock = FakeClock(datetime(2026, 11, 16, 14, 5, 0, tzinfo=UTC))
    tk = Timekeeper(
        device_id="dev_01",
        policy=_make_policy_dict(daily_quota_min={"weekday": 90, "weekend": 120}),
        monotonic_fn=lambda: clock.mono,
        wall_clock_fn=lambda: clock.wall,
        local_tz=VN_TZ,
    )

    clock.advance(1)
    res = tk.tick()
    assert res.state == "locked"
    assert res.should_lock_now
    assert res.remaining_sec == 0.0
    assert any(ev["type"] == "locked" and ev["subject"] == "outside_schedule" for ev in res.events)
    _assert_valid_events(res.events)

    status = tk.get_status()
    assert status["remaining_min"] == 0.0
    assert status["last_block"]["set_by"] == "Mẹ"


def test_real_usage_excludes_idle_and_screen_lock_with_high_accuracy() -> None:
    """Tieu chi F1: khong tinh luc khoa man hinh / idle >= 5p; sai so <= 30s/gio."""
    clock = FakeClock(datetime(2026, 11, 16, 1, 0, 0, tzinfo=UTC))
    tk = Timekeeper(
        device_id="dev_01",
        policy=_make_policy_dict(daily_quota_min={"weekday": 90, "weekend": 120}),
        monotonic_fn=lambda: clock.mono,
        wall_clock_fn=lambda: clock.wall,
        local_tz=VN_TZ,
    )

    # 30 phut su dung thuc (1800 giay).
    for _ in range(1800):
        clock.advance(1)
        tk.tick(idle_sec=0, screen_locked=False)
    assert tk.used_sec_today == 1800

    # 10 phut idle (>= 300s) -> khong cong them gio.
    clock.advance(600)
    r_idle = tk.tick(idle_sec=300, screen_locked=False)
    assert r_idle.state == "idle"
    assert tk.used_sec_today == 1800

    # 10 phut man hinh khoa -> khong cong them gio.
    clock.advance(600)
    r_lock = tk.tick(idle_sec=0, screen_locked=True)
    assert r_lock.state == "idle"
    assert tk.used_sec_today == 1800

    # 30 phut su dung thuc tiep theo -> tong dung 3600 giay (sai so 0s <= 30s/gio).
    for _ in range(1800):
        clock.advance(1)
        tk.tick(idle_sec=0, screen_locked=False)
    assert abs(tk.used_sec_today - 3600) <= 30


def test_clock_tampering_back_3_hours_does_not_extend_quota() -> None:
    """Tieu chi F1 & M6: lui dong ho Windows 3 gio -> quota khong tang, ghi su kien."""
    clock = FakeClock(datetime(2026, 11, 16, 1, 0, 0, tzinfo=UTC))
    tk = Timekeeper(
        device_id="dev_01",
        policy=_make_policy_dict(daily_quota_min={"weekday": 3, "weekend": 5}),
        monotonic_fn=lambda: clock.mono,
        wall_clock_fn=lambda: clock.wall,
        local_tz=VN_TZ,
    )

    clock.advance(120)
    tk.tick()
    assert tk.used_sec_today == 120

    # Tre lui dong ho Windows ve 3 tieng truoc (-10800s) trong khi monotonic tang 10s.
    clock.advance(10)
    clock.tamper_wall(-10800)
    res = tk.tick()

    assert res.clock_tamper_detected
    assert tk.used_sec_today == 130  # Khong he bi giam hoac reset!
    assert res.remaining_sec == pytest.approx(50.0)
    assert any(
        ev["type"] == "quota_warning" and ev["subject"] == "clock_tamper" for ev in res.events
    )
    _assert_valid_events(res.events)

    # Dung not 50s -> van vao grace dung han du dong ho Windows bi lui 3 gio.
    clock.advance(50)
    res_end = tk.tick()
    assert res_end.state == "grace"
    assert res_end.remaining_sec == 0.0


def test_warnings_10_5_1_fire_once_each_and_server_time_sync() -> None:
    """Kiem tra du 3 moc canh bao 10/5/1 phut (khong lap) va dong bo server_ts (M6)."""
    clock = FakeClock(datetime(2026, 11, 16, 1, 0, 0, tzinfo=UTC))
    tk = Timekeeper(
        device_id="dev_01",
        policy=_make_policy_dict(daily_quota_min={"weekday": 15, "weekend": 20}),
        monotonic_fn=lambda: clock.mono,
        wall_clock_fn=lambda: clock.wall,
        local_tz=VN_TZ,
    )

    # Sau 5 phut -> con 10 phut -> canh bao 10m.
    clock.advance(300)
    r10 = tk.tick()
    assert [ev["subject"] for ev in r10.events] == ["quota_10m"]

    # Tick tiep 1 giay -> khong lap lai canh bao 10m.
    clock.advance(1)
    assert tk.tick().events == []

    # Sau them 299s -> con 5 phut -> canh bao 5m.
    clock.advance(299)
    r5 = tk.tick()
    assert [ev["subject"] for ev in r5.events] == ["quota_5m"]

    # Sau them 240s -> con 1 phut -> canh bao 1m.
    clock.advance(240)
    r1 = tk.tick()
    assert [ev["subject"] for ev in r1.events] == ["quota_1m"]

    # Gia lap dong ho Windows lech 5 phut so voi server_ts -> sync_server_time bao canh bao.
    clock.tamper_wall(300)
    skew_ev = tk.sync_server_time(clock.wall - timedelta(seconds=300))
    assert skew_ev is not None
    assert skew_ev["subject"] == "clock_skew"
    _assert_valid_events([skew_ev])


def test_urgent_commands_and_hot_policy_update() -> None:
    """Luong L2 & L5: lenh khan lock / add_time / unlock va cap nhat nong policy."""
    clock = FakeClock(datetime(2026, 11, 16, 1, 0, 0, tzinfo=UTC))
    tk = Timekeeper(
        device_id="dev_01",
        policy=_make_policy_dict(daily_quota_min={"weekday": 3, "weekend": 5}),
        monotonic_fn=lambda: clock.mono,
        wall_clock_fn=lambda: clock.wall,
        local_tz=VN_TZ,
    )

    # 1. Phu huynh bam Khoa ngay.
    lock_events = tk.apply_command("lock", set_by="Bố")
    _assert_valid_events(lock_events)
    clock.advance(1)
    r_locked = tk.tick()
    assert r_locked.state == "locked"
    assert r_locked.should_lock_now
    assert r_locked.last_block is not None and r_locked.last_block["set_by"] == "Bố"

    # 2. Sau 60s bi khoa, phu huynh bam +15 phut -> mo khoa va khong tinh 60s luc bi khoa.
    clock.advance(60)
    add_events = tk.apply_command("add_time", minutes=15, set_by="Mẹ")
    _assert_valid_events(add_events)
    clock.advance(10)
    r_after = tk.tick()
    assert r_after.state == "active"
    assert not r_after.should_lock_now
    assert tk.used_sec_today == 10
    assert r_after.remaining_sec == pytest.approx((3 + 15) * 60 - 10)

    # 3. Cap nhat nong policy len v2 (quota 30 phut) ma khong mat used_sec_today.
    tk.update_policy(
        _make_policy_dict(policy_version=2, daily_quota_min={"weekday": 30, "weekend": 60})
    )
    assert tk.policy.policy_version == 2
    assert tk.remaining_sec() == pytest.approx((30 + 15) * 60 - 10)


def test_weekend_quota_day_rollover_and_offline_modes() -> None:
    """Kiem tra quota cuoi tuan, reset ngay moi, va che do offline sau 3 ngay."""
    # Thu 7 08:00 gio VN (= 01:00 UTC) -> cuoi tuan dung weekend quota (120 phut).
    clock = FakeClock(datetime(2026, 11, 21, 1, 0, 0, tzinfo=UTC))
    tk = Timekeeper(
        device_id="dev_01",
        policy=_make_policy_dict(
            daily_quota_min={"weekday": 60, "weekend": 120},
            offline={"mode": "fail_open_limited", "after_days": 3},
        ),
        monotonic_fn=lambda: clock.mono,
        wall_clock_fn=lambda: clock.wall,
        local_tz=VN_TZ,
    )
    assert tk.remaining_sec() == pytest.approx(120 * 60)

    # Mat mang 4 ngay (> 3 ngay) voi fail_open_limited -> khong khoa cung oan khi het gio.
    clock.advance(4 * 86400)
    tk.tick(screen_locked=True)  # sang ngay moi, reset dem
    clock.advance(61 * 60)  # dung vuot 60p ngay thuong
    res_open = tk.tick()
    assert not res_open.should_lock_now
    assert res_open.remaining_sec == 0.0

    # Voi fail_closed -> mat mang > 3 ngay bi khoa ngay.
    tk.update_policy(
        _make_policy_dict(
            policy_version=3,
            offline={"mode": "fail_closed", "after_days": 3},
        )
    )
    res_closed = tk.tick()
    assert res_closed.state == "locked"
    assert res_closed.should_lock_now


def test_policy_validation_rejects_invalid_schedule_and_quota() -> None:
    """Bao dam TimePolicy tu choi policy sai cau truc."""
    with pytest.raises(ValueError):
        TimePolicy.from_policy_dict(
            _make_policy_dict(daily_quota_min={"weekday": 0, "weekend": 60})
        )
    with pytest.raises(ValueError):
        TimePolicy.from_policy_dict(_make_policy_dict(schedule=[[1] * 10]))


def test_slow_repeated_clock_rollbacks_and_cross_reboot_high_water_mark() -> None:
    """Chong chinh lui gio nho nhieu lan (-45s x 3) va chong reboot + lui dong ho BIOS."""
    clock = FakeClock(datetime(2026, 11, 16, 1, 0, 0, tzinfo=UTC))
    tk = Timekeeper(
        device_id="dev_01",
        policy=_make_policy_dict(daily_quota_min={"weekday": 60, "weekend": 120}),
        monotonic_fn=lambda: clock.mono,
        wall_clock_fn=lambda: clock.wall,
        local_tz=VN_TZ,
    )

    # Lui dong ho tung buoc nho -45s (< nguong 60s moi tick) 3 lan lien tiep (= -135s).
    tamper_events: list[dict] = []
    for _ in range(3):
        clock.advance(10)
        clock.tamper_wall(-45)
        tamper_events.extend(tk.tick().events)
    assert tk.clock_tamper_detected is True
    assert tk.used_sec_today == 30
    assert any(ev["subject"] == "clock_tamper" for ev in tamper_events)
    _assert_valid_events(tamper_events)

    # Gia lap dung duoc 50 phut roi khoi dong lai may + lui dong ho Windows ve hom qua (-86400s).
    clock.advance(2970)
    tk.tick()
    assert tk.used_sec_today == 3000
    saved = tk.export_state()

    reboot_clock = FakeClock(datetime(2026, 11, 15, 1, 0, 0, tzinfo=UTC))  # lui 1 ngay!
    tk_after_reboot = Timekeeper(
        device_id="dev_01",
        policy=_make_policy_dict(daily_quota_min={"weekday": 60, "weekend": 120}),
        monotonic_fn=lambda: reboot_clock.mono,
        wall_clock_fn=lambda: reboot_clock.wall,
        local_tz=VN_TZ,
    )
    rollback_ev = tk_after_reboot.restore_state(saved)
    assert rollback_ev is not None
    assert rollback_ev["subject"] == "clock_tamper"
    assert tk_after_reboot.clock_tamper_detected is True
    assert tk_after_reboot.used_sec_today == 3000  # Khong he bi reset ve 0!
    assert tk_after_reboot.remaining_sec() == pytest.approx(600.0)
    _assert_valid_events([rollback_ev])


def test_pinned_timezone_bounded_unlock_and_offline_forward_jump_defense() -> None:
    """Chong doi mui gio Windows, unlock khong vo han, reboot reset offline & tua tien BIOS +1 ngay."""
    # 1. Mui gio ghim trong Policy (Asia/Ho_Chi_Minh = UTC+7): 14:05 UTC = 21:05 VN -> ngoai lich!
    clock = FakeClock(datetime(2026, 11, 16, 14, 5, 0, tzinfo=UTC))
    tk = Timekeeper(
        device_id="dev_01",
        policy=_make_policy_dict(
            daily_quota_min={"weekday": 60, "weekend": 120},
            timezone="Asia/Ho_Chi_Minh",
            offline={"mode": "fail_closed", "after_days": 3},
        ),
        monotonic_fn=lambda: clock.mono,
        wall_clock_fn=lambda: clock.wall,
    )
    clock.advance(1)
    assert tk.tick().state == "locked"

    # 2. Lenh unlock chi mo tam 10 phut -> sau 10 phut tu khoa lai theo lich 7x48.
    tk.apply_command("unlock", minutes=10, set_by="Mẹ")
    clock.advance(5 * 60)
    assert tk.tick().state == "active"
    clock.advance(6 * 60)  # vuot 10 phut unlock
    assert tk.tick().state == "locked"

    # 3. Tua TIEN dong ho BIOS +2 ngay (sang Thu 4) khi offline -> bi chan reset quota!
    saved = tk.export_state()
    assert saved["used_sec_today"] >= 300
    forward_clock = FakeClock(datetime(2026, 11, 18, 1, 0, 0, tzinfo=UTC))
    tk_fwd = Timekeeper(
        device_id="dev_01",
        policy=_make_policy_dict(
            daily_quota_min={"weekday": 60, "weekend": 120},
            offline={"mode": "fail_closed", "after_days": 3},
        ),
        monotonic_fn=lambda: forward_clock.mono,
        wall_clock_fn=lambda: forward_clock.wall,
        local_tz=VN_TZ,
    )
    fwd_ev = tk_fwd.restore_state(saved)
    assert fwd_ev is not None and fwd_ev["subject"] == "clock_tamper"
    assert tk_fwd.used_sec_today >= 300  # Khong reset ve 0 khi tua tien BIOS!

    # 4. Khoi dong lai may khong reset bo dem offline 3 ngay (fail_closed).
    saved_old = dict(saved)
    saved_old["last_server_sync_utc"] = "2026-11-10T01:00:00Z"  # cach 6 ngay > 3 ngay
    tk_offline = Timekeeper(
        device_id="dev_01",
        policy=_make_policy_dict(
            daily_quota_min={"weekday": 60, "weekend": 120},
            offline={"mode": "fail_closed", "after_days": 3},
        ),
        monotonic_fn=lambda: clock.mono,
        wall_clock_fn=lambda: datetime(2026, 11, 16, 1, 0, 0, tzinfo=UTC),
        local_tz=VN_TZ,
    )
    tk_offline.restore_state(saved_old)
    assert tk_offline.tick().state == "locked"


def test_add_time_and_unlock_grant_real_remaining_minutes_even_when_used_exceeds_lowered_quota() -> (
    None
):
    """Khi tre da dung 40p roi phu huynh ha quota xuong 1p -> add_time(15) phai cap du 15p (khong bi 0s)."""
    clock = FakeClock(datetime(2026, 12, 28, 7, 0, 0, tzinfo=UTC))  # 14:00 VN (trong lich)
    tk = Timekeeper(
        device_id="dev_01",
        policy=_make_policy_dict(daily_quota_min={"weekday": 90, "weekend": 120}),
        monotonic_fn=lambda: clock.mono,
        wall_clock_fn=lambda: clock.wall,
        local_tz=VN_TZ,
    )

    # Tre da dung 40 phut (2400s).
    clock.advance(2400)
    tk.tick()
    assert tk.used_sec_today == 2400

    # Phu huynh ha quota ngay thuong xuong 1 phut (60s) -> vao grace -> khoa.
    tk.update_policy(
        _make_policy_dict(policy_version=2, daily_quota_min={"weekday": 1, "weekend": 120})
    )
    clock.advance(1)
    assert tk.tick().state == "grace"
    clock.advance(61)
    assert tk.tick().state == "locked"
    assert tk.get_status()["remaining_min"] == 0.0

    # 1. Phu huynh duyet xin them 15 phut -> tre PHAI co dung 15.0 phut con lai (900s)!
    tk.apply_command("add_time", minutes=15, set_by="Bố Huy")
    assert tk.remaining_sec() == pytest.approx(900.0)
    assert tk.get_status()["remaining_min"] == pytest.approx(15.0)
    clock.advance(10)
    r_active = tk.tick()
    assert r_active.state == "active"
    assert r_active.remaining_sec == pytest.approx(890.0)

    # 2. Het 15 phut do -> khoa -> phu huynh bam Mo khoa (unlock 30p) -> hien dung 30.0 phut!
    clock.advance(900)
    tk.tick()
    clock.advance(61)
    assert tk.tick().state == "locked"
    tk.apply_command("unlock", minutes=30, set_by="Bố Huy")
    assert tk.remaining_sec() == pytest.approx(1800.0)
    assert tk.get_status()["remaining_min"] == pytest.approx(30.0)
    clock.advance(60)
    r_unlock = tk.tick()
    assert r_unlock.state == "active"
    assert r_unlock.remaining_sec == pytest.approx(1740.0)

    # 3. Phu huynh vao Luat dung may HA han muc ngay thuong (tu 20p -> 1p) -> xoa bonus/override cu,
    # ep vao grace/khoa ngay lap tuc chu khong giu 30p unlock cu!
    tk.update_policy(
        _make_policy_dict(policy_version=3, daily_quota_min={"weekday": 20, "weekend": 120})
    )
    tk.apply_command("add_time", minutes=15, set_by="Bố Huy")
    assert tk.remaining_sec() >= 900.0
    tk.update_policy(
        _make_policy_dict(policy_version=4, daily_quota_min={"weekday": 1, "weekend": 120})
    )
    assert tk.remaining_sec() == 0.0
    clock.advance(1)
    assert tk.tick().state == "grace"

    # 4. Khi tre van con 15 phut trong han muc -> phu huynh bam Khoa ngay roi bam Mo khoa (unlock)
    # -> PHAI giu dung 15 phut cu (KHONG nhay len 30 phut)!
    tk.apply_command("add_time", minutes=15, set_by="Bố Huy")
    assert tk.remaining_sec() == pytest.approx(900.0)
    tk.apply_command("lock", set_by="Bố Huy")
    assert tk.remaining_sec() == 0.0
    clock.advance(30)
    tk.apply_command("unlock", set_by="Bố Huy")
    assert tk.remaining_sec() == pytest.approx(900.0)
    assert tk.get_status()["remaining_min"] == pytest.approx(15.0)

    # 5. Sau 21:00 (ngoai khung 07:00-21:00), du han muc ngay van con 90p nhung phu huynh
    # bam +15 phut -> phai hien DUNG 15.0 phut con lai (khong phai 105p), next_lock_at sau
    # dung 15 phut, va tu khoa lai ngay khi het 15 phut do!
    night_clock = FakeClock(datetime(2026, 12, 28, 14, 45, 0, tzinfo=UTC))  # 21:45 VN
    tk_night = Timekeeper(
        device_id="dev_01",
        policy=_make_policy_dict(daily_quota_min={"weekday": 90, "weekend": 120}),
        monotonic_fn=lambda: night_clock.mono,
        wall_clock_fn=lambda: night_clock.wall,
        local_tz=VN_TZ,
    )
    night_clock.advance(1)
    assert tk_night.tick().state == "locked"
    tk_night.apply_command("add_time", minutes=15, set_by="Bố Huy")
    assert tk_night.remaining_sec() == pytest.approx(900.0)
    night_status = tk_night.get_status()
    assert night_status["remaining_min"] == pytest.approx(15.0)
    assert night_status["next_lock_at"] == "2026-12-28T15:00:01Z"
    night_clock.advance(60)
    r_night = tk_night.tick()
    assert r_night.state == "active"
    assert r_night.remaining_sec == pytest.approx(840.0)
    night_clock.advance(14 * 60 + 1)  # qua dung 15 phut mo them ban dem
    assert tk_night.tick().state == "locked"

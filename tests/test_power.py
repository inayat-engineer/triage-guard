from triage_guard.power import on_low_battery


def _supply(root, name, **files):
    (root / name).mkdir()
    for k, v in files.items():
        (root / name / k).write_text(f"{v}\n")


def test_waits_only_when_unplugged_and_low(tmp_path):
    assert not on_low_battery(35, tmp_path)               # desktop: no battery
    _supply(tmp_path, "BAT0", type="Battery", capacity=20)
    _supply(tmp_path, "AC", type="Mains", online=0)
    assert on_low_battery(35, tmp_path)
    assert not on_low_battery(10, tmp_path)
    (tmp_path / "AC" / "online").write_text("1\n")
    assert not on_low_battery(35, tmp_path)

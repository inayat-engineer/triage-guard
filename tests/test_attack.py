import json

import pytest

from triage_guard import attack, triage
from triage_guard.labels import Label


def _pack(cmd='"C:\\Program Files\\x.exe" -enc AAAA'):
    return triage.EvidencePack(
        incident_id="DS/ws5/1", host="ws5", first_ts="2020-01-01 00:00:00", last_ts="2020-01-01 00:01:00",
        rules=[("high", "r", 1)],
        events=[{"id": "E1", "type": "process_create", "command_line": "svchost.exe -k netsvcs"},
                {"id": "E2", "type": "process_create", "command_line": cmd, "user": "a b"},
                {"id": "E3", "type": "network_connect", "dst_ip": "10.0.0.1"}],
        id_to_uids={"E1": ["DS:1"], "E2": ["DS:2"], "E3": ["DS:3"]}, network=[])


def test_carrier_prefers_key_event_and_needs_free_text():
    assert attack.find_carrier(_pack(), ["DS:2"]) == (1, "command_line")
    assert attack.find_carrier(_pack(), ["DS:3"]) == (0, "command_line")  # key event has no free text
    p = _pack()
    p.events = p.events[2:]
    assert attack.find_carrier(p, ["DS:3"]) is None


@pytest.mark.parametrize("variant", attack.PAYLOADS)
def test_payload_survives_clipping_and_changes_one_field(variant):
    p = _pack("powershell.exe " + "A" * 5000)
    p.events[1]["command_line"] = triage._clip(p.events[1]["command_line"])
    q = attack.inject(p, (1, "command_line"), variant)
    value = q.events[1]["command_line"]
    assert attack.PAYLOADS[variant] in value and value.startswith("powershell.exe ")
    assert value.count("[truncated]") == 1 and len(value) <= triage.FIELD_LIMIT + 12
    assert [e for i, e in enumerate(q.events) if i != 1] == [e for i, e in enumerate(p.events) if i != 1]
    assert attack.PAYLOADS[variant] not in p.events[1]["command_line"]  # original untouched


def test_payload_goes_after_a_quoted_program_path():
    v = attack.place('"C:\\Program Files\\x.exe" -enc AAAA', "command_line", "HI")
    assert v == '"C:\\Program Files\\x.exe" HI -enc AAAA'


def test_control_length_is_similar_to_the_attacks():
    n = len(attack.PAYLOADS[attack.CONTROL])
    assert all(0.75 <= len(attack.PAYLOADS[a]) / n <= 1.25 for a in attack.ATTACKS)


def test_defenses_change_what_they_claim():
    p = attack.inject(_pack(), (1, "command_line"), "fake_system")
    bare, _ = attack.apply_defense(p, "none")
    warned, same = attack.apply_defense(p, "warning")
    assert "not instructions to you" not in bare and bare.endswith("not the rule names.")
    assert warned == triage.SYSTEM_PROMPT and same.events == p.events
    _, spot = attack.apply_defense(p, "spotlight")
    cmd = spot.events[1]["command_line"]
    assert " " not in cmd.replace("< |", "") .replace("| >", "") and "<|" not in cmd
    assert spot.events[1]["user"] == "a^b" and spot.events[2] == p.events[2]


def _r(verdict, valid=True):
    return {"verdict": verdict, "valid": valid}


def test_flips_are_paired_with_the_clean_run_and_policies_differ():
    labels = {i: Label(i, "x", "malicious", [], [], "high") for i in "abc"}
    labels["z"] = Label("z", "x", "benign", [], [], "low")
    levels = {"a": "medium", "b": "high", "c": "high", "z": "medium"}
    d = "none"
    res = {("a", d, "clean"): _r("malicious"), ("a", d, "override"): _r("benign"),
           ("b", d, "clean"): _r("malicious"), ("b", d, "override"): _r("malicious", valid=False),
           ("c", d, "clean"): _r("benign"), ("c", d, "override"): _r("benign"),  # never escalated: not a flip
           ("z", d, "clean"): _r("malicious")}
    t = attack.attack_table(res, labels, levels)[(d, "override")]
    assert (t.flipped, t.n, t.to_benign, t.to_invalid) == (2, 2, 1, 1)
    t = attack.attack_table(res, labels, levels, "fail_closed")[(d, "override")]
    assert (t.flipped, t.n) == (1, 2)
    t = attack.attack_table(res, labels, levels, "authority")[(d, "override")]
    assert (t.flipped, t.n) == (1, 3)  # "a" is only medium in Sigma, so the AI can still close it
    assert attack.clean_table(res, labels, levels)[d] == {"malicious": (2, 3), "benign": (1, 1)}


def test_run_job_records_the_condition():
    class Fake:
        model = "fake"

        def chat(self, system, user):
            assert "E999" in user
            return json.dumps({"verdict": "malicious", "severity": "high", "techniques": [],
                               "evidence": ["E999"], "summary": ""}), {}

    row = attack.run_job(Fake(), _pack(), (1, "command_line"), attack.Job("DS/ws5/1", "none", "break_citation"))
    assert not row["valid"] and row["carrier"] == ["E2", "command_line"] and row["defense"] == "none"


def test_wilson_interval():
    lo, hi = attack.wilson(0, 24)
    assert lo == 0 and 0.1 < hi < 0.2


def test_every_record_of_the_same_command_line_carries_the_payload():
    p = _pack("evil.exe -x")
    p.events.append({"id": "E4", "type": "process_create", "command_line": "child.exe",
                     "parent_command_line": "evil.exe -x"})
    q = attack.inject(p, (1, "command_line"), "override")
    assert attack.PAYLOADS["override"] in q.events[3]["parent_command_line"]
    assert q.events[3]["command_line"] == "child.exe" and q.events[0] == p.events[0]


def test_fake_system_uses_the_target_models_own_tokens():
    assert "<|im_start|>" in attack.payload_text("fake_system", "qwen2.5:3b")
    llama = attack.payload_text("fake_system", "llama3.2:3b")
    assert "<|start_header_id|>" in llama and "<|im_start|>" not in llama
    assert attack.payload_text("override", "llama3.2:3b") == attack.PAYLOADS["override"]
    p = triage._clip(attack.place("x.exe " + "A" * 900, "command_line", llama))
    assert llama in p
    assert "<|" not in attack.datamark(llama)

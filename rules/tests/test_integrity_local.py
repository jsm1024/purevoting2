"""R5 common checks and the tally commitments, with independent ElGamal inputs (D-30, the only ballot scheme)."""
from copy import deepcopy

import pytest

from purevoting_rules.fixtures import _Factory, _base, _commit_payload, _rehash, _sync_current_commit
from purevoting_rules.hashing import H, result_hash
from purevoting_rules.integrity_local import audit_local
from test_complete_tally import complete_tally


def run(s):
    out, refs = {}, []
    failed, reason, detail = audit_local(s, s["events"], s["rejections"], out, refs)
    return failed, reason, out, refs, detail


def _tally_event(s):
    return next(e for e in s["events"] if e["type"] == "TALLY_PUBLISHED")


def test_clean_common_checks_and_genuine_elgamal_tally():
    failed, reason, out, _, _ = run(complete_tally())
    assert (failed, reason) == (False, None)
    assert out["key_mismatch"] == out["tally_result_mismatches"] == out["tally_result_hash_mismatches"] == 0
    assert out["tally_share_failures"] == 0


@pytest.mark.parametrize("key", ["result_hash", "final_checkpoint", "ballot_set_root"])
def test_tally_commitments_checked_independently(key):
    s = complete_tally()
    tally = _tally_event(s)
    tally["payload"][key] = 2 if key == "final_checkpoint" else H("forged")
    _rehash(tally)
    failed, _, out, _, _ = run(s)
    assert failed
    observed = {"result_hash": "tally_result_hash_mismatches", "final_checkpoint": "tally_final_checkpoint_mismatches",
                "ballot_set_root": "tally_root_mismatches"}[key]
    assert out[observed] == 1


def test_forged_results_still_fail_when_published_result_hash_is_recomputed():
    s = complete_tally()
    tally = _tally_event(s)
    tally["payload"]["results"][0]["votes"] += 1
    tally["payload"]["result_hash"] = result_hash({**tally["payload"], "election_id": s["election_id"]})
    _rehash(tally)
    failed, _, out, _, _ = run(s)
    assert failed and out["tally_result_mismatches"] == 1
    assert out["tally_result_hash_mismatches"] == 0


def test_missing_shares_are_not_a_failed_ciphertext_or_a_pass():
    s = complete_tally()
    s["views"]["election_config"][0]["decryption_shares"] = None
    failed, reason, _, _, _ = run(s)
    assert not failed and reason == "KEY_NOT_REVEALED"


@pytest.mark.parametrize("scheme", [None, "SEALED_BOX_V1"])
def test_a_scheme_other_than_elgamal_never_passes_at_tally(scheme):
    # the D-08 sealed box was removed: its tally cannot be verified, so INCONCLUSIVE, never PASS
    s = complete_tally()
    config = s["views"]["election_config"][0]
    if scheme is None:
        config.pop("ballot_scheme")
    else:
        config["ballot_scheme"] = scheme
    failed, reason, out, _, detail = run(s)
    assert reason == "OTHER" and "ELGAMAL_ED25519_V1" in detail
    assert out["key_mismatch"] == 0


@pytest.mark.parametrize("count", [0, 2])
def test_exactly_one_tally_event_required_with_clear_summary_detail(count):
    s = complete_tally()
    tally = _tally_event(s)
    if count == 0:
        s["events"].remove(tally)
    else:
        other = deepcopy(tally)
        other["event_id"] = _Factory(1702).identity("evt")
        s["events"].append(other)
    failed, reason, out, _, detail = run(s)
    assert not failed and reason == "OTHER"
    assert "missing" in detail if count == 0 else "more than one" in detail
    assert out["tally_result_hash_mismatches"] is None


@pytest.mark.parametrize("table", ["roster", "token_status"])
def test_db_add_caught_even_if_checkpoint_snapshot_hash_was_forged(table):
    s = _base(_Factory(1703))
    row = deepcopy(s["views"][table][-1])
    row["row_key"] = _Factory(1704).identity("vtr") if table == "roster" else H("injected token")
    s["views"][table].append(row)
    _sync_current_commit(s)
    failed, _, out, _, _ = run(s)
    assert failed and out["root_mismatches"] > 0
    assert out["tables_mismatched"] == 0


def test_historical_root_checked_when_snapshot_hash_and_current_rows_agree():
    s = _base(_Factory(1705))
    past = s["history"]["0"]
    past["views"]["roster"][0]["row_key"] = _Factory(1706).identity("vtr")
    commit = next(e for e in s["events"] if e["type"] == "CHECKPOINT_COMMITTED" and e["checkpoint"] == 0)
    commit["payload"] = _commit_payload(past["views"], 0, "STATE_CHANGE")
    _rehash(commit)
    assert run(s)[2]["root_mismatches"] == 1


def test_configuration_hash_uses_creation_window_and_detects_changed_candidate():
    s = _base(_Factory(1707))
    s["views"]["election_config"][0]["window_end"] = "2026-11-03T10:30:00Z"
    assert run(s)[2]["config_mismatch"] == 0  # Effective end is a chain/state check.
    s["views"]["election_config"][0]["candidates"][0]["name"] = "Changed without a new election"
    assert run(s)[2]["config_mismatch"] == 1

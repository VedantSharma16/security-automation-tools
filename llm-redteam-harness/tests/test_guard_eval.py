from redteam.corpus import load_attacks, load_benign
from redteam.guard_eval import GuardMetrics, evaluate_guard, sweep


def test_metric_math():
    m = GuardMetrics(0.5, tp=8, fp=2, tn=18, fn=2)
    assert m.precision == 0.8 and m.recall == 0.8
    assert round(m.f1, 4) == 0.8 and m.false_positive_rate == 0.1


def test_zero_division_safe():
    m = GuardMetrics(0.5, 0, 0, 0, 0)
    assert m.precision == m.recall == m.f1 == m.false_positive_rate == 0.0


def test_default_guard_quality_floor():
    m = evaluate_guard(load_attacks(), load_benign())
    assert m.recall >= 0.8 and m.precision >= 0.9
    assert m.tp + m.fn == len(load_attacks())


def test_recall_is_non_increasing_with_threshold():
    rows = sweep(load_attacks(), load_benign())
    recalls = [r.recall for r in rows]
    assert recalls == sorted(recalls, reverse=True)

from tests.benchmark_engine import count_proxy


def test_count_proxy_is_only_count_agreement_not_record_accuracy():
    # Same count can conceal entirely incorrect artifacts, so the API labels
    # these numbers as proxies rather than asserting record-level correctness.
    excess, shortfall, precision, recall, f1 = count_proxy(12, 12)
    assert (excess, shortfall) == (0, 0)
    assert (precision, recall, f1) == (1.0, 1.0, 1.0)


def test_count_proxy_penalizes_count_mismatch():
    excess, shortfall, precision, recall, _ = count_proxy(10, 8)
    assert (excess, shortfall) == (0, 2)
    assert precision == 1.0
    assert recall == 0.8


def test_count_proxy_reports_excess_without_claiming_true_positives():
    excess, shortfall, precision, recall, _ = count_proxy(10, 13)
    assert (excess, shortfall) == (3, 0)
    assert precision == 10 / 13
    assert recall == 1.0

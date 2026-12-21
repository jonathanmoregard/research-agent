"""The reading-order lint (`reading_order.py`): its rules, its ratchet, and the
ratchet held over this repository's Python."""

from __future__ import annotations

import json
import textwrap

import reading_order

COMPLIANT = """
class Session:
    def cookie(self):
        return parse_cookie(self)


def parse_cookie(session):
    return session


ROUTES = [Session]


def serve():
    bind()
    run()


def bind():
    pass


def run():
    log()


def log():
    pass


def _debug_dump():
    pass
"""

ONE_MISPLACED = """
def _run():
    pass


def serve():
    _run()
"""

TWO_MISPLACED = """
def _bind():
    pass


def _run():
    pass


def serve():
    _bind()
    _run()
"""


def test_the_repository_sits_exactly_at_its_ceilings():
    problems = reading_order.check(reading_order.REPO_ROOT, reading_order.CEILINGS)
    assert not problems, "\n".join(problems)


def test_the_repository_scan_reads_the_whole_tree():
    assert len(reading_order.counts(reading_order.REPO_ROOT)) > 50


def test_a_file_in_reading_order_passes():
    assert _rules(COMPLIANT) == []


def test_rule_1_a_class_after_a_free_function():
    source = """
    def serve():
        pass


    class Session:
        pass
    """
    assert _rules(source) == [1]


def test_rule_1_a_helper_above_its_class():
    source = """
    def parse_cookie(session):
        return session


    class Session:
        def cookie(self):
            return parse_cookie(self)
    """
    assert _rules(source) == [1, 2]


def test_rule_1_a_class_split_by_another_class():
    source = """
    class Session:
        def cookie(self):
            return _parse_cookie(self)


    class Route:
        pass


    def _parse_cookie(session):
        return session
    """
    assert _rules(source) == [1]


def test_rule_2_a_callee_above_its_only_caller():
    assert _rules(ONE_MISPLACED) == [2]


def test_rule_3_a_single_use_helper_away_from_its_caller():
    source = """
    def serve():
        bind()


    def other():
        pass


    def bind():
        pass
    """
    assert _rules(source) == [3]


def test_rule_3_leaves_a_function_with_two_callers_to_rule_2():
    source = """
    def serve():
        log()


    def run():
        log()


    def log():
        pass
    """
    assert _rules(source) == []


def test_rule_4_a_private_entry_point_above_a_public_one():
    source = """
    def _debug_dump():
        pass


    def serve():
        pass
    """
    assert _rules(source) == [4]


def test_rule_5_a_statement_above_the_class_it_names():
    source = """
    FACTORY = lambda: Session()


    class Session:
        pass
    """
    assert _rules(source) == [5]


def test_methods_in_reading_order_pass():
    source = """
    class Session:
        def open(self):
            return self._read()

        def _read(self):
            return Session._parse(self)

        @staticmethod
        def _parse(session):
            return session

        @classmethod
        def build(cls):
            return cls._make()

        @classmethod
        def _make(cls):
            return cls()
    """
    assert _rules(source) == []


def test_a_method_above_its_only_caller():
    source = """
    class Session:
        def _read(self):
            return 1

        def open(self):
            return self._read()
    """
    assert _rules(source) == [2]


def test_a_local_that_shadows_a_function_is_not_a_call():
    source = """
    def helper():
        pass


    def serve():
        helper = 1
        return helper
    """
    assert _rules(source) == []


def test_a_property_and_its_setter_are_twins():
    source = """
    class Session:
        @property
        def user(self):
            return self._user

        @user.setter
        def user(self, value):
            self._user = value
    """
    assert _rules(source) == []


def test_a_decorator_pins_the_function_it_runs():
    source = """
    def _register(function):
        return function


    @_register
    def handler():
        pass


    def main():
        pass
    """
    assert _rules(source) == []


def test_a_class_body_pins_the_function_it_calls():
    source = """
    def _default():
        return 1


    class Config:
        value = _default()
    """
    assert _rules(source) == []


def test_a_load_time_call_pins_what_the_function_calls():
    source = """
    def _part():
        return 1


    def _build():
        return _part()


    TABLE = _build()


    def main():
        return TABLE
    """
    assert _rules(source) == []


def test_a_class_body_call_pins_what_the_function_calls():
    source = """
    def _make():
        return _helper()


    def _helper():
        return 1


    class Config:
        value = _make()
    """
    assert _rules(source) == []


def test_a_lambda_in_a_class_body_pins_what_it_names():
    source = """
    def _norm(item):
        return item


    class Table:
        ORDER = sorted([2, 1], key=lambda item: _norm(item))
    """
    assert _rules(source) == []


def test_a_table_of_lambdas_pins_only_the_functions_it_names():
    source = """
    def _parse(arguments):
        return arguments


    def _on_start(arguments):
        return _parse(arguments)


    HANDLERS = {"start": lambda arguments: _on_start(arguments)}


    def main():
        return HANDLERS
    """
    assert _rules(source) == [2]


def test_a_load_time_name_pins_only_the_function_it_names():
    source = """
    def _shared():
        pass


    def _on_start():
        return _shared()


    HANDLERS = {"start": _on_start}


    def main():
        return HANDLERS
    """
    assert _rules(source) == [2]


def test_a_lambda_in_a_load_time_statement_pins_what_it_calls():
    mid_file = """
    def _norm(item):
        return item


    ORDER = sorted([2, 1], key=lambda item: _norm(item))


    def main():
        return ORDER
    """
    trailing = """
    def _rank(item):
        return item


    ORDER = sorted([2, 1], key=lambda item: _rank(item))
    """
    assert _rules(mid_file) == []
    assert _rules(trailing) == []


def test_a_call_cycle_reached_from_an_entry_point_holds_no_entry_point():
    source = """
    def main():
        _walk()


    def _walk():
        _visit()


    def _visit():
        _walk()


    def report():
        pass
    """
    assert _rules(source) == []


def test_a_trailing_main_guard_pins_nothing():
    source = """
    def _debug_dump():
        pass


    def main():
        pass


    if __name__ == "__main__":
        main()
    """
    assert _rules(source) == [4]


def test_a_misplaced_item_counts_once_however_many_rules_it_breaks():
    assert reading_order.count(ONE_MISPLACED) == 1
    assert reading_order.count(TWO_MISPLACED) == 2
    assert reading_order.count(textwrap.dedent("""
        def parse_cookie(session):
            return session


        class Session:
            def cookie(self):
                return parse_cookie(self)
        """)) == 1


def test_a_file_that_does_not_parse_fails_the_check_and_keeps_its_ceiling(tmp_path):
    assert reading_order.count("def (") is None
    ceilings = _tree(tmp_path, {"a.py": "def ("}, {"a.py": 5})
    [problem] = reading_order.check(tmp_path, ceilings, ["a.py"])
    assert problem.startswith("a.py: does not parse")
    reading_order.lower(tmp_path, ceilings, ["a.py"])
    assert json.loads(ceilings.read_text()) == {"a.py": 5}


def test_the_ratchet_holds_when_every_count_is_at_its_ceiling(tmp_path):
    ceilings = _tree(tmp_path, {"a.py": ONE_MISPLACED, "b.py": COMPLIANT}, {"a.py": 1})
    assert reading_order.check(tmp_path, ceilings, ["a.py", "b.py"]) == []


def test_the_ratchet_fails_a_rise_and_shows_what_is_misplaced(tmp_path):
    ceilings = _tree(tmp_path, {"a.py": TWO_MISPLACED}, {"a.py": 1})
    [problem] = reading_order.check(tmp_path, ceilings, ["a.py"])
    assert "a.py: 2 misplaced, ceiling 1" in problem
    assert "rule 2: function _bind comes before every caller (function serve)" in problem


def test_the_ratchet_fails_a_file_with_no_ceiling(tmp_path):
    ceilings = _tree(tmp_path, {"new.py": ONE_MISPLACED}, {})
    [problem] = reading_order.check(tmp_path, ceilings, ["new.py"])
    assert "new.py: 1 misplaced, ceiling 0" in problem


def test_the_ratchet_fails_a_fall_until_the_ceiling_is_lowered(tmp_path):
    ceilings = _tree(tmp_path, {"a.py": ONE_MISPLACED}, {"a.py": 2})
    [problem] = reading_order.check(tmp_path, ceilings, ["a.py"])
    assert "a.py: 1 misplaced, ceiling 2" in problem
    assert reading_order.LOWER in problem
    reading_order.lower(tmp_path, ceilings, ["a.py"])
    assert json.loads(ceilings.read_text()) == {"a.py": 1}
    assert reading_order.check(tmp_path, ceilings, ["a.py"]) == []


def test_the_ratchet_fails_a_ceiling_for_a_file_that_is_gone(tmp_path):
    ceilings = _tree(tmp_path, {"b.py": COMPLIANT}, {"gone.py": 1})
    [problem] = reading_order.check(tmp_path, ceilings, ["b.py"])
    assert "gone.py" in problem and reading_order.LOWER in problem
    reading_order.lower(tmp_path, ceilings, ["b.py"])
    assert json.loads(ceilings.read_text()) == {}


def test_lower_never_adds_or_raises_a_ceiling(tmp_path):
    files = {"new.py": ONE_MISPLACED, "rose.py": TWO_MISPLACED, "fell.py": ONE_MISPLACED, "clean.py": COMPLIANT}
    ceilings = _tree(tmp_path, files, {"rose.py": 1, "fell.py": 3, "clean.py": 2})
    assert reading_order.lower(tmp_path, ceilings, list(files)) == {"fell.py": 1, "rose.py": 1}
    assert json.loads(ceilings.read_text()) == {"fell.py": 1, "rose.py": 1}


def _rules(source):
    return sorted({breach.rule for breach in reading_order.breaches(textwrap.dedent(source))})


def _tree(root, files, ceilings):
    for name, source in files.items():
        (root / name).write_text(source)
    path = root / "ceilings.json"
    path.write_text(json.dumps(ceilings))
    return path

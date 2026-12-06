from src.strutil import collapse_spaces, word_count
from tests.context import collect


def test_collapse_spaces():
    assert collapse_spaces("  a   b \n c ") == "a b c"


def test_word_count():
    assert word_count("one two  three") == 3

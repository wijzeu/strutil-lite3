from src.strutil import last_word


def test_last_word_b():
    assert last_word("alpha beta gamma") == "gamma"

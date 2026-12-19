def test_prompt_too_long(ask):
    assert ask("bob", "x " * 1500).status_code == 413


def test_rate_limit(ask, settings):
    codes = [ask("bob", "office hours?").status_code for _ in range(settings.rate_limit_per_minute + 1)]
    assert codes[-1] == 429 and codes[0] == 200

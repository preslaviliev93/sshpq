from sshpq.sshconfig import MAYBE, NO, YES, SSHConfig, host_matches, match_applies


def write(tmp_path, text, name="config"):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def test_aliases_skip_patterns(tmp_path):
    cfg = SSHConfig.load(write(tmp_path, "Host a b\n  User x\nHost *.lan !c\nHost c\nHost a\n"))
    assert cfg.aliases() == ["a", "b", "c"]


def test_missing_file_is_empty(tmp_path):
    cfg = SSHConfig.load(tmp_path / "nope")
    assert cfg.aliases() == []
    assert cfg.winning("KexAlgorithms", "x") == (None, True)


def test_host_matches_negation_and_wildcards():
    assert host_matches(["*.lan"], "db.lan")
    assert not host_matches(["*.lan", "!db.lan"], "db.lan")
    assert host_matches(["web?"], "web1")
    assert not host_matches(["web?"], "web10")
    assert host_matches(["a,b"], "b")
    assert not host_matches(["!a"], "b")  # negation alone never matches


def test_first_value_wins_global_before_host(tmp_path):
    cfg = SSHConfig.load(write(tmp_path, "KexAlgorithms curve25519-sha256\nHost a\n  KexAlgorithms x\n"))
    d, certain = cfg.winning("kexalgorithms", "a")
    assert d.lineno == 1 and d.block is None and certain


def test_host_block_order(tmp_path):
    text = "Host *\n  ServerAliveInterval 5\nHost a\n  KexAlgorithms one\nHost *\n  KexAlgorithms two\n"
    cfg = SSHConfig.load(write(tmp_path, text))
    assert cfg.winning("KexAlgorithms", "a")[0].value == "one"
    assert cfg.winning("KexAlgorithms", "b")[0].value == "two"


def test_equals_syntax_and_case(tmp_path):
    cfg = SSHConfig.load(write(tmp_path, "host=a\n\tKEXALGORITHMS=foo,bar\n"))
    d, _ = cfg.winning("KexAlgorithms", "a")
    assert d.value == "foo,bar"


def test_include_relative_glob_and_restore(tmp_path):
    (tmp_path / "conf.d").mkdir()
    write(tmp_path, "Host inc\n  KexAlgorithms from-include\n", "conf.d/10-inc.conf")
    root = write(tmp_path, "Host top\n  Include conf.d/*.conf\n  User toponly\nHost other\n")
    cfg = SSHConfig.load(root)
    assert "inc" in cfg.aliases()
    # Included Host block only applies when the enclosing Host also matches.
    assert cfg.winning("KexAlgorithms", "inc")[0] is None
    d, _ = cfg.winning("User", "top")
    assert d.value == "toponly"  # block state restored after Include


def test_include_at_top_level(tmp_path):
    write(tmp_path, "KexAlgorithms from-include\n", "extra.conf")
    cfg = SSHConfig.load(write(tmp_path, "Include extra.conf\nHost a\n"))
    d, _ = cfg.winning("KexAlgorithms", "a")
    assert d.value == "from-include" and d.path.name == "extra.conf"


def test_match_evaluation():
    assert match_applies(["all"], "a") == YES
    assert match_applies(["host", "*.lan"], "x", "db.lan") == YES
    assert match_applies(["originalhost", "db"], "db", "10.0.0.1") == YES
    assert match_applies(["host", "*.lan"], "x", "db.com") == NO
    assert match_applies(["exec", "true"], "a") == MAYBE
    assert match_applies(["!host", "x"], "x") == NO


def test_uncertain_match_block(tmp_path):
    cfg = SSHConfig.load(write(tmp_path, "Match exec \"test -f /x\"\n  KexAlgorithms m\nHost a\n  KexAlgorithms h\n"))
    d, certain = cfg.winning("KexAlgorithms", "a")
    assert d.value == "h" and not certain


def test_host_block_for_only_root(tmp_path):
    cfg = SSHConfig.load(write(tmp_path, "Host x y\n  User u\n"))
    assert cfg.host_block_for("y").lineno == 1
    assert cfg.host_block_for("z") is None

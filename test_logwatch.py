from logwatch import parse, flag

with open("sample/auth.log") as f:
    LINES = f.readlines()


def test_counts_failures():
    stats = parse(LINES)
    assert stats["203.0.113.45"]["fails"] == 6
    assert stats["198.51.100.7"]["fails"] == 5
    assert stats["192.168.1.20"]["fails"] == 1


def test_tracks_usernames():
    stats = parse(LINES)
    assert stats["203.0.113.45"]["users"] == {"admin", "test", "root", "oracle"}


def test_success_after_failures():
    stats = parse(LINES)
    assert stats["198.51.100.7"]["success"] == [("Dec  9 14:22:55", "pi")]
    # a normal login with no failures before it shouldn't count
    assert stats["192.168.1.20"]["success"] == [("Dec  9 15:05:20", "antonio")]


def test_threshold():
    stats = parse(LINES)
    ips = [ip for ip, _ in flag(stats, 5)]
    assert ips == ["203.0.113.45", "198.51.100.7"]
    assert flag(stats, 10) == []

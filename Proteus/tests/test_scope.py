import pytest
from ProteusScope import clean_scope_entry, covers, scope_apex, is_excluded, in_scope


# --- clean_scope_entry ---

@pytest.mark.parametrize("entry, clean", [
    ("example.com", "example.com"),
    ("*.example.com", "example.com"),
    (" *.Example.COM. ", "example.com"),
    ("Shop.Example.com", "shop.example.com"),
    ("teapot491.messwithdns.com.", "teapot491.messwithdns.com"),
])
def test_clean_scope_entry(entry, clean):
    assert clean_scope_entry(entry) == clean


def test_clean_scope_entry_only_removes_a_leading_wildcard():
    # a * anywhere else is left alone, so the config check rejects it as an invalid domain
    assert clean_scope_entry("api.*.example.com") == "api.*.example.com"


# --- covers ---

@pytest.mark.parametrize("entry, name, expected", [
    ("example.com", "example.com", True),            # the entry itself
    ("example.com", "api.example.com", True),        # a child
    ("example.com", "a.b.example.com", True),        # a grandchild
    ("example.com", "badexample.com", False),        # same ending, but not a child: the dot matters
    ("api.example.com", "example.com", False),       # a parent is not covered
    ("example.com", "example.com.evil.net", False),
    ("example.com", "example.net", False),
])
def test_covers(entry, name, expected):
    assert covers(entry, name) is expected


# --- scope_apex ---

def test_scope_apex_is_the_matching_entry():
    assert scope_apex("api.shop.example.com", ["other.com", "shop.example.com"]) == "shop.example.com"


def test_scope_apex_picks_the_broadest_of_overlapping_entries():
    # everything below example.com is in scope anyway, so it is the apex
    assert scope_apex("api.shop.example.com", ["shop.example.com", "example.com"]) == "example.com"


def test_scope_apex_is_none_outside_every_entry():
    assert scope_apex("api.example.net", ["example.com", "shop.example.org"]) is None


# --- is_excluded and in_scope ---

def test_nothing_is_excluded_without_exclusions():
    assert is_excluded("corp.example.com", None) is False
    assert is_excluded("corp.example.com", []) is False


@pytest.mark.parametrize("name", ["corp.example.com", "vpn.corp.example.com"])
def test_an_exclusion_covers_itself_and_its_children(name):
    assert is_excluded(name, ["corp.example.com"])


@pytest.mark.parametrize("name", ["example.com", "api.example.com", "notcorp.example.com"])
def test_an_exclusion_does_not_cover_parents_or_siblings(name):
    assert not is_excluded(name, ["corp.example.com"])


@pytest.mark.parametrize("name, expected", [
    ("example.com", True),
    ("api.example.com", True),
    ("corp.example.com", False),
    ("vpn.corp.example.com", False),
    ("example.net", False),
])
def test_in_scope_with_scope_and_exclusions(name, expected):
    assert in_scope(name, ["example.com"], ["corp.example.com"]) is expected


def test_in_scope_without_a_scope_only_checks_exclusions():
    assert in_scope("anything.example.net")
    assert not in_scope("corp.example.com", None, ["corp.example.com"])

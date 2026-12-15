import pytest
from dataclasses import FrozenInstanceError
from ProteusHelpers import is_valid_domain, Domain, parse_domain, parse_domain_set, clean_scope_entry, covers, scope_apex, is_excluded, in_scope


def make_domain(length):
    # builds a domain of exactly `length` characters out of 63-char labels,
    # so only the total length limit can be the reason it gets rejected
    labels = []
    remaining = length
    while remaining > 0:
        label_len = min(63, remaining)
        labels.append("a" * label_len)
        remaining -= label_len + 1  # +1 for the dot that joins it to the next label
    domain = ".".join(labels)
    assert len(domain) == length
    return domain


# --- Basic behaviour ---

@pytest.mark.parametrize("good", [
    "example.com",
    "api.staging.example.com",
    "dev-api.example.com",
    "a.b",                       # shortest possible labels
    "123.example.com",           # labels may be all digits
    "xn--mnchen-3ya.example.com",
])
def test_accepts_valid_domains(good):
    assert is_valid_domain(good)


@pytest.mark.parametrize("bad", [
    "",
    "a..b.example.com",          # empty label
    ".example.com",              # leading dot
    "example.com.",              # trailing dot (the harvester strips it before calling)
    "-api.example.com",          # label starts with hyphen
    "api-.example.com",          # label ends with hyphen
    "under_score.example.com",
    "API.example.com",           # uppercase (the harvester lowercases before calling)
    "münchen.example.com",
    "api example.com",
])
def test_rejects_malformed_domains(bad):
    assert not is_valid_domain(bad)


def test_single_label_is_valid_syntax():
    # is_valid_domain only checks how the text is built, not whether a real suffix is in it.
    # Throwing out names like this is parse_domain's job (see test_parse_returns_none_without_domain_or_suffix).
    assert is_valid_domain("localhost")


def test_hyphens_inside_a_label_are_valid():
    assert is_valid_domain("a-b--c.example.com")


# --- Label length limit (63) ---

def test_label_at_limit_is_valid():
    assert is_valid_domain("a" * 63 + ".example.com")


def test_label_over_limit_is_rejected():
    assert not is_valid_domain("a" * 64 + ".example.com")


def test_last_label_over_limit_is_rejected():
    assert not is_valid_domain("example." + "a" * 64)


def test_long_label_in_the_middle_is_rejected():
    # every label is checked, not just the first one
    assert not is_valid_domain("api." + "a" * 64 + ".example.com")


# --- Total length limit (253) ---

def test_domain_at_limit_is_valid():
    assert is_valid_domain(make_domain(253))


def test_domain_over_limit_is_rejected():
    assert not is_valid_domain(make_domain(254))


# --- Domain ---

def test_fqdn_joins_labels_domain_and_suffix():
    d = Domain(labels=("api", "main"), domain="example", suffix="com")
    assert d.fqdn == "api.main.example.com"


def test_fqdn_without_labels_is_the_apex():
    d = Domain(labels=(), domain="example", suffix="com")
    assert d.fqdn == "example.com"


def test_fqdn_with_multi_part_suffix():
    d = Domain(labels=("api",), domain="example", suffix="co.uk")
    assert d.fqdn == "api.example.co.uk"


def test_apex_ignores_labels():
    d = Domain(labels=("api", "main"), domain="example", suffix="co.uk")
    assert d.apex == "example.co.uk"


def test_equal_domains_are_the_same_in_a_set():
    # the permutator keeps Domains in a set and checks "domain not in harvested_domains",
    # which only works when two Domains with the same parts count as one
    a = Domain(labels=("api",), domain="example", suffix="com")
    b = Domain(labels=("api",), domain="example", suffix="com")
    assert a == b
    assert len({a, b}) == 1
    assert b in {a}


def test_domains_with_different_labels_are_different():
    a = Domain(labels=("api",), domain="example", suffix="com")
    b = Domain(labels=("dev",), domain="example", suffix="com")
    assert a != b
    assert len({a, b}) == 2


def test_label_order_matters():
    a = Domain(labels=("api", "dev"), domain="example", suffix="com")
    b = Domain(labels=("dev", "api"), domain="example", suffix="com")
    assert a != b


def test_domain_is_frozen():
    d = Domain(labels=("api",), domain="example", suffix="com")
    with pytest.raises(FrozenInstanceError):
        d.labels = ("dev",)


# --- parse_domain ---

def test_parse_splits_subdomain_into_labels_in_order():
    assert parse_domain("api.main.example.com") == Domain(labels=("api", "main"), domain="example", suffix="com")


def test_parse_apex_domain_has_no_labels():
    # "".split(".") gives [""], so an apex domain must not end up with one empty label
    assert parse_domain("example.com") == Domain(labels=(), domain="example", suffix="com")


def test_parse_multi_part_suffix():
    # co.uk is one suffix, so "example" is the domain and not a label
    assert parse_domain("api.example.co.uk") == Domain(labels=("api",), domain="example", suffix="co.uk")


@pytest.mark.parametrize("domain", [
    "example.com",
    "api.example.com",
    "api.main.example.co.uk",
])
def test_parse_then_fqdn_gives_back_the_input(domain):
    assert parse_domain(domain).fqdn == domain


@pytest.mark.parametrize("bad", [
    "",
    "localhost",         # no suffix at all
    "foo.invalidtld",    # unknown suffix
    "co.uk",             # a bare suffix with no domain in front of it
])
def test_parse_returns_none_without_domain_or_suffix(bad):
    assert parse_domain(bad) is None


def test_parse_keeps_hyphens_and_digits_in_labels():
    assert parse_domain("dev-api1.example.com") == Domain(labels=("dev-api1",), domain="example", suffix="com")


def test_parse_does_not_repair_malformed_input():
    # validation is the caller's job (is_valid_domain); parse_domain must not hide broken input
    assert parse_domain("a..b.example.com").labels == ("a", "", "b")


# --- parse_domain_set ---

def test_parse_set_parses_every_domain():
    assert parse_domain_set({"api.example.com", "example.co.uk"}) == {
        Domain(labels=("api",), domain="example", suffix="com"),
        Domain(labels=(), domain="example", suffix="co.uk"),
    }


def test_parse_set_drops_unparseable_domains():
    # a mix: only the domains parse_domain can handle survive, the rest are skipped without an error
    assert parse_domain_set({"api.example.com", "localhost", "foo.invalidtld", ""}) == {
        Domain(labels=("api",), domain="example", suffix="com"),
    }


def test_parse_set_merges_duplicates():
    # the input is a set, so real duplicates can't come in, but the result must be a set as well
    result = parse_domain_set({"api.example.com"})
    assert isinstance(result, set)
    assert len(result) == 1


def test_parse_set_of_nothing_is_empty():
    assert parse_domain_set(set()) == set()


# --- scope: clean_scope_entry ---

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


# --- scope: covers ---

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


# --- scope: scope_apex ---

def test_scope_apex_is_the_matching_entry():
    assert scope_apex("api.shop.example.com", ["other.com", "shop.example.com"]) == "shop.example.com"


def test_scope_apex_picks_the_broadest_of_overlapping_entries():
    # everything below example.com is in scope anyway, so it is the apex
    assert scope_apex("api.shop.example.com", ["shop.example.com", "example.com"]) == "example.com"


def test_scope_apex_is_none_outside_every_entry():
    assert scope_apex("api.example.net", ["example.com", "shop.example.org"]) is None


# --- scope: is_excluded and in_scope ---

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


# --- scope: parse_domain with a scope ---

MESSWITHDNS = ["teapot491.messwithdns.com"]


def test_scope_entry_becomes_the_apex():
    d = parse_domain("sub1.teapot491.messwithdns.com", scope=MESSWITHDNS)
    assert d == Domain(labels=("sub1",), domain="teapot491", suffix="messwithdns.com")
    assert d.apex == "teapot491.messwithdns.com"
    assert d.fqdn == "sub1.teapot491.messwithdns.com"


def test_without_a_scope_the_same_name_has_the_public_suffix_apex():
    # the reason scope exists: here teapot491 is just a label, free to be permuted
    assert parse_domain("sub1.teapot491.messwithdns.com").apex == "messwithdns.com"


def test_scope_entry_itself_has_no_labels():
    assert parse_domain("teapot491.messwithdns.com", scope=MESSWITHDNS).labels == ()


def test_scope_keeps_every_label_below_the_apex():
    d = parse_domain("real.wild.teapot491.messwithdns.com", scope=MESSWITHDNS)
    assert d.labels == ("real", "wild")


@pytest.mark.parametrize("name", [
    "messwithdns.com",                    # above the scope
    "sandbox.messwithdns.com",            # someone else's zone
    "sub1.sandbox.messwithdns.com",
    "xteapot491.messwithdns.com",         # same ending, but not below the scope entry
    "example.com",
])
def test_names_outside_the_scope_give_none(name):
    assert parse_domain(name, scope=MESSWITHDNS) is None


def test_scope_with_several_entries():
    scope = ["example.com", "shop.example.org"]
    assert parse_domain("api.example.com", scope=scope).apex == "example.com"
    assert parse_domain("cdn.shop.example.org", scope=scope).apex == "shop.example.org"
    assert parse_domain("example.org", scope=scope) is None


def test_overlapping_scope_entries_use_the_broadest_as_apex():
    d = parse_domain("api.shop.example.com", scope=["shop.example.com", "example.com"])
    assert d == Domain(labels=("api", "shop"), domain="example", suffix="com")


def test_apex_scope_entry_parses_like_the_public_suffix_list():
    # a scope entry that is a registrable domain gives the same Domain as no scope at all
    assert parse_domain("api.example.co.uk", scope=["example.co.uk"]) == parse_domain("api.example.co.uk")


@pytest.mark.parametrize("name", ["corp.example.com", "vpn.corp.example.com"])
def test_excluded_names_give_none(name):
    assert parse_domain(name, scope=["example.com"], exclude=["corp.example.com"]) is None


def test_names_next_to_an_exclusion_still_parse():
    assert parse_domain("api.example.com", scope=["example.com"], exclude=["corp.example.com"]).labels == ("api",)


def test_exclusions_work_without_a_scope():
    assert parse_domain("vpn.corp.example.com", exclude=["corp.example.com"]) is None
    assert parse_domain("api.example.com", exclude=["corp.example.com"]).apex == "example.com"


def test_parse_domain_set_passes_scope_and_exclusions_on():
    names = {"api.example.com", "corp.example.com", "api.example.net"}
    parsed = parse_domain_set(names, scope=["example.com"], exclude=["corp.example.com"])
    assert {d.fqdn for d in parsed} == {"api.example.com"}


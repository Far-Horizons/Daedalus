import pytest
from collections import Counter
from Proteus.ProteusConfig import ProteusConfig
from Proteus.ProteusHarvester import ProteusHarvester

# Configs in this file use resolve=False: resolving needs a scope, and nothing here resolves.


def make_harvester(split_hyphens=True):
    # known_path is required by the config, but the harvester never reads it
    config = ProteusConfig(resolve=False, known_path="unused", harvest_split_hyphens=split_hyphens)
    return ProteusHarvester(config)


# --- Basic behaviour ---

def test_counts_subdomain_and_domain_words():
    h = make_harvester()
    h.harvest(["api.staging.example.com"])
    assert h.harvested_words == {"api": 1, "staging": 1, "example": 1}


def test_collects_all_parent_domains():
    h = make_harvester()
    h.harvest(["a.b.c.example.com"])
    assert h.harvested_domains == {
        "example.com",
        "c.example.com",
        "b.c.example.com",
        "a.b.c.example.com",
    }


def test_domain_without_subdomain():
    h = make_harvester()
    h.harvest(["example.com"])
    assert h.harvested_words == {"example": 1}
    assert h.harvested_domains == {"example.com"}


def test_multi_part_suffix():
    # tldextract should know co.uk is one suffix, so "example" is the domain word
    h = make_harvester()
    h.harvest(["api.example.co.uk"])
    assert h.harvested_words == {"api": 1, "example": 1}
    assert h.harvested_domains == {"example.co.uk", "api.example.co.uk"}


def test_word_counts_add_up_across_domains():
    h = make_harvester()
    h.harvest(["api.example.com", "api.other.com", "dev.example.com"])
    assert h.harvested_words["api"] == 2
    assert h.harvested_words["example"] == 2
    assert h.harvested_words["dev"] == 1


def test_accepts_any_iterable():
    # harvest is typed as Iterable[str], so lists, sets and generators should all work
    for known in (["api.example.com"], {"api.example.com"}, (d for d in ["api.example.com"])):
        h = make_harvester()
        h.harvest(known)
        assert h.harvested_words == {"api": 1, "example": 1}


def test_word_counts_add_up_across_calls():
    # harvest can be called more than once; the results of every call are kept
    h = make_harvester()
    h.harvest(["api.example.com"])
    h.harvest(["api.other.com"])
    assert h.harvested_words["api"] == 2
    assert h.harvested_domains == {"example.com", "api.example.com", "other.com", "api.other.com"}


def test_domains_with_different_apexes_stay_separate():
    # the same label under two apexes gives two domains, and neither apex borrows the other's subdomain
    h = make_harvester()
    h.harvest(["api.example.com", "dev.example.co.uk"])
    assert h.harvested_domains == {"example.com", "api.example.com", "example.co.uk", "dev.example.co.uk"}


def test_harvested_words_is_a_counter():
    # the permutator calls most_common() on it, which a plain dict does not have
    h = make_harvester()
    h.harvest(["api.example.com", "api.other.com", "dev.example.com"])
    assert isinstance(h.harvested_words, Counter)
    assert h.harvested_words.most_common(1)[0][0] in ("api", "example")


def test_nothing_harvested_yet():
    h = make_harvester()
    assert h.harvested_words == {}
    assert h.harvested_domains == set()


def test_no_input_harvests_nothing():
    h = make_harvester()
    h.harvest([])
    assert h.harvested_words == {}
    assert h.harvested_domains == set()


# --- Normalisation ---

@pytest.mark.parametrize("raw", [
    "API.Example.COM",
    "  api.example.com  ",
    "api.example.com.",      # trailing dot = valid FQDN notation
    "api.example.com\n",
])
def test_normalises_input(raw):
    h = make_harvester()
    h.harvest([raw])
    assert h.harvested_domains == {"example.com", "api.example.com"}


# --- Rejection of bad input ---

@pytest.mark.parametrize("bad", [
    "",
    "a..b.example.com",      # empty label
    ".example.com",          # leading dot
    "-api.example.com",      # label starts with hyphen
    "api-.example.com",      # label ends with hyphen
    "under_score.example.com",
    "münchen.example.com",   # unicode form is not supported (only xn-- form)
    "10.0.0.1",              # no public suffix
    "localhost",             # no public suffix
    "co.uk",                 # suffix only, no domain
])
def test_rejects_bad_input(bad):
    h = make_harvester()
    h.harvest([bad])
    assert h.harvested_words == {}
    assert h.harvested_domains == set()


def test_rejects_label_over_the_length_limit():
    h = make_harvester()
    h.harvest(["a" * 64 + ".example.com"])
    assert h.harvested_domains == set()


def test_rejects_domain_over_the_length_limit():
    # four labels of 62 characters plus example.com: every label is fine, the total of 263 is not
    too_long = ".".join(["a" * 62] * 4 + ["example", "com"])
    assert len(too_long) > 253
    h = make_harvester()
    h.harvest([too_long])
    assert h.harvested_domains == set()


def test_rejected_domain_is_not_counted_as_a_word_source():
    # nothing of a rejected line may leak into the word counts, not even its valid-looking labels
    h = make_harvester()
    h.harvest(["api.under_score.example.com"])
    assert h.harvested_words == {}


def test_bad_input_does_not_stop_the_rest():
    h = make_harvester()
    h.harvest(["a..b.example.com", "api.example.com"])
    assert h.harvested_domains == {"example.com", "api.example.com"}


# --- Deduplication (the same input domain is only harvested once) ---

def test_duplicate_in_one_call_counted_once():
    h = make_harvester()
    h.harvest(["api.example.com", "api.example.com"])
    assert h.harvested_words["api"] == 1


def test_duplicate_after_normalisation_counted_once():
    h = make_harvester()
    h.harvest(["API.example.com", "api.example.com."])
    assert h.harvested_words["api"] == 1


def test_duplicate_across_calls_counted_once():
    h = make_harvester()
    h.harvest(["api.example.com"])
    h.harvest(["api.example.com"])
    assert h.harvested_words["api"] == 1


def test_parent_domain_in_input_is_still_counted():
    # b.example.com ends up in harvested_domains as a parent of a.b.example.com,
    # but that must not stop it from being harvested when it appears as input itself
    h = make_harvester()
    h.harvest(["a.b.example.com", "b.example.com"])
    assert h.harvested_words["b"] == 2


# --- Hyphen splitting ---

def test_splits_hyphens_by_default():
    # no harvest_split_hyphens passed at all, so this is the config's own default
    h = ProteusHarvester(ProteusConfig(resolve=False, known_path="unused"))
    h.harvest(["dev-api.example.com"])
    assert h.harvested_words == {"dev-api": 1, "dev": 1, "api": 1, "example": 1}


def test_splits_hyphens_and_keeps_full_word():
    h = make_harvester(split_hyphens=True)
    h.harvest(["dev-api-staging.example.com"])
    assert h.harvested_words == {
        "dev-api-staging": 1,
        "dev": 1,
        "api": 1,
        "staging": 1,
        "example": 1,
    }


def test_does_not_split_when_disabled():
    h = make_harvester(split_hyphens=False)
    h.harvest(["dev-api.example.com"])
    assert h.harvested_words == {"dev-api": 1, "example": 1}


def test_word_without_hyphen_not_double_counted():
    h = make_harvester(split_hyphens=True)
    h.harvest(["dev.example.com"])
    assert h.harvested_words["dev"] == 1


def test_double_hyphen_gives_no_empty_word():
    h = make_harvester(split_hyphens=True)
    h.harvest(["a--b.example.com"])
    assert "" not in h.harvested_words
    assert h.harvested_words == {"a--b": 1, "a": 1, "b": 1, "example": 1}


def test_punycode_label_not_split():
    h = make_harvester(split_hyphens=True)
    h.harvest(["xn--mnchen-3ya.example.com"])
    assert h.harvested_words == {"xn--mnchen-3ya": 1, "example": 1}


def test_hyphen_split_does_not_invent_domains():
    # splitting only affects word counts; dev.example.com was never observed
    h = make_harvester(split_hyphens=True)
    h.harvest(["dev-api.example.com"])
    assert h.harvested_domains == {"example.com", "dev-api.example.com"}


def test_split_word_adds_to_the_count_of_the_same_word_elsewhere():
    # "api" is a label of its own once, and part of dev-api once
    h = make_harvester(split_hyphens=True)
    h.harvest(["api.example.com", "dev-api.example.com"])
    assert h.harvested_words["api"] == 2


def test_hyphenated_label_deeper_in_the_domain_is_split_too():
    h = make_harvester(split_hyphens=True)
    h.harvest(["www.dev-api.example.com"])
    assert h.harvested_words == {"www": 1, "dev-api": 1, "dev": 1, "api": 1, "example": 1}


def test_registered_domain_word_not_split():
    # current design: only subdomain labels are split, not the domain itself
    h = make_harvester(split_hyphens=True)
    h.harvest(["my-company.com"])
    assert h.harvested_words == {"my-company": 1}


# --- scope and exclusions ---

def make_scoped_harvester(scope=None, exclude=None):
    return ProteusHarvester(ProteusConfig(resolve=False, known_path="unused", scope=scope, scope_exclude=exclude))


MESSWITHDNS = ["teapot491.messwithdns.com"]


def test_scope_entry_is_the_highest_harvested_domain():
    h = make_scoped_harvester(scope=MESSWITHDNS)
    h.harvest(["real.wild.teapot491.messwithdns.com"])
    # without a scope, messwithdns.com would be harvested too
    assert h.harvested_domains == {"real.wild.teapot491.messwithdns.com", "wild.teapot491.messwithdns.com", "teapot491.messwithdns.com"}


def test_scope_does_not_change_the_harvested_words():
    # words come from the public suffix split: messwithdns is still a word even though it is above the scope
    h = make_scoped_harvester(scope=MESSWITHDNS)
    h.harvest(["sub1.teapot491.messwithdns.com"])
    assert h.harvested_words == Counter({"sub1": 1, "teapot491": 1, "messwithdns": 1})


@pytest.mark.parametrize("scope, names", [
    (["teapot491.messwithdns.com"], ["real.wild.teapot491.messwithdns.com", "sub1.teapot491.messwithdns.com"]),
    (["shop.eu.example.com"], ["cdn.shop.eu.example.com", "shop.eu.example.com"]),
    (["my-shop.example.com"], ["dev-api.my-shop.example.com"]),            # hyphen splitting included
    (["example.co.uk"], ["api.example.co.uk"]),                             # the public suffix is never a word
])
def test_words_are_the_same_with_and_without_a_scope(scope, names):
    scoped = make_scoped_harvester(scope=scope)
    unscoped = make_scoped_harvester()
    scoped.harvest(names)
    unscoped.harvest(names)
    assert scoped.harvested_words == unscoped.harvested_words


def test_words_from_above_a_deep_scope_entry_are_harvested():
    h = make_scoped_harvester(scope=["shop.eu.example.com"])
    h.harvest(["cdn.shop.eu.example.com"])
    assert h.harvested_words == Counter({"cdn": 1, "shop": 1, "eu": 1, "example": 1})
    # the domains still stop at the scope entry
    assert h.harvested_domains == {"cdn.shop.eu.example.com", "shop.eu.example.com"}


def test_known_domains_outside_the_scope_are_skipped_but_seen():
    h = make_scoped_harvester(scope=MESSWITHDNS)
    h.harvest(["sub1.teapot491.messwithdns.com", "sub1.sandbox.messwithdns.com", "messwithdns.com", "example.com"])
    assert h.harvested_domains == {"sub1.teapot491.messwithdns.com", "teapot491.messwithdns.com"}
    assert "sandbox" not in h.harvested_words
    # seen: run() compares seen and harvested to count what was skipped
    assert h.seen_domains == {"sub1.teapot491.messwithdns.com", "sub1.sandbox.messwithdns.com", "messwithdns.com", "example.com"}


@pytest.mark.parametrize("name", ["corp.example.com", "vpn.corp.example.com"])
def test_excluded_known_domains_are_skipped(name):
    h = make_scoped_harvester(scope=["example.com"], exclude=["corp.example.com"])
    h.harvest([name, "api.example.com"])
    assert h.harvested_domains == {"api.example.com", "example.com"}
    assert "corp" not in h.harvested_words and "vpn" not in h.harvested_words


def test_exclusions_without_a_scope_still_skip_names():
    h = make_scoped_harvester(exclude=["corp.example.com"])
    h.harvest(["vpn.corp.example.com", "api.example.com"])
    assert h.harvested_domains == {"api.example.com", "example.com"}


def test_several_scope_entries_each_stop_the_parents():
    h = make_scoped_harvester(scope=["shop.example.com", "example.org"])
    h.harvest(["cdn.shop.example.com", "api.example.org"])
    assert h.harvested_domains == {"cdn.shop.example.com", "shop.example.com", "api.example.org", "example.org"}

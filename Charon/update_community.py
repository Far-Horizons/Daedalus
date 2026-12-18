# Updating the pinned copy of can-i-take-over-xyz's list (decision T4a): `python -m Charon.update_community` from the repo root.
# Downloads the current fingerprints.json, checks that Charon can read it, says what changed, and replaces
# Charon/providers/community.json (stored unchanged) and the commit and date in COMMUNITY_ATTRIBUTION.md.
# With --check it only says what changed. Never run by Charon itself: a run always uses the pinned copy.
from Charon.CharonConfig import PROVIDERS_FOLDER
from Charon.CharonProviders import community_providers
from datetime import date
import argparse
import json
import pathlib
import re
import urllib.request

LIST_URL = "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json"
COMMIT_URL = "https://api.github.com/repos/EdOverflow/can-i-take-over-xyz/commits/master"
COMMUNITY_PATH = PROVIDERS_FOLDER / "community.json"
ATTRIBUTION_PATH = PROVIDERS_FOLDER / "COMMUNITY_ATTRIBUTION.md"
COMPARED = ("status", "fingerprint", "cname", "nxdomain", "http_status")     # what a change is reported for, per service


def download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "Daedalus (update_community)"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def compare(old: list[dict], new: list[dict]) -> list[str]:
    # one line per difference, by service name
    old_by_name = {entry["service"]: entry for entry in old}
    new_by_name = {entry["service"]: entry for entry in new}
    changes = [f"added: {name} ({new_by_name[name]['status']})" for name in sorted(new_by_name.keys() - old_by_name.keys())]
    changes += [f"removed: {name}" for name in sorted(old_by_name.keys() - new_by_name.keys())]
    for name in sorted(old_by_name.keys() & new_by_name.keys()):
        for key in COMPARED:
            before, after = old_by_name[name].get(key), new_by_name[name].get(key)
            if before != after:
                changes.append(f"changed: {name}: {key} {before!r} -> {after!r}")
    return changes


def update(community_path=COMMUNITY_PATH, attribution_path=ATTRIBUTION_PATH, fetch=download, write: bool = True,
           today: str | None = None) -> list[str]:
    # fetch is download, or a stand-in in tests (which never send real traffic)
    raw = fetch(LIST_URL)
    new = json.loads(raw)
    community_providers(new, "the downloaded list")     # refuses a list Charon can't read, before anything is replaced
    old = json.loads(pathlib.Path(community_path).read_text())
    changes = compare(old, new)
    if write and raw != pathlib.Path(community_path).read_bytes():
        commit = json.loads(fetch(COMMIT_URL))
        pathlib.Path(community_path).write_bytes(raw)
        text = pathlib.Path(attribution_path).read_text()
        text = re.sub(r"^- Copied from commit: .*$", f"- Copied from commit: {commit['sha']} ({commit['commit']['committer']['date']})", text, flags=re.M)
        text = re.sub(r"^- Retrieved: .*$", f"- Retrieved: {today or date.today().isoformat()}", text, flags=re.M)
        pathlib.Path(attribution_path).write_text(text)
    return changes


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m Charon.update_community", description="update the pinned copy of can-i-take-over-xyz's provider list")
    parser.add_argument("--check", action="store_true", help="only say what changed; replace nothing")
    args = parser.parse_args(argv)
    changes = update(write=not args.check)
    print("\n".join(changes) if changes else "no changes to the services")
    if changes and not args.check:
        print(f"updated {COMMUNITY_PATH} and {ATTRIBUTION_PATH}; look at the diff before committing")


if __name__ == "__main__":
    main()

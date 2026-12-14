# Verification

From a clean checkout with CPython 3.14, run `python scripts/verify.py`.
Evok and Peaches verify the source tests. The existing transport and control
plane suite also runs in fresh environments installed from each artifact,
with the same registry dependencies as the earlier verification lock.

GitHub and GitLab checks are manual. PyPI publishing is a separate opt-in
on a protected, matching release tag.

The checked-in Peaches lint baseline records existing findings without
changing networking code or its tests; new findings fail verification.

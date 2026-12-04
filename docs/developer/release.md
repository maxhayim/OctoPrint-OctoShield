# Release process

1. Update `version` in `pyproject.toml` and `octoprint_octoshield/__init__.py`, `CHANGELOG.md` and
   `RELEASE_NOTES.md` (its first line is the release title).
2. All CI workflows green (Test: unit, e2e, netns. Build. Security).
3. Hardware status: if the release has not been verified on real hardware, it stays a **pre-release** and the
   README notice stays.
4. The maintainer tags `vX.Y.Z` and pushes the tag. `release.yml` builds wheel + sdist + `SHA256SUMS.txt` and
   creates a **draft** pre-release.
5. The maintainer reviews the draft and publishes it by hand. OctoPrint's software-update hook follows GitHub
   releases (stable, or the pre-release channel if the user opted in).

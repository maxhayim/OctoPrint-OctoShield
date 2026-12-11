# Release process

1. Update `version` in `pyproject.toml` (the only place it is defined), `CHANGELOG.md` and
   `RELEASE_NOTES.md` (its first line is the release title).
2. All CI workflows green (Test: unit, e2e, netns. Build. Security).
3. Hardware status: until a release has been verified on real hardware, the README notice and the hardware
   warning in `RELEASE_NOTES.md` stay. Whether it ships as a pre-release or a stable release is the
   maintainer's decision (0.1.0 was published as stable; 0.1.1 as stable so that 0.1.0 users are offered its security fixes).
4. The maintainer tags `vX.Y.Z` and pushes the tag. `release.yml` builds wheel + sdist + `SHA256SUMS.txt` and
   creates a **draft** pre-release.
5. The maintainer reviews the draft and publishes it by hand. OctoPrint's software-update hook follows GitHub
   releases (stable, or the pre-release channel if the user opted in).

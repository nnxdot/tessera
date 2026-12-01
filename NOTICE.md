# Notice and third-party credits

Tessera is a research project. It exists because other people published their
work, and this repository includes some of it.

## v0rtex

`v0rtex/` contains v0rtex by Siguza, MIT licensed. The license text is in
`v0rtex/LICENSE`.

## procyon

The boot untether and its installed file set come from procyon by staturnzz,
MIT licensed. The license text is in `bootstrap/procyon/LICENSE`.

`bootstrap/procyon/__procyon.tar` is the file set procyon installs, captured
from a device that already ran it. It does not include procyon's `backup/`
directory: those files are Apple binaries and Apple plists, and this repository
does not redistribute them. The installer recreates the `_orig` files from the
device's own stock files instead.

## sock_port

`bootstrap/sockport/` is sock_port by Jake James (2019). The source headers say
"All rights reserved" and the upstream release did not include a license file.
It is included here, with attribution, as part of a research record for an
operating system Apple ended support for years ago. If the author prefers that
it not be redistributed, open an issue and it will be removed.

## Other work

- CVE-2017-7117, the WebKit bug used for the entry: lokihardt.
- idevicerestore: the libimobiledevice project.
- dpkg, APT, gnupg, Berkeley DB and uikittools packages: saurik and the Debian
  project. The debs are not committed here; the build scripts fetch them from
  their public repositories.
- Breakfast is our own package manager app. Its deb is not committed here.

## Apple material

No Apple binaries or Apple SDK files are committed. The stage0 bootstrap is
built from public Debian packages, and the untether archive has been stripped
of the Apple files described above.

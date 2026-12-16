#!/usr/bin/env python3
"""Register the HaLow sniffer with Wireshark, so the boards appear in its interface list.

    python extcap/install.py            install (or update) it
    python extcap/install.py --remove   take it out again

Only a small launcher is copied into Wireshark's extcap folder; the plugin itself stays in this
repository, so a `git pull` is enough to update it. Wireshark on Windows only runs programs it can
execute directly, which is why the launcher is a .bat and not the .py file.
"""

import argparse
import os
import shutil
import subprocess
import sys

NAME = "esp32_halow_sniffer"
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN = os.path.join(REPO, "extcap", NAME + ".py")

PROFILE_NAME = "ESP32-HaLow"
PROFILE_SRC = os.path.join(REPO, "wireshark", "profiles", PROFILE_NAME)


def extcap_dirs():
    """Where Wireshark looks for extcap programs, personal folder first."""
    dirs = []
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        if appdata:
            dirs.append(os.path.join(appdata, "Wireshark", "extcap"))
        for var in ("ProgramW6432", "ProgramFiles"):
            if os.environ.get(var):
                dirs.append(os.path.join(os.environ[var], "Wireshark", "extcap"))
    else:
        home = os.path.expanduser("~")
        dirs.append(os.path.join(home, ".config", "wireshark", "extcap"))
        dirs.append(os.path.join(home, ".local", "lib", "wireshark", "extcap"))
    return dirs


def launcher_path(directory):
    return os.path.join(directory, NAME + (".bat" if sys.platform == "win32" else ""))


def profiles_dir():
    if sys.platform == "win32":
        base = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "Wireshark")
    else:
        base = os.path.join(os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config")), "wireshark")
    return os.path.join(base, "profiles")


# The interface toolbar (region / bandwidth / channel while capturing) is named after the extcap's
# display name; listing it in the profile's "recent" file shows it whenever the profile is in use.
TOOLBAR_NAME = "ESP32 Wi-Fi HaLow sniffer"
TOOLBAR_KEY = "gui.interface_toolbar_show:"


def show_toolbar(profile_dir):
    """Make the profile show the HaLow interface toolbar, changing nothing else in its "recent" file.
    Wireshark rewrites that file when it exits, so do this with Wireshark closed."""
    path = os.path.join(profile_dir, "recent")
    lines = []
    if os.path.isfile(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    for i, line in enumerate(lines):
        if line.startswith(TOOLBAR_KEY):
            names = [n.strip() for n in line[len(TOOLBAR_KEY):].split(",") if n.strip()]
            if TOOLBAR_NAME in names:
                return False
            lines[i] = "%s %s" % (TOOLBAR_KEY, ",".join(names + [TOOLBAR_NAME]))
            break
    else:
        lines += ["", "# Interface Toolbars show.", "# List of interface toolbars to show.",
                  "%s %s" % (TOOLBAR_KEY, TOOLBAR_NAME)]
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    return True


def install_profile(force=False):
    """Put the Wireshark profile in place: the 802.11 columns, colours, WLAN filter buttons and the
    HaLow interface toolbar."""
    if not os.path.isdir(PROFILE_SRC):
        print("[!] No profile in the repository at %s" % PROFILE_SRC)
        return None
    dest = os.path.join(profiles_dir(), PROFILE_NAME)
    if os.path.isdir(dest) and not force:
        print("[i] Wireshark profile '%s' is already there, left untouched." % PROFILE_NAME)
        print("    Use --force-profile to overwrite it with the one from this repository.")
        if show_toolbar(dest):
            print("[+] The profile now shows the HaLow interface toolbar (View -> Interface Toolbars).")
        return PROFILE_NAME
    os.makedirs(dest, exist_ok=True)
    for name in sorted(os.listdir(PROFILE_SRC)):
        src = os.path.join(PROFILE_SRC, name)
        if os.path.isfile(src):
            shutil.copyfile(src, os.path.join(dest, name))
    show_toolbar(dest)   # the repository's profile has no "recent" of its own beyond this
    print("[+] Installed Wireshark profile '%s' (%s), with the HaLow interface toolbar" % (PROFILE_NAME, dest))
    return PROFILE_NAME


def install():
    directory = extcap_dirs()[0]
    os.makedirs(directory, exist_ok=True)
    path = launcher_path(directory)

    if sys.platform == "win32":
        # The full path to python.exe: Wireshark does not necessarily inherit a useful PATH.
        body = '@echo off\r\n"%s" "%s" %%*\r\n' % (sys.executable, PLUGIN)
        with open(path, "w", newline="") as f:
            f.write(body)
    else:
        with open(path, "w", newline="\n") as f:
            f.write('#!/bin/sh\nexec "%s" "%s" "$@"\n' % (sys.executable, PLUGIN))
        os.chmod(path, 0o755)

    print("[+] Installed %s" % path)
    print("    -> %s" % PLUGIN)
    return path


def remove():
    gone = False
    for directory in extcap_dirs():
        path = launcher_path(directory)
        if os.path.isfile(path):
            os.remove(path)
            print("[+] Removed %s" % path)
            gone = True
    if not gone:
        print("[i] Nothing to remove.")


def verify():
    """Ask Wireshark itself whether it can see the boards now."""
    tshark = shutil.which("tshark")
    if not tshark and sys.platform == "win32":
        for var in ("ProgramW6432", "ProgramFiles"):
            candidate = os.path.join(os.environ.get(var, ""), "Wireshark", "tshark.exe")
            if os.path.isfile(candidate):
                tshark = candidate
                break
    if not tshark:
        print("[i] tshark not found, skipping the check.")
        return
    try:
        listing = subprocess.run([tshark, "-D"], capture_output=True, text=True, timeout=120).stdout
    except (OSError, subprocess.SubprocessError) as e:
        print("[!] Could not run tshark: %s" % e)
        return
    found = [line for line in listing.splitlines() if "HaLow" in line or "esp32halow" in line]
    if found:
        print("[+] Wireshark can see:")
        for line in found:
            print("      " + line.strip())
        print("[i] In Wireshark press F5 (Capture -> Refresh Interfaces) if they are not in the list yet.")
    else:
        print("[!] Wireshark does not list any HaLow board yet. Is a board plugged in?")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--remove", action="store_true", help="uninstall instead of installing")
    ap.add_argument("--no-profile", action="store_true", help="do not install the Wireshark profile")
    ap.add_argument("--force-profile", action="store_true",
                    help="overwrite an existing '%s' profile with the one from this repository"
                         % PROFILE_NAME)
    args = ap.parse_args()
    if args.remove:
        remove()
    else:
        install()
        if not args.no_profile:
            install_profile(force=args.force_profile)
        verify()

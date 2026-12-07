"""Print new pairing texts (one per line) for the running Sealish echo gateway in HERMES_HOME.

With ``--address host:port`` the codes carry that address (as after `hermes sealish setup --app-address`), so a scanned
code pairs at once.

Loads the Sealish plugin with Hermes's own loader, like sealish/tools/echo_gateway.py, and runs `sealish pair` once per
code. The gateway accepts them because codes are kept in the shared deployment database. Run it with the Python and
PYTHONPATH of a hermes-agent checkout:

    HERMES_HOME=<gateway home> python pair_codes.py 8 --address 127.0.0.1:8790
"""

import contextlib
import io
import os
import re
import sys
import time


def main() -> None:
    """Create the requested number of codes and print their pairing texts."""
    args_in = sys.argv[1:]
    address = ""
    if "--address" in args_in:
        i = args_in.index("--address")
        address = args_in[i + 1]
        del args_in[i:i + 2]
    count = int(args_in[0]) if args_in else 1
    os.environ.setdefault("SEALISH_ENABLED", "true")
    from hermes_cli.plugins import discover_plugins, get_plugin_manager
    discover_plugins(force=True)
    pair = get_plugin_manager()._cli_commands["sealish"]["handler_fn"]
    if address:
        # The plugin's store module, whatever name the loader gave the package.
        store = next(m for m in list(sys.modules.values())
                     if hasattr(m, "save_shared_config") and hasattr(m, "load_shared_config"))
        shared = store.load_shared_config() or {}
        host, port = address.rsplit(":", 1)
        store.save_shared_config(shared.get("host", host), int(shared.get("port", port)), app_address=address)
    args = type("Args", (), {"sealish_cmd": "pair"})()
    store = next(m for m in list(sys.modules.values()) if hasattr(m, "devices_store") and hasattr(m, "Store"))
    db = store.devices_store()
    made: list[tuple] = []  # the rows of the codes made so far
    for _ in range(count):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            pair(args)
        found = re.search(r"ssmp1\.[A-Za-z0-9_-]+", out.getvalue())
        if not found:
            sys.exit("no pairing text in the output of `sealish pair`")
        print(found.group(0), flush=True)
        # Test codes only: Sealish ends the earlier codes when it makes a new one, so they are put back each time.
        with db._lock:
            db._db.executemany("INSERT OR IGNORE INTO pair_codes (code_hash, expires, attempts) VALUES (?, ?, ?)", made)
            db._db.commit()
            made = [tuple(r) for r in db._db.execute("SELECT code_hash, expires, attempts FROM pair_codes")]
    # Test codes only: keep them valid for 2 hours instead of 5 minutes, so a long test run can use the last ones.
    with db._lock:
        db._db.execute("UPDATE pair_codes SET expires = ?", (time.time() + 2 * 3600,))
        db._db.commit()


if __name__ == "__main__":
    main()

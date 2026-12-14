"""Uptime watchdog (erratum E-04, WP-29).

Two halves share this package:

- The **host watchdog** runs on the Reflex host outside the compose stack, as root, from
  ``reflex-watchdog.timer`` every 60 s (``deploy/reflex-host/reflex-watchdog``). Its
  modules are standard library only, plus :mod:`reflex.constants` and
  :mod:`reflex.crypto.keyring`, so ``deploy.sh`` can copy them next to the
  host's ``python3`` without the image's dependencies. The list of copied
  files is ``deploy/reflex-host/watchdog-files.txt``; ``tests/watchdog`` checks that
  every host module imports nothing outside it.

  :mod:`.config`, :mod:`.checks`, :mod:`.state`, :mod:`.messages`,
  :mod:`.tokens`, :mod:`.spool`, :mod:`.tgsend`, :mod:`.host`.

- The **Reflex side** runs in the image: :mod:`.sync` (the ``reflex watchdog
  sync`` CLI back end that flushes the host spool into the ledger and hands
  back button presses) and :mod:`.callbacks` (the button handler the WP-17
  Telegram poller calls for ``wd1:`` callback data). Both use the database.

This ``__init__`` imports nothing, so importing a host module never pulls in
the database half.
"""

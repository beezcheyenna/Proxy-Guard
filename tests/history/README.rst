Historical regression sources
=============================

The main collection covers the standalone Proxy Guard application from 1.0.0-r1 onward. Its earliest available test source snapshot is 1.0.0-r6. Shared files are listed under retained sources only. A label records where code was observed. It makes no claim about a release date, a successful run or support for the current package.

One earlier test launcher is preserved verbatim for historical reference. It requires the matching source tree and a prepared disposable Linux VM. The default test suites skip it.

Files keep their original basenames, including extensionless launchers. A file may be a helper, a source fragment or a result reader. Entries were selected from test archives and validation records. Inclusion does not certify that a specific file was executed or passed. Historical sources were not rerun for this collection.

**Read before use.** Some scripts can change networking, create filesystems in lab images, interrupt services or power off guests. Opening a script as text is safe. Importing or sourcing it may execute it. Keep the archive outside automatic test discovery.

Find a scenario
---------------

From the repository root, use Python 3.9 or newer. The lookup tool only reads the indexes and source bytes.

.. code-block:: sh

   python3 -B tests/history/catalog.py --check
   python3 -B tests/history/catalog.py --version 1.0.0-r6
   python3 -B tests/history/catalog.py --version 2.0.2-r22 --find route-reload --lab-names
   python3 -B tests/history/catalog.py --needs browser --find language
   python3 -B tests/history/catalog.py --collection snapshot --find core_test.lua
   python3 -B tests/history/catalog.py --version xray-control
   python3 -B tests/history/catalog.py --version 2.1.0-r8 --find launch8.sh
   python3 -B tests/history/catalog.py --find schedule
   python3 -B tests/history/catalog.py --find recovery

`CATALOG.tsv <CATALOG.tsv>`_ lists each distinct source or fixture once. Paths are relative to ``tests/``. The comma-separated ``observed_in`` column can include multiple labels. `LAB_MAP.tsv <LAB_MAP.tsv>`_ associates a shared file with its lab names by version. Search the maps before assuming a file is missing. Identical inputs share a file, including cases that became identical after sanitization. A ``variant-`` directory distinguishes different implementations with the same name.

``current``
    Files carried by the current test tree, including older controllers. Start with the `offline runner <../README.rst>`_.

``snapshot``
    Test sources under ``versions/`` preserve their original layout relative to a matching checkout. The 1.0.0 snapshots include core configuration, fast state transitions, localization and installation checks.

``lab``
    Sources under ``lab/`` cover client switching, UDP and TCP checks, schedules, reloads, blocking and recovery, browser interaction, boot, timing and load. These include driver scripts, guest programs, VM controllers, browser callbacks, packaging and isolation checks, fixture builders and offline results analysis. Some are fragments or depend on a separate controller. The two `PassWall readers <blackhole/>`_ can be exercised safely with ``python3 -B tests/unit/test_passwall_replay.py -v`` using fabricated inputs.

``fixture``
    `Selected inputs <fixtures/>`_ include historical UI expectations. Match the label and the consuming script. For the alternate label set, use ``guide6-labels.json`` as ``labels.json`` in that fixture. The nftables template deliberately leaves ``@ISOLATED_TABLE@`` unresolved. It can delete a table.


Selected cases
--------------

- The 1.0.0 snapshots include revisions 6 and 7. The tree labeled ``1.0.0-source`` declares revision 8. Some later source trees reuse earlier helpers and sample data. Filenames, sample values and package expectations in a helper may predate the source tree that carried it.
- ``xray-control`` is the independent loopback UDP control recorded in the 1.0.0 test matrix. It runs without the plugin. ``tls-lab`` covers TLS build and integration work with no exact revision established. The broader 2.0 development material includes ARM fixtures, schedule, service restart and traffic exercises.
- In 2.0.2 and 2.1.0, search by the version and lab name to find a controller and its guest or browser helpers. Several entry points combine trial setup, timing analysis, package or log validation, and local evidence export. Supply fabricated or freshly generated evidence. Never publish a run directory.

Interpret the labels
--------------------

- A revision such as ``2.0.2-r22`` identifies a source or lab revision. The first directory containing a shared file may differ from the revision you searched for.
- ``1.0.3-dev`` and ``1.0.3-worktree`` identify development material. The inspected development branch still declared package version 1.0.2-r1. No distinct 1.0.1 test tree could be established.
- ``2.0-development`` spans work that refers to both 1.0.2 and early 2.0.0. Combined labels indicate cross-version exercises. A snapshot, shared lab, unversioned lab or PassWall control may have no provable package revision.
- The ``needs`` column gives the primary environment. Read the imports and prerequisites for each case. Python controllers may also need QEMU/KVM, firmware images, matching client builds and local support modules. A browser case may require a compatible Playwright installation and a lab browser selected with ``PG_CHROMIUM``. Native fragments require the corresponding headers and parent translation unit.

Reconstruct a case only in isolation
------------------------------------

Read the `integration precautions <../README.rst>`_ first. The archive intentionally omits original system configurations, product copies, downloaded SDKs, machine images, credentials, packet captures and run logs. A source collection alone cannot recreate those environments.

1. Select one version, case and variant. In a disposable disconnected lab, provide the corresponding source checkout or lab harness. Copy just the required sources into the layout expected by that version. Preserve adjacent imports, driver paths and file modes where needed. The archive stores all files without execute permissions. Use the lab map for shared helpers. Avoid mixing variants even if their filenames match. Some historical drivers refer to files in their original checkout that are outside this collection.
2. Supply trusted synthetic inputs and inspect all paths, imports and preconditions. Drivers that expect a lab root require an absolute ``PG_LAB_ROOT`` containing a ``.proxy-guard-test-root`` marker. Some expect a ``projects/<revision>``, ``tmp/lab-base`` or ``vm/proxy-guard`` tree under it. The historical delivery check uses ``PG_PROJECT_REPO`` for the project slug. Guest paths refer to disposable mounts.
3. Keep assertions enabled. Historical entry points can require ``PG_HISTORY=disconnected`` or the C definition ``PG_HISTORY_DISCONNECTED``. Fragments may lack guards. Never opt in globally. Old checks can pin file hashes, line ranges, package versions, browser selectors or generated scripts. Reconcile those against the intended revision before considering a run. A mismatch means the reproduction is incomplete.

Additional lab settings
-----------------------

Some older Linux controllers check the lab account, hostname and volume identifier. Supply ``PG_LAB_USER``, ``PG_LAB_HOST`` and ``PG_LAB_VOLUME_UUID`` from the disposable fixture when the driver requires them. Use a dedicated canonical absolute path without spaces for ``PG_LAB_ROOT``. For selected cases, provide ``PG_UCODE_PREFIX``, ``PG_LUCI_CBI`` and a local Playwright installation. Never set opt-in variables globally.

A label ending in ``-records`` gives the available record family. Laboratory names, run identifiers and host paths have been normalized. Exact historical outputs and measurements cannot be inferred from the source. The ``--check`` option validates the catalog without importing a test.

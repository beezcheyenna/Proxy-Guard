Proxy Guard tests
=================

Run the offline checks from the repository root, as an ordinary user. Use a trusted checkout, Python 3.9 or newer, a POSIX shell and standard command-line utilities. The UI checks use Node.js (20 or newer recommended). The metadata checks use Ruby with Psych.

.. code-block:: sh

   python3 -B tests/run.py unit
   python3 -B tests/run.py ui
   python3 -B tests/run.py metadata
   python3 -B tests/history/catalog.py --check

- **unit** checks package installation, synthetic ELF dependencies, stop hooks, setup retries, PassWall watcher ownership and two packet readers. It uses temporary files and stubs. The Linux SDK cache test stays disabled in this runner.
- **ui** exercises the setup wizard with LuCI stubs and checks the five translation catalogs. No browser session is needed.
- **metadata** checks the Mihomo listener parser with generated examples.
- **catalog** checks source paths, duplicate content and the historical index. See the `history guide <history/README.rst>`_ for version and scenario filters.

Historical files keep their original names and extensions wherever possible. The runner never discovers them. Use the catalog to find a script before reading its prerequisites. Do not run a historical directory as a suite.

The default command is ``unit``. Each suite returns a nonzero exit status on failure. Check the output for skipped tests. To run only the synthetic packet replay, use ``python3 -B tests/unit/test_passwall_replay.py -v``. The `legacy log inputs <passwall-log-legacy.json>`_ and `shared log corpus <passwall_log_corpus.json>`_ also support the translation and log tooling. Keep both at this level.

Optional checks
---------------

``python3 -B tests/run.py i18n``
    Set ``PG_LUCI_CBI`` to a trusted matching LuCI ``cbi.js`` file and supply the compiled Proxy Guard LMO catalogs. This evaluates code from the supplied file.

``python3 -B tests/unit/setup_dispatch_test.py``
    Use a writable scratch working directory and OpenWrt ucode with its runtime modules. The test replaces the init command with a temporary stand-in.

``unit/test_private_tls.py``
    The cache rejection case requires Linux build tools in a disconnected sandbox. Only the direct unittest entry honors ``PG_OFFLINE_SDK=1``.

``packaging/test_apk_artifacts.py``
    Use an unprivileged Linux build sandbox. Supply ``--apk-tool``, ``--apks``, ``--arch``, ``--native``, ``--keys-dir`` with public verification keys and ``--ipks``. Use locally built, trusted inputs.


Disconnected integration lab
----------------------------

**Never run integration scripts on a workstation, a live router or a connected network.** Some act at import time, change firewall rules, interrupt services, reboot guests or overwrite test state. Avoid recursive test discovery. Start from a disposable snapshot with no uplink, bridge, shared host credentials or route to real services. Use a private virtual switch with synthetic clients and endpoints. Check IPv4 and IPv6 isolation independently. Environment variables and marker files reduce accidental use. They cannot enforce network isolation.

``vm/``
    Use the target OpenWrt build with the package installed, Python assertions enabled, Lua, ucode, UCI, ubus, nftables and the required clients. Guest Python drivers check for both image markers ``/etc/pgvm-fixture`` and ``/.proxy-guard-test-root``. The module driver uses ``PG_SOURCE`` for the repository root and stages ucode imports and the log corpus together. Its permit test requires protection to be disabled and stopped.

``vm/native_*_matrix.py``
    Preserve adjacent helper modules. Depending on the case, provide guest-only mounts for ``/mnt/pg-test``, ``/mnt/pg-evidence``, ``/mnt/pg-clients`` and ``/mnt/pg-protocol``. The protocol matrix also requires a trusted external driver in ``PG_PROTOCOL_FIXTURE``. Inspect each case for its image, arguments and initial service state.

``host/``
    Legacy boot and recovery controllers require a disconnected Linux VM host, ``PG_VM_HOST=disconnected``, the matching historical packages and a lab directory containing compatible ``vmctl.py`` and ``boot_suite.py`` modules. These external controllers are not bundled. Some helpers carried forward into later source trees still refer to older test packages. Check version requirements before use. Those packages are not supplied.

``native/``
    Build the C fixtures against the matching Linux headers, package sources and libraries inside the lab. Some tests need kernel features, namespaces and privileged operations. Headers and helpers belong to their parent tests.

``network/``
    Use loopback-only fixtures with the matching Lua 5.1 native module and Lua search paths. Full TLS policy cases require a marked guest and Python linked to OpenSSL 3.5+ with hybrid groups. For ECH, supply an ECH-capable build of ``native/ech_server.c`` as ``ech-server`` under ``PG_ECH_FIXTURES`` with fresh lab certificates and ECH configurations. HTTP/2 adds ``PG_TEST_H2`` and nghttp2.

``ui/native_browser_*.js``
    CommonJS callbacks expect an authenticated Playwright page in a disconnected guest session and a row of parameters such as language, locale and expected labels. Set ``PG_VM_HOST=disconnected``, ``PG_LUCI_ORIGIN`` to the exact page origin without a trailing slash and ``PG_SCREENSHOTS`` to a private scratch directory.


Addresses, fixture passwords and protocol names in test vectors are for simulated traffic only. Keep service names inside the fixture even when the names also exist publicly. Generate local credentials for each new lab. Keep images, keys, captures, screenshots, compiled artifacts and live configurations outside the checkout.

# AğPusula implementation plan

Bu plan ilk teslimin kapsamını ve kabul ölçütlerini kaydeder. Güncel
uygulama Wireshark araçlarının işlevlerini kendi C++ bileşenleriyle
sağlar. [Güncel derleme ve kullanım adımları](README.md)

Build a Turkish desktop application that helps a beginner answer a question such as “Did this DNS query receive a response during my capture?” The first usable milestone is a saved capture that the user can open, filter, understand and export. Add live capture to that same workflow once the file reader works. This lets both team members develop on the M4 Mac while Pardus access is being arranged.

The implementation uses C++17, Qt 6 Widgets, CMake and Qt Test. TShark supplies packet dissection and dumpcap supplies capture and rotation. The product scope and acceptance criteria come from the AğPusula BIL461 proposal, especially §§3.1, 4.1–4.3, 5.1–5.3 and 8.1. Milestones below are ordered by dependency.

## What the user can do

| User action | Expected behavior |
| --- | --- |
| Choose **Dosya aç** | Open a PCAP or PCAPNG as a normal user, including when live capture permission is unavailable. Show progress, allow cancellation and explain an invalid or truncated file in Turkish. |
| Choose **Canlı yakalama** | A short wizard lists local interfaces, describes the selected one, explains capture permission and offers **Başlat** and **Durdur**. Show whether capture is running, how current the preview is and which interval is still on disk. |
| Inspect a packet | Show **Zaman, Kaynak, Hedef, Protokol, Uzunluk, Açıklama**. Selecting a row reveals a short Turkish explanation and its frame reference. Handle non-IP traffic and missing fields gracefully. |
| Narrow the table | Explore traffic using **DNS**, **Web (HTTP/TLS)**, protocol choices and a source/destination IP or protocol search. Combine the preset and search. Show the number of matches, rows in the current window and total frames read. |
| Read **Bulgular** | Each finding names the observation, shows supporting frames and explains its limits. For example, “Bu yakalamada sorguya karşılık bir DNS yanıtı gözlenmedi.” Selecting evidence can reopen an older retained frame. |
| Export | **Görünenleri CSV’ye aktar** saves the filtered table in its current order. **Yakalamayı PCAPNG olarak kaydet** saves all raw frames still retained for the stopped capture. Show the time range before saving, especially after rotation. |

## Delivery sequence

Yusuf Emir Coşar leads capture, file reading, the packet model, rules and automated tests. Umut Ulaş Tezik leads the Turkish interface, filters, glossary, CSV, usability study and demo. Both own integration and Pardus verification.

| Milestone | Yusuf | Umut | Evidence needed to finish |
| --- | --- | --- | --- |
| 1. Build and agree on a sample | Create the CMake targets, locate TShark, and prepare a small synthetic PCAPNG with independently labelled frames. Define the packet fields below. | Build the Qt Widgets window and render those same frames from in-memory examples. Write the Turkish labels for the first workflow. | The project builds on the M4, CTest runs one test, and both paths agree on the six table columns. |
| 2. Ship the offline workflow | Stream PCAP and PCAPNG through TShark, handle EOF and cancellation, implement the bounded row model and counters. | Connect **Dosya aç**, row details, the six protocol labels, DNS/web filters, search and CSV. | Open a 1,500-frame sample, match TShark’s count, filter DNS and reopen the CSV. A 2,001-frame file shows the window limit. |
| 3. Explain two observations | Implement DNS matching and TCP retransmission evidence. Test each rule against positive and negative traces. | Build finding cards, evidence navigation and the six-entry protocol glossary. Try the DNS task with a new user. | An answered query stays clear, an unmatched query yields a scoped finding, and a labelled retransmission opens the correct frame. |
| 4. Add live capture and saving | Own dumpcap, the bounded file rotation, ordered preview, stop/finalize and multi-file save. Exercise rotation using synthetic input before an interface trial. | Connect the wizard, permission errors, retention range, preview status and save/discard flow. | A regular Mac user records an authorized 60-second session when capture access is available. Stop, save and reopen a recording that spans several files. |
| 5. Exercise failure and load | Test the 10,000+ frame case, disk exhaustion, lost segments, missing tools, crashes and repeated start/stop. Record process and memory measurements. | Check responsiveness, Turkish recovery messages, keyboard flow, export during updates and access to older evidence. | T5, T8 and T9 have reproducible evidence. Failed saves preserve the retained session for retry. |
| 6. Verify on Pardus and deliver | Build from a clean XFCE install, record package versions, exercise denied/granted capture and compare reference counts. | Run the GNOME smoke test, conduct the five-person usability test and finish the Turkish guide and narrated demo. | Complete the T1–T9 record below with the environment, result, evidence and any outstanding limitation for each test. |

The first Pardus check can run as soon as a target machine becomes available. Start with the build, tool versions, a saved file and actual capture permission. An early failure in any of those areas should feed directly into the milestone that owns it.

## Development and target environments

| Environment | What to verify |
| --- | --- |
| **M4 MacBook Air** | The checkout initially contains a README. Local checks found native arm64 Apple Clang 21, CMake 4.4.5, Ninja 1.13.2, Qt Core/Widgets/Test 6.12.0, and TShark, dumpcap and mergecap 4.6.0 in the Wireshark application bundle. Use these for daily builds, fixture tests and the capture lifecycle. Live interface permission needs a separate check. |
| **Linux before Pardus access** | Build the same source with GCC and distro Qt 6 on an available Linux runner. Run CTest and headless widget tests with saved files. This catches compiler, path and Qt-version differences early. |
| **Pardus 25.2** | XFCE is the primary acceptance desktop. On GNOME repeat startup, file open/filter, capture/stop and export. Check package candidates for `qt6-base-dev`, `cmake`, `ninja-build`, `tshark` and `wireshark-common` on the target. Record executable paths, actual versions and the working minimum Qt API before publishing install instructions. |

The official 25.2 XFCE and GNOME desktop images are amd64. An x86-64 lab machine or VM can run them directly. On the M4, use x86-64 emulation if the team chooses to run those exact images locally. Build a Linux binary inside the target environment. For an emulated guest, generate the authorized DNS/HTTP test traffic inside the guest so its selected interface sees it. [Pardus desktop images](https://indir.pardus.org.tr/ISO/Pardus25/) · [UTM guest architecture](https://docs.getutm.app/settings-qemu/system/)

Use one CMake project with a desktop executable, reusable analysis/model code and tests under `BUILD_TESTING`. Link Qt Widgets for the desktop and Qt Test for test targets. Prefer APIs supplied by the older supported Qt installation. The intended build commands after milestone 1 are below. [Qt CMake guide](https://doc.qt.io/qt-6/cmake-get-started.html) · [Qt Test](https://doc.qt.io/qt-6/qttest-index.html)

```sh
cmake -S . -B build -G Ninja -DBUILD_TESTING=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

## Component boundaries

| Proposed location | Responsibility |
| --- | --- |
| `src/session/` | A session controller coordinates open, start, stop, review and close. Discover tools with `QStandardPaths::findExecutable` and use the Wireshark bundle’s `Contents/MacOS` as a macOS fallback for Finder launches. Probe versions and required fields. Report availability by feature so a missing dumpcap still permits offline analysis with TShark. |
| `src/capture/` | List interfaces with `dumpcap -D -M`, preserve the device identifier separately from its display name, manage the capture process and retain an ordered list of current segments. A real start on the selected interface establishes permission. |
| `src/analysis/` | Run TShark, parse its field stream, classify protocols and evaluate the two rules. Feed saved files, live preview and finalized captures through the same field mapping. |
| `src/model/` and `src/ui/` | Keep the current packet window in a `QAbstractTableModel`. Apply view filters with a `QSortFilterProxyModel`. The wizard, table, detail panel, findings and status bar use this state. Route visible text through Qt translation functions and format times for the Turkish UI. |
| `src/export/` | Serialize the filtered view as UTF-8 CSV and write the retained raw capture as PCAPNG. Handle write failure, cancellation and retry. |
| `tests/` and `tests/fixtures/` | Keep synthetic or anonymized captures, a manifest of their provenance and expected frame IDs/labels, Qt unit tests, and real-tool integration tests. Use a controllable child process for deterministic crash and permission-error cases. |

**Process lifetime.** Open a saved file through *Reading → Review*. Live capture follows *Starting → Capturing → Stopping → Review*. The GUI and decoder run as the logged-in user. Only dumpcap needs interface access. A failed start returns to a usable screen. A capture failure preserves readable segments for review. Keep a session identifier on asynchronous results so late output from a cancelled job cannot enter the next session. Run `QProcess` with an executable path and argument list. Drain stdout and stderr separately on a worker event loop. All model notifications and widget updates belong to the GUI thread. [Qt process API](https://doc.qt.io/qt-6/qprocess.html) · [Qt table model threading](https://doc.qt.io/qt-6/qabstracttablemodel.html)

## Capture, retention and save semantics

1. **Capture once.** One dumpcap process opens the selected local interface and writes PCAPNG into a private, application-owned session directory. A proposed starting profile is a two-second rotation interval, a 900 kB size trigger, 64 files including the active file, and a 65,535-byte snapshot length. The first size or time trigger rotates the file. At light traffic this holds about two minutes of history. At higher rates the retained interval shortens. [dumpcap ring options](https://www.wireshark.org/docs/man-pages/dumpcap.html)
2. **Preview closed files.** Use `-b printname:stdout` to receive completed filenames and process them in rotation order. Decode each closed segment with `tshark -n -l -r <segment> -T fields`, adding one `-e` argument for each required field. With the proposed interval, rows normally arrive in batches about every two seconds plus decode time. A quiet interval, a backlog and a stopped capture each get distinct status text. Bound the queue to the retained segment count. A segment that expires before decoding creates a visible gap. Identify preview rows by session, rotation sequence and frame within the segment. [dumpcap close notifications](https://www.wireshark.org/docs/man-pages/dumpcap.html) · [TShark file and field output](https://www.wireshark.org/docs/man-pages/tshark.html)
3. **Enforce disk and memory budgets.** The 900 kB trigger leaves headroom for a final complete packet, block padding and closing metadata. Propose a published ceiling of 1,000,000 bytes per file and 64,000,000 bytes of PCAPNG across the ring. Measure actual file sizes on both platforms, including near-maximum frames, and lower the trigger if needed to meet that ceiling. Monitor free space and handle a real write failure. Keep a single 2,000-row history, cap queued bytes and stderr, and coalesce GUI updates. Evict rows before constructing replacement summaries. Track decoded counts and compact evidence references separately. Measure GUI and helper memory independently.
4. **Stop and finalize.** Request a graceful dumpcap stop, continue reading its output through exit and account for the final segment exactly once. Reconcile the manifest against the files on disk. Cancel outstanding previews. Pass the retained filenames to `mergecap -a -F pcapng -w -` in capture order and pipe its output into `tshark -n -r -` with the field options. This restores TCP and DNS context across segment boundaries. Replace preview results with findings and frame numbers for this retained interval. On timeout, terminate only owned processes and validate any interrupted final file before including it. [mergecap ordering](https://www.wireshark.org/docs/man-pages/mergecap.html)
5. **Reinspect and save.** For stopped sessions and opened files, allow an earlier window of up to 2,000 frames to be loaded on demand. An evidence link can request the window containing its frame. For raw save, copy a single closed PCAPNG or stream the ordered merge of the retained files into a `QSaveFile` at the chosen destination. Commit only after all reads, writes and helper exits succeed. Keep the source session for retry after cancellation, low disk space or a failed merge. On close or replacement, offer to save or discard an unsaved recording. Clean only app-owned temporary data, with a lock or equivalent ownership check for stale sessions. [Qt atomic file writes](https://doc.qt.io/qt-6/qsavefile.html)

**Checks already run on the M4.** With 160 synthetic UDP frames, a 4 kB rotation trigger and a three-file ring, dumpcap reported all 160 frames. The three retained files merged and reopened as exactly 79 frames, original IDs 82–160, in order. One closed file measured 4,036 bytes. In a separate seven-frame trace split across two files, the ordered replay correctly linked a DNS error reply in frame 6 to the query in frame 4 and flagged a TCP retransmission in frame 7 for data first seen in frame 5. These checks used synthetic input. Live interface access and Pardus desktop behavior still require their own runs.

## Packet interpretation and Turkish findings

**Decoder contract.** At startup or installation diagnostics, check required TShark fields against `tshark -G fields`. Request a fixed column order with `-T fields` and repeated `-e` arguments. Use an explicitly escaped, tab-separated format supported by the installed version. Handle partial lines between reads, empty or repeated fields and unsupported fields. The local TShark printed `True` and `False` for the DNS response bit. Normalize textual and numeric booleans and preserve a missing field as unknown. Keep numeric timestamps, lengths and flags separate from localized display text. Use `-n` for reproducible numeric addresses. [TShark field output](https://www.wireshark.org/docs/man-pages/tshark.html)

| Fields | How the app uses them |
| --- | --- |
| `frame.number`, `frame.time_epoch`, `frame.len`, `frame.cap_len`, `frame.protocols` | Identify a frame within the analyzed source, retain timestamp precision, display wire length, flag truncation and identify the decoded protocol layers. |
| `ip.src`, `ip.dst`, `ipv6.src`, `ipv6.dst`, `eth.src`, `eth.dst`, TCP/UDP source and destination ports | Prefer IP addresses, fall back to available link-layer addresses and show a placeholder when neither is supplied. Ports and endpoint direction assist DNS matching. |
| `dns.id`, `dns.flags.response`, `dns.qry.name`, `dns.qry.type`, `dns.qry.class`, `dns.response_to` | Distinguish requests and replies, including error replies, and link an observation to its evidence. |
| `tcp.stream`, `tcp.analysis.retransmission`, `tcp.analysis.fast_retransmission` | Group evidence by connection and count each flagged frame once. Enable TCP sequence analysis explicitly in the tool arguments. |

**Labels and filters.** Store both protocol membership and a primary display label. Prefer a decoded DNS, HTTP or TLS layer ahead of its transport. Recognize ICMP/ICMPv6, TCP and UDP, and use **Diğer** for remaining traffic. A DNS-over-UDP frame should still match a UDP search. The Web preset matches decoded HTTP or TLS. Build the Turkish description from a small glossary keyed by the classified protocol. Apply filters to the active row window. The rules consume the entire analyzed interval independently of the current filter or the 2,000-row window.

**DNS response unseen.** During a complete file read or finalized retained replay, pair ordinary DNS queries with replies. Prefer TShark’s response-to-frame reference. The fallback key includes transport, client/server addresses and ports in matching direction, transaction ID, normalized question name, type and class. Include the TCP connection identity where applicable. Deduplicate retries, treat NXDOMAIN as a reply, and skip ambiguous matches. At clean EOF emit an observation for a still-unmatched query, with its timestamp, frame and observed interval. Explain that a reply can fall outside that interval. Bound the pending table, for example at 4,096 keys. If tracking overflows, decoding is incomplete or there is a known gap, suppress absence claims for the affected scope and show the coverage limitation. [Wireshark DNS fields](https://www.wireshark.org/docs/dfref/d/dns.html)

**TCP retransmission observed.** Use the presence of the normal or fast retransmission analysis flag. Include the stream, count and a bounded sample of frame references. A duplicate ACK or out-of-order marker alone leaves this rule clear. Suggested wording is “TShark bu TCP bölümünü yeniden iletim olarak işaretledi.” Finalize against the continuous retained replay so the original segment and the repeated segment can fall on opposite sides of a file rotation. [Wireshark TCP analysis](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html)

**CSV contract.** At the moment of export, freeze the displayed column text and ordering from the proxy model. Write one Turkish header row and one data record per matching row. Quote commas, quotes and embedded newlines correctly, preserve UTF-8 Turkish characters and commit the file atomically. Test with a CSV reader so embedded newlines are counted correctly.

## Acceptance tests and evidence

| ID | Pass condition | Evidence to keep |
| --- | --- | --- |
| T1 · Installation | Clean Pardus 25.2 XFCE build/install launches from a normal account. GNOME completes the basic workflow. A source build with documented dependencies is sufficient for the MVP. | Install log, versions, desktop/session information and screenshots. |
| T2 · Live capture | Start and stop a 60-second capture on an authorized test interface carrying controlled DNS and HTTP traffic. Show packets during capture and drain the final segment on stop. | PCAPNG, session log, preview and stopped-state screenshots. |
| T3 · File accuracy | On a 1,000–2,000-frame PCAPNG the displayed unfiltered count matches independent TShark output. Also open PCAP. At 2,001+ frames show the 2,000-row window, correct total and a working earlier-window read. | Fixture IDs, reference counts and a comparison of first/last visible frames. |
| T4 · Labels and rules | Correctly label at least 27 of 30 independently labelled packets spanning all six protocols. Each rule passes positive and negative fixtures. Include a late DNS reply, reused transaction ID, duplicate ACK and a retransmission across a rotation boundary. | Label manifest, CTest results and the evidence frames for both findings. |
| T5 · Export | Parse the exported CSV and compare its records and order with the filtered view. Save a multi-segment capture, reopen it and check the exact retained packet count and sequence, including after wraparound. | CSV, PCAPNG and reference comparison. |
| T6 · Usability | At least four of five new users can independently open the sample, apply the DNS filter and locate the finding. Record which task caused difficulty. | Five task sheets and any changes made after the sessions. |
| T7 · Permission | Under a normal account, the denied case shows actionable Turkish help and file mode works. With capture access enabled, the same controlled live test succeeds. macOS guidance covers ChmodBPF. Pardus guidance follows its installed Wireshark package’s group/capability setup. | Denied/granted evidence from the target system, plus the tested setup steps. [Wireshark capture privileges](https://wiki.wireshark.org/CaptureSetup/CapturePrivileges) · [macOS capture setup](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallOSXInstall.html) |
| T8 · Process lifecycle | Start/stop, missing TShark, unexpected child exit and closing the window mid-operation each reach the intended state. A subsequent session starts cleanly. Verify all owned helper PIDs have exited. | Process list before/after, exit status, diagnostic and Turkish UI state. |
| T9 · Resource limits | Process at least 10,000 frames and force multiple rotations. Record row high-water ≤2,000, actual maximum file count and size, and peak retained bytes including the active file. Exercise a slow decoder and disk-full failure using an isolated small volume or injected write failure. Capture stops safely and readable data remains available. | Row/queue counters, separate GUI/helper memory samples, segment sizes, retention range and error log. |

Run model and rule tests without capture permission. Use real Wireshark tools with deterministic fixtures for field compatibility, file ordering and save/reopen. On each acceptance run, record the desktop, CPU architecture, Qt and Wireshark versions and the fixture identity. Keep test traces synthetic or anonymized. If Pardus access is delayed, demonstrate the available workflow on the Mac and mark target-specific tests pending.

## Release and demonstration

Deliver the C++ source and CMake build, a Turkish install/use guide, dependency and license notices, the fixture/test package and acceptance results. The guide should cover the normal-user capture setup actually verified on Pardus, opening an example without live permission, the 2,000-row window, and what each export contains. Decide the project license with the team before distribution.

For the Turkish narrated demo, start as a normal user on XFCE, select an interface and capture authorized DNS/HTTP traffic. Apply **DNS**, stop, and show the retained interval. Open the controlled example, follow a finding to its packet, export CSV, then save and reopen the live PCAPNG. Finish with the denied-permission path and process cleanup. Keep traffic graphs, conversation statistics, expanded glossary/IPv6 explanations and a Pardus `.deb` as follow-on work after MVP acceptance.

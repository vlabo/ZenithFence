# Findings from the zfsim test suites

Issues found by the scenario tests in `mock/sim/tests/` and the Go tests in
`kext_interface/`, for investigation. A finding fixed since is kept here,
marked **Fixed** with where it was fixed; its test stays as a regression test.

Each finding has an ID (`ZF-NN`). The same ID is written as a comment above
every test that shows it, so `grep -rn "ZF-07"` finds the finding's tests, and
a test's comment leads back here.

- **Failing test.** The test asserts the behaviour we expect and fails on the
  current code. In Python it is marked `@unittest.expectedFailure`, so the suite
  stays green. When the finding is fixed, the test passes, `unittest` reports an
  "unexpected success", and the marker comes off. In Go the test skips with
  `KNOWN ISSUE`.
- **Pinned test.** The test asserts today's behaviour and passes. It is there
  so a decision has a test to flip.
- **Checked:** whether the cause was confirmed by reading the code (beyond the
  test that reproduces it). "Test only" means the test shows it but nobody has
  read the code path yet. "Code only" means no test reproduces it.

Locations are on `main` as of 81a171d, except in the entries updated for the
`fix/idle-flow-eviction` branch (ZF-04, ZF-05, ZF-07, ZF-11, ZF-19, ZF-21,
ZF-35), which give them at 43de02f. That branch changed three things the
findings depend on:

- **Stale windows per protocol.** An idle connection is evicted after UDP 5 min
  (RFC 4787) or TCP 2 h 4 min (RFC 5382), instead of one 2-minute window.
- **Evicted flows are decided again.** An outbound TCP/UDP packet with no cache
  entry is cached undecided with no pid and sent to the agent, instead of being
  dropped.
- **Verdict timeout.** Only pended ALE packets expire (30 s). An unanswered
  outbound connect stays undecided, its packets held at the packet layer; an
  unanswered inbound one is failed and blocked. Packet-layer copies never
  expire.

## Summary

| ID | Finding | Kind | Severity | Tests | Checked |
|---|---|---|---|---|---|
| [ZF-01](#zf-01) | **Fixed** (`fix/idle-flow-eviction`): a later IP fragment in the same classify turned a block into a permit | Driver bug, fail-open | High | 1 regression | Code |
| [ZF-02](#zf-02) | **Fixed** (`fix/idle-flow-eviction`): a packet whose key could not be parsed got no action at all | Driver bug, fail-open | High | 2 regression | Code |
| [ZF-03](#zf-03) | **Fixed** (`fix/idle-flow-eviction`): more than 4 IPv6 extension headers were keyed as the wrong flow | Driver bug, fail-open | Medium-high | 1 regression | Code |
| [ZF-04](#zf-04) | **Fixed** (`fix/idle-flow-eviction`): a new socket on a recently closed 5-tuple inherited the old verdict | Driver bug | High | 3 regression | Code |
| [ZF-05](#zf-05) | **Fixed** (`fix/idle-flow-eviction`): an idle TCP connection was evicted after 2 minutes | Driver bug | High | 1 regression | Code |
| [ZF-06](#zf-06) | **Fixed** (`fix/idle-flow-eviction`): endpoint closure ended an already ended connection again | Driver bug | Low-medium | 2 regression | Code |
| [ZF-07](#zf-07) | **Fixed** (`fix/idle-flow-eviction`): stale eviction reported an ended connection ended again | Driver bug | Medium | 3 regression | Code |
| [ZF-08](#zf-08) | **Fixed** (`fix/idle-flow-eviction`): a held flow's later fragment in the same classify was lost | Driver bug | Medium | 1 regression | Code |
| [ZF-09](#zf-09) | **Fixed** (`fix/idle-flow-eviction`): the TCP checksum was recomputed over a lone first fragment | Driver bug | Medium | 1 regression | Code |
| [ZF-10](#zf-10) | **Fixed** (`fix/idle-flow-eviction`): the IPv6 Fragment header's reserved byte was read as its length | Driver bug | Low | 1 regression | Code |
| [ZF-11](#zf-11) | **Fixed** (`fix/idle-flow-eviction`): an event split across two reads could get a torn payload | Driver bug | Low | 1 regression | Code |
| [ZF-12](#zf-12) | **Fixed** (`fix/idle-flow-eviction`): log lines added during a flush were lost and leaked | Driver bug | Low | 2 regression | Code |
| [ZF-13](#zf-13) | **Fixed** (`fix/idle-flow-eviction`): a failed filter removal at shutdown left filters with no callout | Driver bug | Medium-low | 1 regression | Code |
| [ZF-14](#zf-14) | **Fixed** (`fix/idle-flow-eviction`): the packet cache preallocation at load could not fail cleanly | Driver bug | Low | 1 regression | Code |
| [ZF-15](#zf-15) | **Fixed** (`fix/idle-flow-eviction`): a failed outbound pend left an undecided cache entry | Driver bug | Low | 1 regression | Code |
| [ZF-16](#zf-16) | **Fixed** (`fix/idle-flow-eviction`): a clone failure at ALE was silent | Driver bug | Low | 1 regression | Code |
| [ZF-17](#zf-17) | **Fixed** (`fix/idle-flow-eviction`): an inject failure at shutdown was not logged | Driver bug | Low | 1 regression | Code |
| [ZF-18](#zf-18) | A late per-packet answer overwrites a newer rule update | Needs a decision | Medium | 1 pinned | Code |
| [ZF-19](#zf-19) | **Fixed** (`fix/idle-flow-eviction`): releasing a listening port ended the connections it accepted | Driver bug | Medium | 1 regression | Code |
| [ZF-20](#zf-20) | **Decided** (`fix/idle-flow-eviction`): a port release reported the release's pid, not the connection's | Driver | Low | 1 regression | Code |
| [ZF-21](#zf-21) | **Fixed** (`fix/idle-flow-eviction`): the first inbound packet of a connection was not counted | Driver bug | Low | 1 regression | Code |
| [ZF-22](#zf-22) | **Fixed** (`fix/idle-flow-eviction`): an inbound TCP segment with a bad checksum was "repaired" | Driver bug | Medium | 2 regression | Code |
| [ZF-23](#zf-23) | An agent verdict of 0 (UNDECIDED) is accepted | Needs a decision | Low | 1 pinned | Code |
| [ZF-24](#zf-24) | Later fragments are not counted | Needs a decision | Low | 1 pinned | Code |
| [ZF-25](#zf-25) | AH is not walked as an extension header | Needs a decision | Low | 1 pinned | Test only |
| [ZF-26](#zf-26) | A failed callout unregister at unload is ignored | Driver, to investigate | Possibly high | none | Code only |
| [ZF-27](#zf-27) | Smaller teardown and logging issues | Driver, low | Low | none | Test only |
| [ZF-28](#zf-28) | **Fixed** (`fix/idle-flow-eviction`): `KextFile.Close` and `Cancel` hung while a read was pending (the device read still cannot be cancelled) | Go library bug | Medium | 3 regression | Code |
| [ZF-29](#zf-29) | **Fixed** (`feature/interface-id`): `RecvInfo` read a frame with one `Read`, not `io.ReadFull` | Go library bug | Low | 1 regression | Code |
| [ZF-30](#zf-30) | **Fixed** (`feature/interface-id`): a zero-length frame at the end of the data read as end of stream | Go library, questionable | Low | 1 regression | Code |
| [ZF-31](#zf-31) | `RecvInfo` trusts the frame's size field and the info type | Go library, to investigate | Low | none | Code only |
| [ZF-32](#zf-32) | **Fixed** (`fix/idle-flow-eviction`): `kext_tester` answered info-only events | `kext_tester` bug | Low | 1 regression | Code |
| [ZF-33](#zf-33) | **Fixed** (`fix/idle-flow-eviction`): `kext_tester` panicked on connection updates | `kext_tester` bug | Low | 1 regression | Code |
| [ZF-34](#zf-34) | Gaps in the sim and the test infrastructure | Sim / tests | — | — | — |
| [ZF-35](#zf-35) | Documentation that does not match the code | Docs | — | — | — |

No Python test is an expected failure any more, and no Go test skips for a known issue.

---

## Driver: fail-open

### ZF-01
**Fixed on `fix/idle-flow-eviction`.** **A later IP fragment in the same classify turned a block into a permit.**

- **Where:** [packet_callouts.rs:162](../driver/src/packet_callouts.rs#L162) (the classify's single action is set per net buffer: "the last one wins") and [packet_callouts.rs:197-200](../driver/src/packet_callouts.rs#L197) (a later fragment, `Ok(None)`, sets `action_permit` and continues).
- **What happens:** one classify carries a PERMANENT_BLOCK flow's first fragment, then a later fragment. The first sets block, the later one sets permit, and the classify returns PERMIT. The blocked fragment goes out with the list.
- **Expected:** the list is blocked, or the blocked packet absorbed and the rest injected.
- **Fix:** `ip_packet_layer` ([packet_callouts.rs](../driver/src/packet_callouts.rs)) decides each net buffer first (`NbAction`: Permit, Block or Absorb) and sets the classify's action once, after the walk, the strictest winning: any Absorb gives block and absorb, otherwise any Block gives block, otherwise permit. The same change fixes [ZF-08](#zf-08).
- **Regression test:** `test_packet_shapes.py` `NetBufferChainTests.test_fragments_of_a_blocked_flow_in_one_list` (both orders)
- **Still to check:** whether WFP really indicates several fragments of one datagram in one classify at the IP packet layers. Microsoft documents NBL chains only at the stream layer and for forward-path fragment groups, and several NET_BUFFERs in one NBL only for outgoing data; whether outbound fragments share an NBL is not documented. This decides whether it was reachable.

### ZF-02
**Fixed on `fix/idle-flow-eviction`.** **A packet whose key could not be parsed got no action at all.**

- **Where:** [packet_callouts.rs:201-204](../driver/src/packet_callouts.rs#L201). `get_key` returning `Err` logs with `warn!` and returns without setting an action. `warn!` is below `LOG_LEVEL` (Error), so nothing is logged either.
- **Reached by:**
  - an IPv6 extension header longer than `MAX_IPV6_EXT_HEADER_LEN` (256) ([packet_util.rs:401](../driver/src/packet_util.rs#L401), [:467](../driver/src/packet_util.rs#L467)), such as an SRv6 header with 16 segments (264 bytes) or Destination Options up to 2048 bytes;
  - an IPv6 first fragment that ends inside the extension-header chain (RFC 7112 forbids sending it, but it is the classic way past a filter; tcpip.sys reassembles it).
- **What happens:** with no action set, WFP falls through to the next filter, normally a permit. A blocked flow's packet passes, and an undecided flow's packet never reaches the agent. For the fragment case, the later fragment is then permitted (ZF-01's path), so the packet gets through in two pieces.
- **Fix:** both halves.
  - A key error is now a Block decision for that net buffer (`net_buffer_action` in [packet_callouts.rs](../driver/src/packet_callouts.rs)): a plain block, nothing copied or held. It stays `warn!`, so crafted packets cannot flood the log.
  - The per-header 256-byte cap is gone (see [ZF-03](#zf-03)), so a long header that fits in the chain budget is keyed to its flow.
- **Regression tests:**
  - `test_packet_shapes.py` `Ipv6ExtensionHeaderTests.test_long_ext_header_is_keyed_to_its_flow`
  - `test_packet_shapes.py` `Ipv6ExtensionHeaderTests.test_first_fragment_without_the_transport_header`

### ZF-03
**Fixed on `fix/idle-flow-eviction`.** **More than 4 IPv6 extension headers: the packet was keyed as the wrong flow.**

- **Where:** [packet_util.rs:397](../driver/src/packet_util.rs#L397) (`MAX_IPV6_EXT_HEADERS = 4`) and the walk at [packet_util.rs:444](../driver/src/packet_util.rs#L444).
- **What happens:** TCP behind 5 extension headers. The walk stops after 4 and keys the packet by the 5th header's number (60) with ports 0. The flow's PERMANENT_BLOCK is not applied; the agent is asked about a "protocol 60" flow instead. RFC 8200 does not bound the count, and tcpip.sys accepts such packets.
- **Fix:** `get_key_from_nb_v6` ([packet_util.rs](../driver/src/packet_util.rs)) bounds the walk by bytes (`MAX_IPV6_EXT_CHAIN_LEN` = 1024, the same stack buffer as before) instead of by header count and per-header size. A packet with extension headers is copied once and walked in that copy; a chain that does not fit is an error (blocked, [ZF-02](#zf-02)), never a key for another protocol. The Linux eBPF parser (`key.h`, outside this repo) has the same walk and still needs the change.
- **Regression test:** `test_packet_shapes.py` `Ipv6ExtensionHeaderTests.test_more_ext_headers_than_the_limit_are_blocked_with_their_flow`

## Driver: connection cache

### ZF-04
**Fixed on `fix/idle-flow-eviction`.** **A new socket on a recently closed 5-tuple inherited the old verdict.**

- **Where:**
  - [connection_cache.rs:49](../driver/src/connection_cache.rs#L49) `find_exact` and [:332](../driver/src/connection_cache.rs#L332) `get_verdict` return ENDED connections.
  - The ALE callouts take any hit as "already known": [ale_callouts.rs:191](../driver/src/ale_callouts.rs#L191) (outbound), [:315](../driver/src/ale_callouts.rs#L315) (inbound).
- **What happens:** for a minute after a close or port release, a new connect or accept on the same 5-tuple is decided by the old verdict. The agent never hears about the new socket or its pid. The entry stays ended, so it is dropped by the next CleanEndedConnections. On `main` the new flow's outbound packets were then dropped; on `fix/idle-flow-eviction` the next one goes to the agent as a new flow, but with no pid (the packet layer has none), so the agent still never learns which process owns it.
- **Fix:** both halves, in [connection_cache.rs](../driver/src/connection_cache.rs) and [ale_callouts.rs](../driver/src/ale_callouts.rs).
  - `get_verdict`, which only the ALE auth callouts use, takes an ended connection as absent, so the new socket pends and the agent decides it with its pid.
  - `add_connection` replaces an ended entry with the same key in place (freed after the port lock is released), instead of folding the new connection into it.
  - Late packets of the old flow at the packet layer still get the old verdict until the new connection replaces the entry.
- **Not covered:** inbound on a real system the IP packet layer runs before ALE recv-accept. If the ended inbound connection was PermanentBlock or Drop, the first packet of a new inbound flow on the same tuple is still blocked at the packet layer for up to the minute the entry is kept, before ALE sees it. This fails closed; the sim's `ale_accept` does not run the packet layer first.
- **Regression tests:**
  - `test_lifecycle.py` `ReuseTests.test_reuse_after_close_is_decided_again`
  - `test_lifecycle.py` `ReuseTests.test_reuse_after_release_is_decided_again`
  - `test_soak.py` `RegressionTests.test_reused_tuple_is_decided_again`

### ZF-05
**Fixed on `fix/idle-flow-eviction`** (b69f805, 43de02f). **An idle TCP connection was evicted after 2 minutes.**

- **Where (on `main`):**
  - connection_cache.rs:228-229: one two-minute stale window for TCP and UDP.
  - The next outbound packet had no entry and was dropped: packet_callouts.rs:273-275.
- **What happened:** an open TCP connection idle for 2 minutes (SSH, a pooled database connection) was reported ended and removed. WFP never authorizes an established TCP flow again by time, so its next segment was dropped and the connection died.
- **Fix:** both halves.
  - The stale windows are per protocol ([connection_cache.rs:20-36](../driver/src/connection_cache.rs#L20)): TCP 2 h 4 min (RFC 5382), UDP 5 min (RFC 4787). An idle TCP connection stays cached and is not reported ended within its window.
  - Past the window it is still evicted and reported ended, but its next outbound packet is cached undecided and sent to the agent ([packet_callouts.rs:290-308](../driver/src/packet_callouts.rs#L290)), so the connection is decided again instead of cut off.
- **Regression tests:**
  - `test_lifecycle.py` `CleanEndedTests.test_idle_tcp_connection_is_not_evicted` (idle just under the TCP window: kept, next segment permitted; a UDP flow idle as long is evicted)
  - `test_stale.py` (kept within the windows; decided again past them, TCP and UDP)
- **Pinned:** `test_soak.py` `RegressionTests.test_outbound_packet_without_entry` (after a 2 h 4 min idle, an outbound packet with no entry is cached undecided with pid 0 and asked of the agent; an inbound one is permitted with nothing cached)

### ZF-06
**Fixed on `fix/idle-flow-eviction`.** **Endpoint closure ended an already ended connection again.**

- **Where:** [connection_cache.rs:150-160](../driver/src/connection_cache.rs#L150). `end_connection` calls `conn.end()` and the callback with no `has_ended()` check. `end_all_on_port` does check ([:177](../driver/src/connection_cache.rs#L177)).
- **What happens:** a port release followed by the endpoint closure (or a repeated closure) sends a second `connection_end` and moves the end time forward. Release-then-close does it for 24 of 24 connections; racing the two, 8 of 24.
- **Expected:** one end event per connection.
- **Fix:** `Connection::end` is a compare-exchange on the end time and returns whether this call ended the connection. `end_connection` and `end_all_on_port` report only then, so the first end time is kept and two signals racing on two CPUs report it once.
- **Regression tests:**
  - `test_lifecycle.py` `EndpointCloseTests.test_connection_end_is_sent_only_once`
  - `test_concurrency.py` `TeardownRaceTests.test_resource_release_and_endpoint_close_end_a_connection_once`

### ZF-07
**Fixed on `fix/idle-flow-eviction`.** **Stale eviction reported an ended connection ended again.**

- **Where:** [connection_cache.rs:245-251](../driver/src/connection_cache.rs#L245). The stale branch does not skip ended connections, and [device.rs:538-545](../driver/src/device.rs#L538) sends an end event for each one evicted.
- **What happens:** a connection idle past its stale window (UDP 5 min, TCP 2 h 4 min; on `main` 2 min for both) is closed (end event #1). The next CleanEndedConnections, within the minute the ended entry is kept, evicts it as stale and sends end event #2. 10 of 12 random soak seeds hit it on `main`; on this branch a random seed hits it only after a long clock jump (past the TCP window) or 5 min of UDP idle.
- **Fix:** the stale branch of `ports_clean_ended` skips ended connections; they are removed silently by the one-minute rule. The soak model's `stale_eviction_reports_ended_again` allowance is gone (`KNOWN_ISSUES` is empty).
- **Regression tests:**
  - `test_lifecycle.py` `CleanEndedTests.test_ended_idle_connection_is_not_reported_again`
  - `test_go_agent.py` `CleanEndedConnectionsTests.test_a_connection_is_reported_ended_once`
  - `test_soak.py` `RegressionTests.test_stale_eviction_reports_ended_again`

## Driver: packet handling

### ZF-08
**Fixed on `fix/idle-flow-eviction`.** **A held flow's later fragment in the same classify was lost.**

- **Where:** the same loop as [ZF-01](#zf-01): [packet_callouts.rs:162](../driver/src/packet_callouts.rs#L162), [:197-200](../driver/src/packet_callouts.rs#L197).
- **What happens:** one classify carries the first and a later fragment of an undecided flow, in either order. The first is copied and pended. The later one gets `action_permit`, but the ABSORB flag stays, so WFP swallows the whole list. The later fragment was never copied, so the datagram can never be reassembled.
- **Fix:** the same change as [ZF-01](#zf-01): the list is absorbed, and a packet let through after the held one (the later fragment) is copied and injected (`inject_copy`). It needs the [ZF-09](#zf-09) guard, or the copy of a TCP later fragment would get a "checksum" written into its payload.
- **Not covered, on purpose:** a packet let through *before* the first held one in the same classify is dropped with the list. That takes a later fragment ahead of its first fragment, or a verdict changing mid-list; neither is documented at the IP packet layers, and injecting them would need a second walk. Dropping fails closed.
- **Regression tests:** `test_packet_shapes.py` `NetBufferChainTests.test_fragments_of_a_held_flow_in_one_list`; pinned: `NetBufferChainTests.test_later_fragment_ahead_of_a_held_first_one_is_dropped`

### ZF-09
**Fixed on `fix/idle-flow-eviction`.** **The TCP checksum was recomputed over a lone first fragment.**

- **Where:** [packet_callouts.rs:338](../driver/src/packet_callouts.rs#L338) calls `recalc_header_checksums` (packet_util.rs) on the copy.
- **What happens:** an IPv4 TCP first fragment's checksum covers the whole segment. Recomputed over the fragment alone, the reassembled segment fails its checksum, and the receiver drops it after the agent accepted the flow. UDP is spared, because smoltcp rejects the UDP length.
- **Fix:** `recalc_header_checksums` ([packet_util.rs](../driver/src/packet_util.rs)) fills the IPv4 header checksum and then leaves the transport bytes of any fragment (MF set or offset not 0) alone. Inbound, a corrupt checksum on a non-fragment was still repaired: that was [ZF-22](#zf-22).
- **Regression test:** `test_packet_shapes.py` `FragmentTests.test_tcp_first_fragment_keeps_its_checksum`

### ZF-10
**Fixed on `fix/idle-flow-eviction`.** **The IPv6 Fragment header's reserved byte was read as its length.**

- **Where:** the extension-header walk in [packet_util.rs:444-470](../driver/src/packet_util.rs#L444), which takes every header's length from its second byte.
- **What happens:** the Fragment header is always 8 bytes, and its second byte is reserved and ignored on reception (RFC 8200 4.5). A non-zero value makes the walk read the ports from the payload. The outbound packet then matches no connection and is absorbed and dropped.
- **Fix:** the walk takes the Fragment header as 8 bytes (`IPV6_FRAGMENT_HEADER_LEN`). This also closed a fail-open variant: a reserved byte of 32 or more made the walk error, and the packet passed with no action.
- **Regression test:** `test_packet_shapes.py` `Ipv6ExtensionHeaderTests.test_fragment_header_reserved_byte_is_ignored`

## Driver: events and logging

### ZF-11
**Fixed on `fix/idle-flow-eviction`.** **An event split across two reads could get a torn payload.**

- **Where:**
  - [device.rs:217](../driver/src/device.rs#L217) `write_event` keeps the rest of an event that does not fit in `PendingEvent`.
  - On the next read, [event.rs:42-49](../driver/src/event.rs#L42) `Event::write` looks the payload up again in the packet cache.
  - [id_cache.rs:100-110](../driver/src/id_cache.rs#L100) `with_payload` gives an empty payload for a packet that is gone, which `info.rs` sends as zeros.
- **What happens:** if the packet expires or is resolved between the two reads, the agent gets a frame whose payload is real at the start and zeros after. It happened in 6 of 6 runs on `main`. On `fix/idle-flow-eviction` only a pended ALE packet expires (30 s); a packet-layer copy never does ([id_cache.rs](../driver/src/id_cache.rs) `pop_expired`), so for a copy only a verdict between the two reads can tear it.
- **Fix:** when an event does not fit in the read, [device.rs](../driver/src/device.rs) `write_event` copies its payload (`IdCache::copy_payload`), and `PendingEvent` keeps the copy with the event, so the rest is serialized from the same bytes. The copy is allocated fallibly before the packet cache's lock; with no memory it is empty, and the event is sent with a zero payload from start to end.
- **Regression test:** `test_concurrency.py` `ClockRaceTests.test_event_cut_by_a_read_keeps_a_consistent_payload`. It tears pended outbound UDP connects (ALE packets) by letting them expire.

### ZF-12
**Fixed on `fix/idle-flow-eviction`.** **Log lines added during a flush were lost and leaked.**

- **Where:**
  - [logger.rs:15-23](../driver/src/logger.rs#L15) `add_line` reserves a slot with `END_INDEX.fetch_add`, then allocates the line and stores it.
  - [logger.rs:25-44](../driver/src/logger.rs#L25) `flush` finds the reserved slot still empty and moves `START_INDEX` past it ([:42](../driver/src/logger.rs#L42)).
- **What happens:** 1–3 % of lines are never delivered. The line stored late stays in the ring until it wraps; at unload it is a leaked heap block. Memory safety is not affected.
- **Fix:** in [logger.rs](../driver/src/logger.rs), `flush` moves `START_INDEX` only up to the first slot it found still empty, so the next flush looks at that slot again and a line stored late is delivered then. Only one flush runs at a time (a concurrent one returns nothing, its lines go out with the running one): otherwise a slot another flush just emptied looks like one still being stored, and the start index sticks. `add_line` allocates the line before it reserves the slot.
- **Rejected:** scanning the whole ring on every flush. It is correct but slow when the agent flushes often while lines are being added (the leak test's agent answers every log line with GetLogs, and its queue stopped draining).
- **Regression tests:**
  - `test_concurrency.py` `PipeRaceTests.test_log_lines_survive_concurrent_flushes`
  - `test_leaks.py` `LogRingLeakTests.test_log_lines_logged_while_flushing_are_freed`

## Driver: failure paths (from fault injection)

### ZF-13
**Fixed on `fix/idle-flow-eviction`.** **A failed filter removal at shutdown left filters with no callout.**

- **Where:** [device.rs:545-561](../driver/src/device.rs#L545). `shutdown` unregisters the callouts even when `unregister_filters` failed. The filters are added without `FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED` ([wdk/src/filter_engine/ffi.rs:196](../wdk/src/filter_engine/ffi.rs#L196)).
- **What happens:** WFP treats a filter whose callout is gone as BLOCK, so all traffic on the 12 layers is blocked from Shutdown until unload. The session is dynamic, so the filters go away at unload. The second `shutdown()` from the unload does not retry the removal.
- **Expected:** no filter left pointing at an unregistered callout (keep the callouts while their filters remain, or retry).
- **Fix:** `shutdown` tries the filter removal on every call (a no-op once they are gone) and unregisters the callouts only after it succeeded. Until then the callouts stay: with the shutdown started they permit everything and pend nothing. The unload's `shutdown()` retries the removal. If that fails too, `FilterEngine::drop` still unregisters the callouts before closing the session (a short window, until the dynamic session's filters go).
- **Regression test:** `test_faults.py` `TeardownFaultTests.test_callouts_stay_registered_while_their_filters_do`

### ZF-14
**Fixed on `fix/idle-flow-eviction`.** **The packet cache preallocation at load could not fail cleanly.**

- **Where:** [id_cache.rs:44](../driver/src/id_cache.rs#L44): `VecDeque::with_capacity(MAX_PENDING_PACKETS)`, about 3.5 MB, allocated infallibly. Compare [connection_cache.rs:33](../driver/src/connection_cache.rs#L33), which checks for null.
- **What happens:** a refused allocation aborts the process in the sim; in the kernel it would be a bugcheck.
- **Fix:** `IdCache::new` returns a `Result` and reserves with `try_reserve_exact`; `Device::new` allocates it right after the event queue, before anything is registered, and returns the error so `DriverEntry` fails.
- **Regression test:** `test_faults.py` `LoadFaultTests.test_packet_cache_allocation_fails`

### ZF-15
**Fixed on `fix/idle-flow-eviction`.** **A failed outbound pend left an undecided cache entry.**

- **Where:** [ale_callouts.rs:267](../driver/src/ale_callouts.rs#L267) adds the connection before pending, and the error path (:272-278) leaves it. The retry then takes the "existed before the driver" branch (:201-208).
- **What happens:** the application's retry is permitted at ALE with an info-only event instead of being pended. The packet layer still holds the data packets.
- **Expected:** nothing cached, so the retry is pended (as the backlog path at :259-264 does on purpose).
- **Fix:** the outbound connection is cached only once the pend worked, right before its event is queued.
- **Note:** inbound has the same order and is unchanged: the retry is still captured there (by a filter reset instead of a pend).
- **Regression test:** `test_faults.py` `AlePendFaultTests.test_outbound_retry_after_a_failed_pend_is_pended_again`

### ZF-16
**Fixed on `fix/idle-flow-eviction`.** **A clone failure at ALE was silent.**

- **Where:** [ale_callouts.rs:543-553](../driver/src/ale_callouts.rs#L543): `Injector::from_ale_callout(...).ok()` discards the error.
- **What happens:** the connection is decided, but its first datagram or SYN payload is lost with nothing logged.
- **Fix:** logged as "failed to clone packet", the packet layer's wording.
- **Regression test:** `test_faults.py` `AleCaptureFaultTests.test_failed_clone_is_logged`

### ZF-17
**Fixed on `fix/idle-flow-eviction`.** **An inject failure at shutdown was not logged.**

- **Where:** [device.rs:591](../driver/src/device.rs#L591): `_ = self.inject_blocked_packet(packet)`. Every other release path logs.
- **Fix:** logged as "failed to inject packet on shutdown".
- **Regression test:** `test_faults.py` `TeardownFaultTests.test_shutdown_release_inject_failure_is_logged`

## Driver: behaviour that needs a decision

### ZF-18
**A late per-packet answer overwrites a newer rule update.**

- **Where:** [device.rs:324](../driver/src/device.rs#L324): the Verdict command calls `update_connection` for the whole connection, whatever changed since the packet was held.
- **What happens:** a packet is held under a temporary verdict, then an UpdateV4/V6 sets the connection to, say, PERMANENT_BLOCK. The late answer for the held packet overwrites the update.
- **Decide:** should a per-packet answer only release its packet once the connection has a newer verdict?
- **Pinned:** `test_soak.py` `RegressionTests.test_late_packet_verdict_overrides_update`
- **Related (`fix/idle-flow-eviction`):** the opposite case. A late answer for an outbound connect that already expired finds no packet ("Verdict invalid id") and is not cached, although the connection is still undecided, so the agent must decide it again on its next packet. Correct, but the decision is made twice. Pinned by `test_concurrency.py` `ClockRaceTests.test_late_verdicts_race_expiry` and `test_soak.py` `RegressionTests.test_unanswered_connect_goes_on`.

### ZF-19
**Fixed on `fix/idle-flow-eviction`.** **Releasing a listening port ended the connections it accepted.**

- **Where:** [connection_cache.rs:164](../driver/src/connection_cache.rs#L164) `end_all_on_port`, called on resource release.
- **What happens:** a server closes its listener on 443 (a graceful restart) while accepted clients are still connected. All of them are reported ended and forgotten a minute later. On `main` their outbound packets were then dropped; on `fix/idle-flow-eviction` the next one sends each to the agent again as a new outbound flow with no pid, although the agent decided it as an inbound connection of a known process.
- **Fix:** the release has no remote side, but the driver knows which connections were accepted: ALE recv-accept creates them inbound. `end_all_on_port` skips inbound TCP connections; their own endpoint closure ends them, or stale eviction (2 h 4 min) if it is missed. UDP is unchanged: the bound socket owns all its flows. A release still ends an accepted connection that was evicted and re-created at the packet layer (it is outbound then).
- **Regression test:** `test_lifecycle.py` `ResourceReleaseTests.test_closing_a_listener_does_not_end_accepted_connections`

### ZF-20
**Decided on `fix/idle-flow-eviction`.** **A port release reported the release's pid, not the connection's.**

- **Where:** [ale_callouts.rs:660](../driver/src/ale_callouts.rs#L660), [:679](../driver/src/ale_callouts.rs#L679) use `data.get_process_id()`. Stale eviction already reports the connection's own pid ([device.rs:521](../driver/src/device.rs#L521)).
- **Note:** partly a sim gap. `Sim.resource_release` cannot pass a pid and sends 0 ([ZF-34](#zf-34)). On Windows the two pids usually match.
- **Decision:** the end event carries the pid of the connection's start event, as stale eviction does. Known gap, a TODO in `ale_resource_monitor`: the release's pid can differ (a socket handle duplicated or inherited into another process), and a connection the packet layer re-created after an eviction has pid 0 although the release may carry the real one.
- **Regression test:** `test_lifecycle.py` `ResourceReleaseTests.test_release_reports_the_connections_process`

### ZF-21
**Fixed on `fix/idle-flow-eviction`.** **The first inbound packet of a connection was not counted.**

- **Where:** [packet_callouts.rs:279-289](../driver/src/packet_callouts.rs#L279). An inbound packet with no entry is passed on uncounted. ALE then pends it, and the reinjection happens at the transport layer, which the packet layer does not see.
- **What happens:** rx counters miss one packet (for QUIC, 1200+ bytes). Outbound, the first datagram is counted.
- **Fix:** ALE recv-accept counts the packet it carries on the connection it creates (pended and loopback alike), before the connection is published. The size is the IP and transport header sizes from the metadata plus the payload. It is counted even if the agent then blocks it, like any other blocked packet.
- **Regression test:** `test_lifecycle.py` `CounterLifeTests.test_first_inbound_packet_is_counted`

### ZF-22
**Fixed on `fix/idle-flow-eviction`.** **An inbound TCP segment with a bad checksum was "repaired".**

- **Where:** [packet_callouts.rs:338](../driver/src/packet_callouts.rs#L338) recalculates checksums on every held copy, inbound included.
- **What happens:** a segment corrupted in transit is injected with a valid checksum, so the application receives corrupted data as valid. The recalculation is needed outbound, to complete offload checksums.
- **Why not outbound only:** a received packet's checksum field can be invalid although the NIC verified its data and says so in the list's receive checksum flags (RSC merging segments, a Hyper-V switch between VMs on one host). The copy loses those flags, so dropping the recalculation inbound could stall such flows once the agent accepts them.
- **Fix:** inbound (not loopback), `clone_packet` rewrites only the checksums the NIC verified: `ChecksumRewrite::verified` reads the `*ChecksumSucceeded` bits of `NetBufferListInfo[TcpIpChecksumNetBufferListInfo]` (`NetBufferList::receive_checksum_flags`, [wdk net_buffer.rs](../wdk/src/filter_engine/net_buffer.rs); layout from km/ndis/nblchecksum.h). A checksum not verified is left as received, and the stack checks it after the copy is injected. Outbound and loopback rewrite every checksum, as before. The sim's `packet_list` takes the flags as `rx_checksum`.
- **To verify on a real system:** inter-VM TCP on Hyper-V and an RSC-capable NIC, with the agent deciding per packet. A miniport that delivers an invalid checksum without setting the Succeeded flag would now be dropped; tcpip would drop it without the driver too.
- **Not covered:** the inbound redirect (`redirect_inbound_packet`) still recomputes checksums after rewriting addresses, so it would repair a corrupted segment.
- **Regression tests:** `test_packet_shapes.py` `TcpShapeTests.test_inbound_corrupt_checksum_is_not_repaired`, `TcpShapeTests.test_inbound_verified_checksum_is_completed`

### ZF-23
**An agent verdict of 0 (UNDECIDED) is accepted.**

- **Where:** [device.rs:314](../driver/src/device.rs#L314): 0 is a valid `Verdict`.
- **What happens:** the pended connect is released, but the connection stays undecided. Its re-classified connect is permitted with an info-only event, and its packets then go to the agent one at a time.
- **Decide:** treat 0 as invalid (→ FAILED)?
- **Pinned:** `test_soak.py` `RegressionTests.test_agent_answers_undecided`

### ZF-24
**Later fragments are not counted.**

- **Where:** [packet_callouts.rs:197-200](../driver/src/packet_callouts.rs#L197) returns before `update_bandwidth_data` ([:221](../driver/src/packet_callouts.rs#L221)).
- **Pinned:** `test_packet_shapes.py` `FragmentTests.test_only_first_fragment_is_counted`

### ZF-25
**AH is not walked as an extension header.**

- **Where:** [packet_util.rs:447-451](../driver/src/packet_util.rs#L447).
- **What happens:** AH-wrapped TCP is keyed as protocol 51 and decided per packet, not matched to its TCP connection.
- **Pinned:** `test_packet_shapes.py` `Ipv6ExtensionHeaderTests.test_ah_wrapped_tcp_is_decided_per_packet`

## Driver: to investigate (no failing test)

### ZF-26
**A failed callout unregister at unload is ignored.**

- **Where:** [device.rs:559-561](../driver/src/device.rs#L559): the error from `unregister_callouts` is logged and the unload continues.
- **Risk:** on Windows, unloading while a callout is still registered lets WFP call into unloaded code. `FwpsCalloutUnregisterById0` returns `STATUS_DEVICE_BUSY` while a classify is pended. The sim shows the unload finishing with 12 callouts left (`test_faults.py` `TeardownFaultTests.test_unregister_callouts_always_busy`), but cannot show what Windows does next.
- **Investigate:** what the real `FilterEngine` drop does with a busy callout, and whether the unload must wait.

### ZF-27
**Smaller teardown and logging issues** (from the fault-injection run; no failing test):

- **Wrong log count.** When a ClearCache reset gives up, the log says "dropping 1 packet(s)" although the entry carries no packet ([device.rs:702](../driver/src/device.rs#L702) counts entries). Seen in `test_faults.py` `FilterResetFaultTests.test_clear_cache_reset_gives_up`.
- **Held connection after give-up.** After a reset gives up, the connection stays held by its filter while its packet is freed. Entries that join a batch late share the attempts it has left.
- **GetLogs after Shutdown.** Lines are flushed, then the push to the run-down queue fails, so they are lost.
- **PrintMemoryStats summary lost.** It writes one line per connection after the summary. With more than about 1000 connections the summary is overwritten in the 1024-line ring ([device.rs:481-513](../driver/src/device.rs#L481)).

## Go library and kext_tester

### ZF-28
**Fixed in `kext_interface` on `fix/idle-flow-eviction`.** **`KextFile.Close` and `Cancel` hung while a read was pending.**

- **Where:** [kext_file.go:135](../kext_interface/kext_file.go#L135). `runOverlapped` holds `f.mutex.RLock()` while it waits in `GetOverlappedResult`. `Cancel` ([:177](../kext_interface/kext_file.go#L177)) and `Close` ([:192](../kext_interface/kext_file.go#L192)) take `f.mutex.Lock()` before `CancelIoEx`.
- **What happens:** `Close` blocks until an event arrives, or forever. Every later `Write` blocks behind the waiting `Lock`. nexufend only gets through because it sends Shutdown first.
- **Fix:** `runOverlapped` holds the read lock only while it registers the operation; `inflight` keeps the handle open until `Close` has waited for it. A request issued after `Close` marked the file closed cancels itself. `kext_tester` lets a stdin `close` finish and log before it exits.
- **Still open (driver):** the device read cannot be cancelled. It waits inside the dispatch routine with no cancel routine (`entry::driver_read` TODO), so on Windows `Close` still waits for the next event or a Shutdown. The sim's pipe can be cancelled, so it does not show this.
- **Regression tests:** `test_go_agent.py` `LifecycleTests.test_agent_closing_its_handle_while_a_read_is_pending`; `kext_interface/kext_file_close_test.go` `TestCloseCancelsPendingRead`, `TestCancelAbortsPendingRead`

### ZF-29
**Fixed in `kext_interface` on `feature/interface-id`.** **`RecvInfo` read a frame with one `Read`, not `io.ReadFull`.**

- **What happened:** a reader that returns less than asked failed with "not enough data read". `KextFile.Read` and the Unix framed connection fill the buffer, so the shipped transports were not affected.
- **Fix:** `RecvInfo` reads the frame's header and its data with `io.ReadFull`.
- **Regression test:** `kext_interface/recv_info_edge_test.go` `TestRecvInfoShortReads`

### ZF-30
**Fixed in `kext_interface` on `feature/interface-id`.** **A zero-length frame at the end of the data read as end of stream.**

- **What happened:** `reader.Read` on an empty slice returns `io.EOF` from a `bytes.Reader` at its end.
- **Fix:** `io.ReadFull` does not read at all for an empty slice.
- **Regression test:** `kext_interface/recv_info_edge_test.go` `TestRecvInfoZeroLengthFrameAtEndOfData`

### ZF-31
**`RecvInfo` trusts the frame's size field and the info type** (code reading only):

- **Allocation size from the stream.** A corrupt frame size allocates up to 4 GiB ([info.go:244](../kext_interface/info.go#L244)). A corrupt payload size does not: the payload is a part of the frame's data, and a size past its end is an error.
- **Unknown info type.** `ErrorUnknownInfoType` ([info.go:267](../kext_interface/info.go#L267)) is returned to the caller. Check whether nexufend's event loop stops on it.
- **`Compare` ignores the payload.**

### ZF-32
**Fixed on `fix/idle-flow-eviction`.** **`kext_tester` answered info-only events.**

- **Where:** [kext_tester/sim.go:71](../kext_tester/sim.go#L71) `handleInfo` answers every ConnectionV4/V6, including id 2^64-1, which the driver logs as "Verdict invalid id". nexufend skips them.
- **Fix:** `handleInfo` logs an info-only event (`IsInfoOnly`) and does not answer it.
- **Regression test:** `test_go_agent.py` `DefaultPolicyTests.test_default_policy_does_not_answer_info_only_events`

### ZF-33
**Fixed on `fix/idle-flow-eviction`.** **`kext_tester` panicked on connection updates.**

- **Where:** [kext_tester/sim.go:96-97](../kext_tester/sim.go#L96). No case for ConnectionUpdateV4/V6 or ConnectionUpdateEnd; the default branch panics.
- **Fix:** `handleInfo` logs the three update events. The default branch still panics, for an event type added later.
- **Regression test:** `test_go_agent.py` `DefaultPolicyTests.test_default_policy_survives_connection_updates`

## Sim, tests and docs

### ZF-34
**Gaps in the sim and the test infrastructure.**

- **Teardown flake.** `PipeAgent` sometimes re-raises `OSError: [Errno 22]` from writing a verdict to a pipe that has already closed ([agents.py:81](../mock/sim/python/zfsim/agents.py#L81)). Seen in `test_agent.AgentTests.test_ipv6_flow`.
- **No handle events.** The mock never sends `IRP_MJ_CREATE`/`CLEANUP`/`CLOSE`, so the driver's handle-close path is untested.
- **No release pid.** `Sim.resource_release` cannot pass a pid; the harness sends 0 (see [ZF-20](#zf-20)).
- **Missing NBL fields.** The mock has no NB `DataLength` and no LSO info, so the LSO TODO in `clone_packet` cannot be reached. Of the checksum-offload info it has only the receive flags (`Sim.packet_list(rx_checksum=)`); `Sim.packet` sends none.
- **Globals outlive an unload.** The driver's statics (the log ring) survive a `Sim` close in the same process, so a leak from one load can be freed during a later one. The leak report only counts increases (see the README).
- **No real WFP transaction conflicts.** The mock only produces `STATUS_FWP_TXN_IN_PROGRESS` when a test arms the fault.
- **`Sim.verdict_for` refreshes the entry.** It reads through `ConnectionCache::get_verdict`, which updates the last-accessed time, so calling it on an idle flow keeps that flow from being evicted. Stale tests must not call it before the eviction they check.
- **No re-classify after an ALE reinjection.** The mock does not run the classify again for a reinjected ALE operation, so the info-only event an expired outbound connect gets on Windows ([ale_callouts.rs:203](../driver/src/ale_callouts.rs#L203)) cannot be checked.
- **No driver unit tests.** `just test-driver` runs 0 tests.

### ZF-35
**Documentation that does not match the code.**

- **`CLAUDE.md`:**
  - **Fixed on `fix/idle-flow-eviction`:** it describes stale eviction as "UDP 5 min, TCP 2 h 4 min"; `main` used one 2-minute window. The driver now uses those windows ([connection_cache.rs:20-36](../driver/src/connection_cache.rs#L20)).
  - It says inbound TCP/UDP is decided at the IP packet layer. In fact an unknown inbound packet is permitted on to ALE, which pends it.
- **`_native.pyi`:** the `Injected.transport` docstring says inbound transport injects carry no IP header. In the mock, a released inbound accept's data includes the full IP packet.
- **`zfsim/__init__.py`:** line 6 has `"\p"` in a non-raw docstring, which gives a `SyntaxWarning` on Python 3.14.

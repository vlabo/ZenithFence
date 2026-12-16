# There and back again, a packets tale.

An explanation on the complete path of the packet from entering to the exit of the kernel extension.

## Entry

The packet entry point depends on the packet and the internal windows filter state:

- First packet of outbound connection -> AleAuthConnect Layer
- First packet of inbound connection -> InboundIppacket Layer

## ALE layer

Each defined ALE layer has a filter linked to it. This filter has a state.
When a decision is made to block or permit a connection it will be saved to the filter state.
The only way to update the decision in a filter is to clear the whole state and apply the decision for the next packet of each connection.

### First packet

For outgoing connections this logic fallows:
  - Packet enters in one of the ALE layer
  - Packet is TCP or UDP
    1. Save and absorb packet.
    2. Send an event to User space.
    3. Create a cache entry.
  - If Packet is not TCP/UDP forward to packet layer

For incoming connection this logic fallow:
  - Packet enter in one of the Packet layer, if packet is TCP or UDP and has no cache entry it will be forwarded to ALE layer. From there:
    1. Save packet and absorb.
    2. Send an event to User space.
    3. Create a cache entry.
    4. Wait for User space decision.
  - If Packet is not TCP/UDP. It will be handled only by the packet layer.


If more packets arrive before User space returns a decision, packet will be absorbed and another event will be sent.
For Outgoing connection this will happen in ALE layer.
For Incoming connection this will happen in Packet layer.

### Userspace returns a verdict for the connection

Connection cache will be updated and the packet will be injected.
The next steps depend of the direction of the packet and the verdict

* Permanent Verdict / Outgoing connection
  - Allow / Block / Drop directly in the ALE layer. For Block and Drop packet layer will not see the rest of the packet in the connection.
* Temporary Verdict / Outgoing connection
  - Always Allow - this connections are solely handled by the packet layer. (This is true only for outgoing connections)

* Permanent or Temporary Verdict / Incoming connection
  - Allow / Block / Drop directly in the ALE layer. They always go through the packet layer first no need to do anything special

Outgoing and incoming connections are handled by separate functions: `ale_layer_auth_outbound()` and `ale_layer_auth_inbound()`. The direction changes the layer ordering (outbound: ALE first, then packet layer; inbound: packet layer first, then ALE), so the same verdict can require a different action in each.

Fallowing specifics apply to the ALE layer:
1. Connections with flag `reauthorize == false` are special. When the flag is `false` that means that a applications is calling a function `connect()` or `accept()` for a connection. This is a special case because we control the result of the function, telling the application that it's allowed or not allowed to continue with the connection. Since we are making request to User sace we need to take longer time. This is done with pending the packet. This allows the kernel extension to pause the event and continue when it has the verdict. See `ale_callouts.rs -> save_packet_outbound()` and `save_packet_inbound()`.
2. Outgoing connections with flag `reauthorize == true` are never pended. During reauthorization there is no completion handle, so the connection cannot be paused; the only fallback is to reset all filters once the verdict arrives. For these the ALE layer only records the process id, sends an info-only event to User space (with a missing packet id, like inbound loopback) and permits. The real packet is then handled by the packet layer, which sends it to User space and reinjects it after the verdict.
3. Incoming connections with flag `reauthorize == true` cannot use the same trick: the packet layer runs before the ALE layer for inbound traffic, so permitting here would let the packet through un-inspected. They are absorbed and deferred through the filter reset (`pend_filter_rest()`).
   A filter reset opens a WFP write transaction, and only one transaction can be open on the filter engine session at a time, so concurrent verdicts used to race each other into `STATUS_FWP_TXN_IN_PROGRESS` and lose the packet. The verdict path now goes through a single queue instead (`filter_reset_queue.rs`, driven by `device.rs -> reset_filters_and_inject()`), which is the only place the filters are reset while the driver runs:
   - The connection is always queued first, never reset for on the spot.
   - The thread that finds the queue unclaimed takes the claim and works the queue until it is empty, so its own packet is injected before the verdict command returns.
   - Any other thread only queues its connection and returns. The claim holder's next reset releases it too, because it was deferred before that reset — which is all a reset needs to release a connection.

   Since only the claim holder ever resets, two resets can never run at once and the collision no longer happens on the verdict path. A reset that still loses the race — against the initial commit registering the filters, or the teardown removing them — is retried every 10 ms, up to 100 times, and one reset releases every connection queued before it, so everything that piled up goes out together. The queue is never left non-empty without a claim holder: the entry is pushed before the claim is looked at, and the claim is only given back while the queue is empty, both under the same lock. The `ClearCache` command uses the same queue, since it is the same reset.
4. Inbound loopback connections cannot be pended at all. They get an `Accept` verdict in the cache and an info-only event is sent to User space.
5. If packet payload is present it is from the transport layer.


## Packet layer

The logic for the packet is split in two:

### TCP or UDP protocols

For packets that miss a cache entry:
- Incoming packet: it will forward it to the ALE layer.
- Outgoing packet: the flow is one the cache no longer holds, usually one evicted as stale while its socket is still open (see Connection Cache). Windows does not run an established flow through the ALE layer again, so the packet layer creates an undecided cache entry (without a process id, which user space resolves from the tuple) and handles the packet as a temporary verdict: it is sent to User space, which decides the flow again. Leftover packets of a closed connection whose entry is gone take the same path.

For packets with a cache entry:
- Permanent Verdict: apply the verdict.
- Redirect Verdict: copy the packet, modify and inject. Drop the original packet.
- Temporary verdict: send request to User space.

After user space returns the verdict for the packet. If its allowed it will be modified (if needed) and injected everything else will be dropped.
The packet layer will permit all injected packets.

### Not TCP or UDP protocols -> ICMP, IGMP ...

Does packets are treated as with temporary verdict. There will be no cache entry for them.
Every packet will be send to User space for a decision and re-injected if allowed.

## Connection Cache

It holds information for all TCP and UDP connections. Local and destination ip addresses and ports, verdict, protocol, process id
It also holds last active time and end time.

Cache entry is removed automatically 1 minute after an end state has been set, or when it is stale: no traffic for 5 minutes for UDP, or for 2 hours 4 minutes for TCP. A stale entry is reported to User space as ended.

End stat is set by Endpoint layers or Resource release layers, when the socket closes; for UDP the resource release ends every flow on the socket's port. The stale windows are only a fallback, set to the RFC minimums for a stateful middlebox: RFC 5382 REQ-5 for TCP (Windows' default 2 hour keepalive time plus 4 minutes) and the RFC 4787 REQ-5c recommendation for UDP. For UDP the window is also the only end of a flow an unconnected socket (one that serves many remotes) stops using while it stays open. If an evicted flow sends again, the packet layer has User space decide it anew.
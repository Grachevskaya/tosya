# Design

## Layout

One file per mechanism, so that what can be swapped is a swap of a file and not of an `if`:

```
inline_hooks.c    find_user / cap_task_fix_setuid hooks, one-instruction entry publication,
                  policy/identity handling, and permanent module references
table_hooks.c     the two mechanisms that rewrite sys_call_table entries, one for the uid
                  queries and one for the id setters, plus that table plumbing itself
inode_hook.c      the apk side: registered application APKs have ->open replaced
dir_hook.c        protected data directories: a per-inode i_op copy whose ->lookup hides a name
lsm.c             the task_fix_setuid LSM fallback, before the credential commit
inline_entry.c    a short original-call trampoline, returning to the native function body
inline_alloc.c    private near-island pages, runtime allocation and RW/NX to RO/X sealing
inline.c          the relocator and branch encoder
tiers.c           the walk: try a family's mechanisms in order, remember what won
tag.c status.c    the identity record, and what the module reports about itself
policy.c          the rules, and the query the hooks ask
hooks.c           the two families and their order
```

## Mechanisms and their order

There are two questions, and more than one mechanism can answer each of them. Which one works
depends on the kernel it was not built for, so each mechanism is a struct with the order it wants to
be tried in, one definition in its own file, and one line in the table in `tiers.c`. The runner walks
a family in that order until one installs; a mechanism that fails says so and the next one is tried.

| family | order | mechanism | answers from |
| --- | --- | --- | --- |
| uid queries | 10 | `inline find_user` | an entry hook plus the original `find_user` body |
| uid queries | 20 | `syscall tables` | the four entries in `sys_call_table` (and their 32-bit numbers) |
| setuid | 10 | `inline cap_task_fix_setuid` | an entry hook plus the original capability callback |
| setuid | 20 | `lsm task_fix_setuid` | the LSM hook itself, taken by replacing its pointer or static call |
| setuid | 30 | `syscall setters` | the six setters in both syscall tables |

The order is data: moving a mechanism is one number. A mechanism can also be forced, which is how
the table above is checked on a device -- a forced run tries only what it names, so that a failure
is reported rather than quietly replaced:

```
/data/adb/ksud insmod /data/local/tmp/tosya.ko 'uid_tier=inline setuid_tier=inline'
```

With both inline tiers selected successfully, neither family changes syscall table entries. Auto
selection still permits the fallbacks above; forcing both tiers prevents that fallback, but a loaded
module alone does not prove either tier installed. Check the reported mechanisms and errors.

The inline implementation copies one or two entry instructions from the running function into a
short trampoline, then branches back to the native body. Including its synthetic `BTI c`, the
trampoline occupies at most 16 bytes. Internal branches, alternatives and exception-table addresses
in the remainder keep their original locations; whole-function relocation is not used.

The live patch is one aligned four-byte `B`. A leading `BTI c/jc` or `PACIASP/PACIBSP` remains in
place, with the following instruction patched instead. When entry PAC has already signed LR, the
matching assembly stub authenticates it at the original SP before entering C. The original-call
trampoline replays the displaced prefix with its own call's LR, then resumes the native body.
The direct path's trampolines and stubs live in executable, non-writable module text.

If either direct branch exceeds A64's approximately ±128 MiB range, a private page near the
kernel target holds an entry veneer and the original-prefix trampoline. A single `B` reaches the
island; its LDR/BR veneer enters the module stub. The module's original-call alias uses another
LDR/BR to reach the island trampoline, whose final B resumes the native body. Both veneers use
ABI scratch x16 and preserve LR, SP, NZCV and arguments. The island is filled RW/NX and sealed
RO/X before publication; an unpublished page can be freed, but a published page stays pinned.
The entire kernel image is excluded from allocation. Missing nearby space or required permission,
cache or allocation helpers causes refusal.

Missing symbols or patch helpers, unrecognized entry instructions, unsafe branches/address-taking
into the displaced prefix, and unresolvable indirect control flow cause refusal. The scanner requires a complete
symbol-bounded snapshot of at most 1024 bytes and assumes normal compiler function-entry calls;
it cannot discover arbitrary external jumps into a function's interior. This adapts to runtime code
without a firmware profile, but it is not a universal KMI contract. The internal symbols and accepted
instruction shapes can differ between vendor kernels.

When neither family installs, initialization skips task identity priming. Module load success
still means its status endpoint is available, not that a hook necessarily installed.

The registry remains an explicit table: module linker sections cannot rely on Kbuild with LTO
providing `__start_`/`__stop_` symbols.

## Queries

The USER lookups answer as if the uid did not exist:

```
getpriority(PRIO_USER, uid)       -> -ESRCH
ioprio_get(IOPRIO_WHO_USER, uid)  -> -ESRCH
setpriority / ioprio_set         -> -ESRCH when the request reaches USER lookup
```

The USER branches of `getpriority`, `setpriority`, `ioprio_get`, and `ioprio_set` use `find_user()`
to look up an existing `user_struct`. The inline hook first calls `policy_query`, then selects either
the requested UID or its policy replacement and calls the native lookup through the trampoline.
Hidden targets normally take a native miss without first acquiring the hidden user's reference.
An absent UID also reaches `policy_query`, closing a pending identity window on this path.

Replacement UIDs are computed at policy-apply time, one per target, from an unassigned range and
*into the target's own hash bucket*: for the additive hash every supported kernel uses, the bucket
inverts in closed form -- a uid's low bits are free, which makes the value four instructions -- so a
hidden lookup walks exactly the chain the target's own lookup would, with no search and no probe. A
kernel whose hash is a different form is recognised and warned about rather than modelled, and its
targets are still hidden from the same window, because hiding wins over sharing a bucket. If a replacement becomes live later, the hook releases
that unrelated result and returns `NULL`; it never returns the replacement user's object. This guard
adds work on a collision. Hash detection, bucket contents, cache state, and contention still affect
latency, so neither equal cost nor timing indistinguishability is guaranteed.

### What that measures

On a device (`uidbench`, paired sampling, 35280 samples per class) the hidden-against-absent
difference lands at +0.3 to +4.0 ns across runs, while two uids that do not exist differ from each
other by 8 to 25 ns, so the ratio the tool prints stays between 0.04 and 0.28 -- below one, which is
its criterion for the hook hiding inside the natural uid-to-uid spread. The control class (the same
hidden uid measured twice) is the same size as the signal, so the part attributable to hiding is
inside the harness's own noise. Absolute values drift by tens of percent between runs -- the same
class has read 187, 210 and 287 ns on one device -- which is why only the paired numbers are
compared.

Without a device the work is counted instead (callgrind): a hidden lookup and an *unhidden* lookup in
the same bucket execute the same instruction sequence with identical counts -- instructions, data
reads and writes, L1 misses, branch outcomes. Against a uid whose bucket is empty the residue is one
walk of one entry: six instructions, one extra read, no extra cache line, no extra mispredict.

Three points separate the hook from the lookup it wraps, and they need the same device state to be
comparable: boot without the module, boot with `uid_tier=tables`, and boot normally. The second and
third differ by the inline layer alone -- both call the kernel's own `find_user()` -- and the third
against the first is what the wrapping costs in total.

PROCESS/PGRP paths avoid the new hook. Self/zero targets and some invalid ioprio requests can also
bypass `find_user`, so pending-window closure is not identical to observing every syscall invocation.
Other kernel callers of `find_user` do enter the policy hook; this implementation has no caller
whitelist. There is no permanent kprobe or syscall tracepoint on these paths. Symbol resolution uses
temporary initialization probes, which are immediately unregistered.

The table fallback instead substitutes the UID argument in its wrapper before calling the original
syscall. Both mechanisms use the birth tag for caller identity. The inline mechanism receives an
ordinary `kuid_t` argument and leaves the syscall's `pt_regs` untouched.

A slot is patched only when the value in it is one this module resolved: the entry's own symbol, the
64-bit implementation, the compat wrapper under either of its names, in both the plain and the
jump-table spelling. The number a syscall has is a hint for the first comparison, never the thing
that decides -- a wrong number would otherwise be a hook on someone else's syscall, which is what a
32-bit getpriority used to be before this was a comparison.

## Hiding a package's data directories

A hidden package's name is a directory under the trees that name it: `/data/user/<u>/<pkg>`,
`/data/data/<pkg>` (the same inode as `/data/user/0/<pkg>`), and `/data/user_de/<u>/<pkg>`. The
parent inodes are resolved at load, on `KAUX_CMD_REFRESH`, and at the end of every names stream -- a
module loaded before `/data` was complete registered only what existed then, which is why the refresh
sits in the set's path. Each parent gets a private copy of its `inode_operations` with only
`->lookup` replaced; the shared const table is never written, and an inode that is not a protected
parent keeps the table it had.

The question the walk asks is about one dentry name, and the answer depends on who is asking, while
the dcache is shared. So the answer is decided before the dcache is consulted: one inline hook on
`lookup_fast(struct nameidata *)` reads the caller's app id from the birth tag, probes the published
set a fixed number of pair slots -- the same run for every name, the caller's own slots and the
wildcard's -- and then, with conditional selects and no branch on the answer, puts the entry's stored
mask bytes and the hash the set published in place of the asked name, or leaves both alone. Nothing is
allocated, no lock is taken, and the mask is not built in the walk: it is generated once when the set is
published, keeps the length of the name it stands for, and is kept beside the name in the arena.

A name hidden from somebody is then looked up, cached, and answered as a name nobody has: the
filesystem is asked about the mask, finds nothing, and leaves the negative entry it leaves for any absent
name, so the second walk is answered from the cache. That is the point of the mask: the hidden name and
the absent name take the same path through the kernel and cost the caller the same. When the entry a
lookup is about is already a stored mask, the replaced `->lookup` hashes it and returns without asking
the filesystem at all; that branch exists for a walk that reached the slow path before the fast one could
answer.

Names are sent by `KAUX_KIND_NAMES`: a complete set of `ADD` records keyed by the caller's app uid,
replaced whole at END. The published set is never written after it is handed over; a replacement is built
on the side and published with one store, and the set it replaces is kept, not freed, because a walk that
is past the fast hook can still hold a pointer into its mask bytes. The read side of `g_dir_sem` spans
one lookup and the write side spans a set change, so a lookup never sees a set that is half applied.

Two limits are worth stating. `inode_operations` has no owner the VFS could take a reference on, so the
first protected parent pins the module and an armed module does not unload (it is already removed from the
module list). And a walk that had already read the old `->lookup` at the moment a parent was being
registered can still cache one entry after the registration's invalidation pass; the name is dropped again
at the next set change, and a user's directories are normally created and cached before the stream that
protects them arrives.

## Naming an isolated child

An isolated process gets its uid at birth and nothing else says which app it came from:

1. **Birth.** The preferred hook wraps `cap_task_fix_setuid`, which receives both old and proposed
   credentials, including calls originating from 32-bit userspace. After the original callback
   succeeds, the hook records eligible identity transitions. This is before `commit_creds`; another
   LSM can still reject the change later. When the framework gives an app uid to a
   fresh process, or `app_zygote` gives an isolated uid to one, the app id goes into bits 40..53 of
   `thread_info.flags` (zero = untagged) and an isolated child also gets a pending bit above that
   field. A task that is named already is left alone: its name came from the one transition that
   gave it its identity.
2. **Fallbacks.** If inline installation is refused in auto mode, the LSM pointer/static-call tier
   is tried, then wrappers around the id setters. The LSM fallback also sees proposed credentials
   before the commit; setter wrappers sample the two ends of the syscall. Status identifies which
   mechanism installed. Neither callback-based tier is a post-commit notification.
3. **The first file of its code it opens.** The pending bit says a child is waiting. Registered
   application APKs have their `->open` replaced with a copy of the inode's
   `file_operations` that differs in that one member, and the record behind the copy is the app id:
   the first open of that file names the whole thread group, with no lookup and no walk. The inode is
   held while its fields are read and only for that -- a path resolves to a dentry, not to a committed
   inode, and the package manager frees the one it is replacing while the helper is still sending the
   new one. Nothing is stored about the inode: a record keeps the numbers it was made for and the
   table to put back, is never handed to another file, and carries this module as the owner of its
   table -- so an open file keeps the module loaded and the table cannot be given back while one is
   still using it. At unload each file is found again from the path it was registered with. The app
   id is taken from inside the uid (`uid % 100000`), because a user id is the high part of it: read
   as a whole number, an app of a secondary user looks like an isolated uid and would never be named.
4. **Before the module loads.** `tosya_tag_prime()` derives the same tag for every running task
   from its uid. A successful inline installation stays loaded until reboot.

## Policy and APK synchronization

The kernel half takes two blobs over its netlink family and nothing else: the (caller, target) policy,
and the APK paths whose inodes are named after the package a process was born from. Whoever produces
them is the userspace half, and this repository does not ship one: the two blobs and the shapes in
`kaux.h` are the whole contract, and a device that never pushes them is a device that hides nothing.

A readable, empty policy clears it; a policy that does not fit, or a caller that is not an app uid, is
refused and the previous one stays in force. APK messages are deltas with an add/confirm/drop ledger, so
a lost reply cannot leave a shadow nobody retires; an add batch is confirmed only when the status reports
 the expected count and zero failures, and uncertain additions are retried one by one.

## Patch writes

`patch.c` uses the running kernel's `aarch64_insn_patch_text_nosync` helper for native fixmap geometry,
locking and instruction-cache maintenance. Trampolines are populated and checked before publication;
a failure leaves only unreachable scratch code. This path does not walk `init_mm` using the
module's structure layout.

Entry publication uses `tosya_patch_insn`: validate the aligned kernel-text address, stop all
online CPUs, compare the expected instruction, and write exactly one replacement word through the
native helper. Cache maintenance finishes while CPUs remain stopped, and every participating CPU
executes ISB before resuming. In the checked ARM64 ACK implementations the helper's four-byte
nofault write is one aligned `STR W`; an error leaves that instruction unchanged. A missing helper
or mismatched instruction refuses publication without attempting a multibyte entry patch.

The module takes a reference before publishing either entry and retains it permanently on success.
Normal unload is therefore unavailable until reboot. Restoring the entry alone would not drain
threads preempted inside a setuid hook or trampoline. Tier teardown keeps its registry while any
inline hook is active, and module initialization must not return an error after publication.

The legacy alias writer remains for LSM/syscall data-slot fallbacks. It checks the kernel/module
range, calibrates its page-table walk only when that path is first needed, and finishes cache
maintenance inside the stopped phase. Its bulk-write error can still mean a changed prefix; it is
not the single-instruction transaction API and must not be used for inline entry publication.

## Diagnostics

Diagnostics sit behind a static key (jump label): with the key off the branch is a NOP.

```
/data/adb/ksud insmod /data/local/tmp/tosya.ko debug=1
```

What the module is doing is also readable where a user looks: `KAUX_CMD_STATUS` answers with the
entry counts for both tables, how many apk inodes are held and how many of an apply failed, which
mechanism is in place for each of the two questions by name (`uid_tier`, `setuid_tier` -- "inline
find_user", "syscall tables", "inline cap_task_fix_setuid", "lsm: cap_task_fix_setuid", "syscall
setters", empty when nothing installed there), the geometry this module was built for, and the last
failure. One name per family, written by the runner from the registry, is what makes that line
answerable: the two used to report through different schemes, and the inline path filled the LSM
field with the bare function name, so "inline cap_task_fix_setuid" and the LSM hook behind it read
the same. The userspace half reads it and can write the one-line summary into the module description,
which is where KernelSU and Magisk show a module's state, and compares the module's geometry against
the running kernel's config (`/proc/config.gz`).

## Invariants

- Hidden targets normally redirect to a native lookup miss. A live replacement is released and
  rejected rather than being returned as the target's user object.
- Replacement selection aims for the target's bucket using the detected UID hash. The inherited
  detector has a default formula when detection fails; this is not proof of bucket equivalence on
  every vendor kernel.
- The policy table fixes its target-probe count when a layout is built. Its UID-hash layout uses
  the detected bucket to select a line and slot; caller masks are interned rather than repeated for
  each target. Replacement selection uses `csel`, reducing branches on the hiding decision.
  Caller lookup, identity handling, and the native UID lookup still have their own control flow.
  `scripts/lookup_model.py` models policy table accesses, not total kernel execution time.
- Replacements come from 40001..44096 (outside all Android app/sandbox/PCC/isolated UID ranges)
  and are selected arithmetically for the detected UID hash. The inline path retains its
  live-replacement collision guard in case a UID in that window becomes live.
- The inline entry accepts a normal function argument and does not rewrite syscall `pt_regs`.
- The kernel only compares numbers; whatever needs a path, a package name or JSON happens in
  the userspace half, and what arrives is checked for shape and size.
- A rejected update changes nothing: a policy that does not fit, a caller that is not an app uid, a
  group larger than the tables -- each is logged and the previous policy stays in force, because
  half a policy is the state that leaks.

## Trust

- The netlink family is `GENL_ADMIN_PERM`: only root can push a policy, both blobs are
  length-checked before they are parsed, and nothing is copied back out except the status.
- Nothing the kernel reads comes from a place an app can write: both blobs arrive over a family that
  requires CAP_NET_ADMIN, and the kernel keeps no path or package name of its own.
- The tag still uses bits 40..53 of `thread_info.flags` and pending bit 55. Removing syscall hooks
  does not remove this shared-field dependency or reserve these bits against other kernel modules.
- The hooked syscalls take at most three arguments, which is what the register object they receive
  covers.
- Normal runs print no addresses; the two init lines that do are behind the debug key.
- Timing indistinguishability is not guaranteed; measure with `uidbench` on the running kernel.

## Protocol

Little endian, defined once in `include/kaux.h`, which the module and the userspace helpers share.
The family is named after the module, `tosya`, because generic netlink families share one namespace:
a generic name could be taken by another module, and clients resolve the family by name. The family
version is 8 and the kernel rejects any request that does not carry it with `-EPROTONOSUPPORT`.
`struct kaux_status` carries magic, size (164 bytes) and version so a reader built for another layout
refuses it rather than misreading fields.

```
KAUX_CMD_PING     (1)  no payload, ACK only
KAUX_CMD_BEGIN    (2)  blob: struct kaux_begin { u32 kind } (POLICY=0, APKS=1, TOKEN=4, NAMES=5)
KAUX_CMD_BATCH    (3)  blob: struct kaux_batch { u32 count } followed by count self-delimited records
KAUX_CMD_END      (4)  optional blob: struct kaux_end { u32 flags } (KAUX_END_F_DEFER_DIR=0x1)
KAUX_CMD_STATUS   (5)  reply: KAUX_ATTR_STATUS = struct kaux_status (164 bytes)
KAUX_CMD_REFRESH  (6)  no payload: re-scan protected parent directories and index newly added guards
```

Family `tosya`, all commands `GENL_ADMIN_PERM`; a batch payload over 32 KiB is rejected before
parsing. `POLICY` and `NAMES` streams are staged and atomically swapped on `END` (with
`KAUX_END_F_DEFER_DIR` letting a `POLICY` stream skip an intermediate directory index rebuild when a
`NAMES` stream immediately follows). `APKS` records apply incrementally per batch and rebuild the
cuckoo index at `END`.

| limit | value |
|---|---|
| `(caller, target)` pairs (`POLICY_MAX_PAIRS`) | 65536 |
| callers (`POLICY_MAX_CALLERS`) | 4096 |
| apk/lib records (`TOSYA_APK_MAX`) | 65536 |
| protected parent dirs (`TOSYA_DIR_MAX`) | 1024 |
| hidden names per set (`TOSYA_HIDDEN_MAX`) | 8192 |
| netlink batch payload (`KAUX_BATCH_BYTES`) | 32 KiB |

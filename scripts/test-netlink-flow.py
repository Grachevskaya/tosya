#!/usr/bin/env python3
"""Compile the production BEGIN/BATCH/END handlers against a deterministic kernel shim."""
from pathlib import Path
import subprocess
import os
root = Path(__file__).resolve().parents[1]
source = (root / 'src/netlink.c').read_text()
start = source.index('static int kaux_begin(')
end = source.index('static int kaux_ping(')
handlers = source[start:end]
assert all(('static int ' + name + '(') in handlers for name in ['kaux_begin', 'kaux_batch', 'kaux_end', 'kaux_batch_apks', 'kaux_batch_policy'])
out = root / '.scratch/tests/netlink'
out.mkdir(parents=True, exist_ok=True)
shim = r'''
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>
#include "kaux.h"
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
struct sk_buff { int unused; };
struct nlattr { const u32 *data; u32 len; };
struct genl_info { u32 snd_portid; const u32 *data; u32 len; struct nlattr attr_storage; struct nlattr *attrs[KAUX_ATTR_MAX + 1]; };
static const void *nla_data(const struct nlattr *a) { return a->data; }
static u32 nla_len(const struct nlattr *a) { return a->len; }
#define HZ 100
#define GFP_KERNEL 0
#define KAUX_POLICY_BYTES (4u * 1024u * 1024u)
#define pr_info(...) ((void)0)
#define pr_warn(...) ((void)0)
#define kvcalloc(n,s,f) calloc(n,s)
#define kvfree(p) free(p)
#define READ_ONCE(x) (x)
#define time_before(a,b) ((long)((a)-(b)) < 0)
static unsigned long jiffies;
static int g_stream_lock, g_apply_lock;
static void mutex_lock(int *m) { assert(!*m); *m=1; }
static void mutex_unlock(int *m) { assert(*m); *m=0; }
static bool g_open, g_token_changed;
static u32 g_owner, g_kind, g_offered, g_failed, g_policy_words, g_policy_cap, g_last_offered;
static unsigned long g_deadline;
static u32 *g_policy, g_token[4];
static u32 policy_n, status_calls, last_failed, policy_updates, names_updates;
static int policy_rc;
static u32 seen_dev; static u64 seen_ino;
static int kaux_version(struct genl_info *i) { return 0; }
static int kaux_blob(struct genl_info *i, const u32 **p, u32 *len) { *p=i->data; *len=i->len; return (*len<4 || *len%4) ? -EINVAL : 0; }
static int policy_apply(const u32 *p,u32 n) { (void)p; if (policy_rc) return policy_rc; policy_n=n; return 0; }
static int g_apk_stream_locked;
static void tosya_apk_stream_lock(void) { assert(!g_apk_stream_locked); g_apk_stream_locked = 1; }
static void tosya_apk_stream_unlock(void) { assert(g_apk_stream_locked); g_apk_stream_locked = 0; }
static int tosya_apk_stream_locked(u32 op,u32 uid,u32 dev,u64 ino,const char *path,u32 len) { assert(g_apk_stream_locked); (void)op;(void)uid;(void)path;(void)len; seen_dev=dev; seen_ino=ino; return !ino ? -EINVAL : 0; }
static u32 tosya_apk_stream_finish(void) { return 1; }
static void tosya_status_set_apks(u32 left,u32 offered,u32 failed) { (void)left;(void)offered; status_calls++; last_failed=failed; }
static void tosya_status_inc_policy_updates(void) { policy_updates++; }
static void tosya_status_inc_names_updates(void) { names_updates++; }
/* The directory guard: the stream is staged and only END publishes it. */
static u32 n_reset, n_added, n_apply, n_reapply, n_refresh, n_uid_pairs, hidden_names = 7, hidden_guards = 6;
static void tosya_dir_names_reset(void) { n_reset++; }
static int tosya_dir_name_add(u32 op,u32 caller,const u8 *name,u32 len) { (void)op;(void)caller;(void)name;(void)len; n_added++; return 0; }
static void tosya_dir_uid_pairs(const u32 *pairs, u32 words) { (void)pairs; n_uid_pairs = words / 2u; }
static int tosya_dir_names_apply(void) { n_apply++; return 0; }
static int tosya_dir_names_reapply(void) { n_reapply++; return 0; }
static void tosya_dir_refresh(void) { n_refresh++; }
static u32 tosya_dir_name_count(void) { return hidden_names; }
static u32 tosya_dir_guard_count(void) { return hidden_guards; }
static void tosya_status_set_hidden(u32 names,u32 guards) { hidden_names=names; hidden_guards=guards; }
static void tosya_status_set_hidden_failed(u32 failed) { (void)failed; }
static void tosya_status_note(int error) { (void)error; }
'''
main = r'''
static int begin(u32 owner,u32 kind) { struct genl_info i={.snd_portid=owner,.data=&kind,.len=4}; return kaux_begin(NULL,&i); }
static int batch(u32 owner,const u32 *p,u32 n) { struct genl_info i={.snd_portid=owner,.data=p,.len=n*4}; return kaux_batch(NULL,&i); }
static int end_flags(u32 owner, u32 flags) {
  struct genl_info i={.snd_portid=owner};
  if (flags != 0u) {
    i.attr_storage.data = &flags;
    i.attr_storage.len = sizeof(flags);
    i.attrs[KAUX_ATTR_BLOB] = &i.attr_storage;
  }
  return kaux_end(NULL,&i);
}
static int end(u32 owner) { return end_flags(owner, 0u); }
int main(void) {
  _Static_assert(sizeof(struct kaux_status)==84,"status ABI");
  _Static_assert(sizeof(struct kaux_policy_rec)==8,"policy rec ABI");
  _Static_assert(KAUX_FAMILY_VERSION==9u,"family version 9");
  u32 token[]={4,0x03020100,0x87868584,0x0b0a0908,0xfffefdfc};
  assert(begin(7,KAUX_KIND_TOKEN)==0);
  assert(begin(8,KAUX_KIND_POLICY)==-EBUSY);
  assert(batch(8,token,5)==-EPERM && end(8)==-EPERM);
  assert(batch(7,token,5)==0 && end(7)==0);
  assert(memcmp(g_token,token+1,16)==0);
  assert(n_reapply==1);
  /* Pushing the same token again does not force a dir reapply. */
  assert(begin(7,KAUX_KIND_TOKEN)==0 && batch(7,token,5)==0 && end(7)==0);
  assert(n_reapply==1);
  /* A kind beyond the last one is refused, and a refused BEGIN leaves no stream open. */
  assert(begin(7,KAUX_KIND_MAX+1u)==-EINVAL && end(7)==-EPERM);
  assert(memcmp(g_token,token+1,16)==0);
  assert(status_calls==0);
  /* Kind 2 was the hidden-names list. It is retired with the fork cleanup, so the kernel half
     must refuse it exactly like any kind it does not know. */
  u32 empty[]={0};
  assert(begin(7,2u)==0 && batch(7,empty,1)==-EINVAL && end(7)==-EPERM);
  assert(status_calls==0);
  policy_n=99;
  assert(begin(7,KAUX_KIND_POLICY)==0 && end(7)==0 && policy_n==0 && policy_updates==1 && n_reapply==2);
  /* 8-byte policy records copy directly into g_policy. */
  u32 pol[]={2, 10123, 10124, 10123, 10125};
  assert(begin(7,KAUX_KIND_POLICY)==0 && batch(7,pol,5)==0 && end(7)==0 && policy_n==2 && policy_updates==2 && n_reapply==3);
  /* Deferred dir reapply skips intermediate reapply when NAMES follows. */
  assert(begin(7,KAUX_KIND_POLICY)==0 && end_flags(7, KAUX_END_F_DEFER_DIR)==0 && policy_updates==3 && n_reapply==3);
  /* Rejected policy returns error and preserves previous uid_pairs and policy_updates. */
  policy_rc = -ENOSPC;
  assert(begin(7,KAUX_KIND_POLICY)==0 && end(7)==-ENOSPC && policy_updates==3 && n_reapply==3);
  policy_rc = 0;
  u32 record[]={1,KAUX_OP_ADD,10123,64820,0xabcdef01,0x12345678,4,0x006b7061};
  assert(begin(7,KAUX_KIND_APKS)==0 && batch(7,record,8)==0 && end(7)==0);
  assert(seen_dev==64820 && seen_ino==0x12345678abcdef01ULL && last_failed==0);
  record[4]=record[5]=0;
  assert(begin(7,KAUX_KIND_APKS)==0 && batch(7,record,8)==0 && end(7)==-EIO && last_failed==1);
  /* The directory guard: a batch stages records, BEGIN resets the set, END replaces it. */
  u32 names[8]={1,KAUX_OP_ADD,10123,14};
  u32 reset_before=n_reset;
  u32 refresh_before=n_refresh;
  memcpy((char *)names+16,"com.hidden.one",14);
  assert(begin(7,KAUX_KIND_NAMES)==0 && n_reset==reset_before+1);
  assert(batch(7,names,8)==0 && n_added==1);
  assert(end(7)==0 && n_apply==1 && names_updates==1 && n_refresh==refresh_before);
  assert(hidden_names==7 && hidden_guards==6);
  assert(begin(7,KAUX_KIND_TOKEN)==0 && batch(7,token,4)==-EINVAL);
  assert(begin(8,KAUX_KIND_TOKEN)==0); // malformed owner stream was aborted
  jiffies += 6*HZ;
  assert(begin(9,KAUX_KIND_TOKEN)==0); // abandoned stream expires
  assert(batch(9,token,5)==0 && end(9)==0);
  assert(!g_stream_lock && !g_apply_lock && !g_apk_stream_locked);
  free(g_policy);
  puts("PASS production netlink handlers: v9 ABI, 8B policy rec, token reapply, defer dir, policy error propagation, owner isolation, timeout, malformed batch, unknown kind, retired names kind, empty policy, 64-bit APK identity, negative END ack, hidden-name stream");
}
'''
file = out / 'probe.c'
file.write_text(shim + handlers + main)
assert handlers in file.read_text(), 'the tested handler source must be the production source'
subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-I'+str(root/'src/include'), str(file), '-o', str(out/'probe')], check=True)
subprocess.run([str(out/'probe')], check=True, timeout=10)

# Live host AF_UNIX control: /proc/net/unix reports the socket FD inode, not stat(path).
import socket
bound = out / "server.sock"
try:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(bound))
        listener.listen(1)
        fd = os.fstat(listener.fileno())
        node = os.stat(bound)
        rows = [line.split() for line in Path("/proc/net/unix").read_text().splitlines()]
        matching = [row for row in rows if len(row) == 8 and row[7] == str(bound) and int(row[3], 16) & 0x10000]
        assert len(matching) == 1 and int(matching[0][6]) == fd.st_ino
        assert (node.st_dev, node.st_ino) != (fd.st_dev, fd.st_ino)
finally:
    bound.unlink(missing_ok=True)
for major, minor in [(253, 52), (0, 17), (8, 257), (4095, 1048575)]:
    encoded = ((minor & 255) | (major << 8) | ((minor & ~255) << 12)) & 0xffffffff
    assert encoded == os.makedev(major, minor)
    assert (((encoded >> 8) & 4095), ((encoded & 255) | ((encoded >> 12) & 0xfff00))) == (major, minor)
print("PASS real /proc/net/unix sockfs inode differs from filesystem node; new_encode_dev round trips high minors")

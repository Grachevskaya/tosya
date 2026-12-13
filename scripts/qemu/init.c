/*
 * What this VM runs: bring up proc and sys, load the module, then drive it the way the userspace half
 * does -- name the files of a directory to the kernel as the apks of an app, let their inodes be
 * made again so the module meets them, ask what it counted, drop them, and finally do the same thing
 * from eight threads at once. A tmpfs in the initramfs is a real filesystem, so the two hooks the
 * module installs are exercised on real inodes here.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <dirent.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include "../../src/include/kaux.h"

#define CMD_PING 1
#define CMD_BEGIN 2
#define CMD_BATCH 3
#define CMD_END 4
#define CMD_STATUS 5
#define ATTR_BLOB 1
#define KIND_APKS 1u
#define KIND_NAMES 5u
#define OP_ADD 0u
#define OP_DEL 1u
#define NFILES 64
#define NTHREADS 8
#define NROUNDS 400

static int g_fd = -1;
static int g_family = -1;
static unsigned int g_failed, g_failed_total;

struct rec {
	unsigned int op, uid, dev, ino_low, ino_high, path_bytes;
};

static int send_cmd(int cmd, const void *blob, int len)
{
	char buf[8192];
	struct nlmsghdr *nlh = (void *)buf;
	struct genlmsghdr *gh;
	int total = NLMSG_HDRLEN + GENL_HDRLEN;

	memset(buf, 0, sizeof(buf));
	nlh->nlmsg_type = g_family;
	/*
	 * ACK, so a stream that is refused says so: without it a handler that returns an error is
	 * silent, and the only way to tell a refusal from an answer is to stop waiting for one.
	 */
	nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	nlh->nlmsg_seq = 1;
	gh = (void *)NLMSG_DATA(nlh);
	gh->cmd = cmd;
	gh->version = KAUX_FAMILY_VERSION;
	if (blob != NULL && len > 0) {
		struct nlattr *a = (void *)(buf + total);
		a->nla_type = ATTR_BLOB;
		a->nla_len = NLA_HDRLEN + len;
		memcpy((char *)a + NLA_HDRLEN, blob, len);
		total += NLA_ALIGN(a->nla_len);
	}
	nlh->nlmsg_len = total;
	return send(g_fd, buf, total, 0);
}

// One reply, read once: this test asks and looks, it does not pipeline.
static int recv_into(char *buf, int size)
{
	return recv(g_fd, buf, size, 0);
}

static int status_read(unsigned int *inodes, unsigned int *offered,
		       unsigned int *updates)
{
	char buf[8192];
	int n;

	send_cmd(CMD_STATUS, NULL, 0);
	n = recv_into(buf, sizeof(buf));
	if (n < 0)
		return -1;
	struct nlmsghdr *nlh = (void *)buf;
	if (nlh->nlmsg_type == NLMSG_ERROR)
		return -1;
	struct genlmsghdr *gh = (void *)NLMSG_DATA(nlh);
	int left = nlh->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
	struct nlattr *a = (void *)((char *)gh + GENL_HDRLEN);
	for (; left > 0; left -= NLA_ALIGN(a->nla_len),
			 a = (void *)((char *)a + NLA_ALIGN(a->nla_len))) {
		if ((a->nla_type & NLA_TYPE_MASK) == 2 &&
		    a->nla_len >= NLA_HDRLEN + 144) {
			const unsigned int *st =
				(const void *)((char *)a + NLA_HDRLEN);
			*inodes = st[8];
			*offered = st[9];
			// apk_updates is the field after last_error, which is signed and a field of its own.
			*updates = st[13];
			g_failed = st[10];
			g_failed_total = st[11];
			return 0;
		}
	}
	return -1;
}

/*
 * A names stream: the same framing as the apk records, with a record per (caller, name). What the
 * module keeps is the names a caller may not see; the walk asks it before a name is looked up.
 */
static int push_names(const char *const *names, const unsigned int *callers,
		      int n)
{
	char blob[8192];
	unsigned int count = n;
	unsigned int kind = KIND_NAMES;
	char reply[256];
	int at = 4;
	int got;

	memcpy(blob, &count, 4);
	for (int i = 0; i < n; i++) {
		unsigned int op = OP_ADD;
		unsigned int len = (unsigned int)strlen(names[i]);
		unsigned int padded = (len + 3) & ~3u;

		memcpy(blob + at, &op, 4);
		at += 4;
		memcpy(blob + at, &callers[i], 4);
		at += 4;
		memcpy(blob + at, &len, 4);
		at += 4;
		memcpy(blob + at, names[i], len);
		memset(blob + at + len, 0, padded - len);
		at += (int)padded;
	}

	send_cmd(CMD_BEGIN, &kind, 4);
	got = recv_into(reply, sizeof(reply));
	if (got > 0 && ((struct nlmsghdr *)reply)->nlmsg_type == NLMSG_ERROR &&
	    ((struct nlmsgerr *)NLMSG_DATA(reply))->error != 0) {
		printf("init: names BEGIN refused: %d\n",
		       ((struct nlmsgerr *)NLMSG_DATA(reply))->error);
		return -1;
	}
	send_cmd(CMD_BATCH, blob, at);
	got = recv_into(reply, sizeof(reply));
	if (got > 0 && ((struct nlmsghdr *)reply)->nlmsg_type == NLMSG_ERROR &&
	    ((struct nlmsgerr *)NLMSG_DATA(reply))->error != 0) {
		printf("init: names BATCH refused: %d\n",
		       ((struct nlmsgerr *)NLMSG_DATA(reply))->error);
		return -1;
	}
	send_cmd(CMD_END, NULL, 0);
	got = recv_into(reply, sizeof(reply));
	if (got > 0 && ((struct nlmsghdr *)reply)->nlmsg_type == NLMSG_ERROR &&
	    ((struct nlmsgerr *)NLMSG_DATA(reply))->error != 0) {
		printf("init: names END refused: %d\n",
		       ((struct nlmsgerr *)NLMSG_DATA(reply))->error);
		return -1;
	}
	return 0;
}

/*
 * A policy stream: the (caller, target uid) pairs, two words each. The directory half derives the uid
 * names from them; nothing else about the stream changes.
 */
static int push_policy(const unsigned int *pairs, int npairs)
{
	unsigned char blob[8192];
	unsigned int count = (unsigned int)npairs;
	unsigned int kind = 0u; /* KAUX_KIND_POLICY */
	char reply[256];
	int at = 4;
	int got;

	/*
	 * One record is {op, caller, target, flags}, sixteen bytes: the kernel appends caller and target to
	 * its pair buffer and hands the flattened pairs to both halves.
	 */
	memcpy(blob, &count, 4);
	for (int i = 0; i < npairs; i++) {
		unsigned int op = 0u; /* KAUX_OP_ADD */
		unsigned int flags = 0u;

		memcpy(blob + at, &op, 4);
		at += 4;
		memcpy(blob + at, &pairs[i * 2], 4);
		at += 4;
		memcpy(blob + at, &pairs[i * 2 + 1], 4);
		at += 4;
		memcpy(blob + at, &flags, 4);
		at += 4;
	}
	send_cmd(CMD_BEGIN, &kind, 4);
	got = recv_into(reply, sizeof(reply));
	if (got > 0 && ((struct nlmsghdr *)reply)->nlmsg_type == NLMSG_ERROR &&
	    ((struct nlmsgerr *)NLMSG_DATA(reply))->error != 0)
		return -1;
	send_cmd(CMD_BATCH, blob, at);
	got = recv_into(reply, sizeof(reply));
	if (got > 0 && ((struct nlmsghdr *)reply)->nlmsg_type == NLMSG_ERROR &&
	    ((struct nlmsgerr *)NLMSG_DATA(reply))->error != 0)
		return -1;
	send_cmd(CMD_END, NULL, 0);
	got = recv_into(reply, sizeof(reply));
	if (got > 0 && ((struct nlmsghdr *)reply)->nlmsg_type == NLMSG_ERROR &&
	    ((struct nlmsgerr *)NLMSG_DATA(reply))->error != 0)
		return -1;
	return 0;
}

static int push_adds(const struct rec *recs, int n, const char *const *paths)
{
	char blob[8192];
	unsigned int count = n;
	int at = 4;

	memcpy(blob, &count, 4);
	for (int i = 0; i < n; i++) {
		// A drop carries no path, and the caller says so by passing no array at all.
		int plen = (paths != NULL && paths[i] != NULL) ?
				   (int)strlen(paths[i]) :
				   0;
		memcpy(blob + at, &recs[i], sizeof(recs[i]));
		at += sizeof(recs[i]);
		if (plen > 0) {
			memcpy(blob + at, paths[i], plen);
			at += (plen + 3) & ~3;
		}
	}
	unsigned int kind = KIND_APKS;
	char reply[256];
	int got;

	printf("init: push BEGIN send\n");
	send_cmd(CMD_BEGIN, &kind, 4);
	printf("init: push BEGIN sent\n");
	got = recv_into(reply, sizeof(reply));
	printf("init: push BEGIN reply %d\n", got);
	/*
	 * A request is answered by an error message in either case, and the ones that worked carry a
	 * zero: a reply of that type is a refusal only when the error is not one.
	 */
	if (got > 0 && ((struct nlmsghdr *)reply)->nlmsg_type == NLMSG_ERROR &&
	    ((struct nlmsgerr *)NLMSG_DATA(reply))->error != 0) {
		printf("init: BEGIN refused: %d\n",
		       ((struct nlmsgerr *)NLMSG_DATA(reply))->error);
		return -1;
	}
	printf("init: push BATCH %d bytes\n", at);
	send_cmd(CMD_BATCH, blob, at);
	printf("init: push BATCH sent\n");
	got = recv_into(reply, sizeof(reply));
	printf("init: push BATCH reply %d\n", got);
	if (got > 0 && ((struct nlmsghdr *)reply)->nlmsg_type == NLMSG_ERROR &&
	    ((struct nlmsgerr *)NLMSG_DATA(reply))->error != 0) {
		printf("init: BATCH refused: %d\n",
		       ((struct nlmsgerr *)NLMSG_DATA(reply))->error);
		return -1;
	}
	printf("init: push END send\n");
	send_cmd(CMD_END, NULL, 0);
	got = recv_into(reply, sizeof(reply));
	printf("init: push END reply %d\n", got);
	return 0;
}

static void drop_caches(void)
{
	int fd = open("/proc/sys/vm/drop_caches", O_WRONLY);

	if (fd >= 0) {
		write(fd, "3\n", 2);
		close(fd);
	}
}

/* The inode numbers of a directory, read from its entries: nothing is instantiated, which is what
 * lets the records name files whose inodes do not exist yet. */
// Read the numbers the kernel published for a block device and make its node, the way ueventd does:
// devtmpfs is a module in this image and does not load, so a partition node is not always there.
static int ueventd_by_name(const char *name, const char *sysname)
{
	char path[128], buf[64];
	int fd, n, maj, min;
	char dev[128];

	snprintf(dev, sizeof(dev), "/dev/%s", name);
	if (access(dev, F_OK) == 0) {
		printf("init: %s is already a node\n", dev);
		return 0;
	}
	snprintf(path, sizeof(path), "/sys/class/block/%s/dev", sysname);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		printf("init: cannot read %s: %s\n", path, strerror(errno));
		return -1;
	}
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = 0;
	if (sscanf(buf, "%d:%d", &maj, &min) != 2)
		return -1;
	if (mknod(dev, S_IFBLK | 0600, makedev(maj, min)))
		printf("init: mknod %s: %s\n", dev, strerror(errno));
	printf("init: node %s for %s (%d:%d)\n", dev, sysname, maj, min);
	return 0;
}

// One switch from the kernel command line: the records then carry a number no file can have.
static int cmdline_has(const char *word)
{
	char buf[512];
	int fd = open("/proc/cmdline", O_RDONLY), n;

	if (fd < 0)
		return 0;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return 0;
	buf[n] = 0;
	return strstr(buf, word) != NULL;
}

static unsigned long long now_us(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (unsigned long long)ts.tv_sec * 1000000ull +
	       (unsigned long long)ts.tv_nsec / 1000ull;
}

// Mounting needs the directory to exist first, and nothing in this rootfs does until it is made.
static void fs_mount(const char *src, const char *dir, const char *type)
{
	int rc;
	if (mkdir(dir, 0755) && errno != EEXIST)
		printf("init: mkdir %s: %s\n", dir, strerror(errno));
	rc = mount(src, dir, type, 0, NULL);
	printf("init: mount %s on %s: %s\n", type, dir,
	       rc ? strerror(errno) : "ok");
}

static int dir_inos(const char *dir, const char **names,
		    unsigned long long *inos, int max)
{
	DIR *d = opendir(dir);
	struct dirent *e;
	int n = 0;

	if (d == NULL)
		return -1;
	while ((e = readdir(d)) != NULL && n < max) {
		if (e->d_name[0] == '.')
			continue;
		// Only a regular file can be an apk: the filesystem leaves a lost+found behind, and a
		// directory is not a file whose opens can be routed. d_type says so without instantiating
		// anything, which is what this walk exists to avoid.
		if (e->d_type != DT_REG)
			continue;
		names[n] = strdup(e->d_name);
		inos[n] = e->d_ino;
		n++;
	}
	closedir(d);
	return n;
}

static atomic_int g_done = 0;
static atomic_int g_errors = 0;

static int wait_child(pid_t pid, int *status)
{
	pid_t waited;

	if (pid <= 0) {
		printf("init: fork failed: %s\n", strerror(errno));
		return -1;
	}
	do {
		waited = waitpid(pid, status, 0);
	} while (waited < 0 && errno == EINTR);
	if (waited != pid) {
		printf("init: waitpid %d: %s\n", pid, strerror(errno));
		return -1;
	}
	return 0;
}

static int check_child(pid_t pid)
{
	int status;

	if (wait_child(pid, &status) < 0 || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0) {
		atomic_fetch_add(&g_errors, 1);
		return -1;
	}
	return 0;
}

static void *worker(void *arg)
{
	long id = (long)arg;
	char path[128];
	char buf[64];
	int fd;

	for (int round = 0; round < NROUNDS; round++) {
		snprintf(path, sizeof(path), "/work/t%ld-%d", id, round);
		fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
		if (fd < 0) {
			atomic_fetch_add(&g_errors, 1);
			continue;
		}
		if (write(fd, "abcdefgh", 8) != 8)
			atomic_fetch_add(&g_errors, 1);
		close(fd);
		fd = open(path, O_RDONLY);
		if (fd >= 0) {
			ssize_t got = read(fd, buf, sizeof(buf));
			if (got != 8 || memcmp(buf, "abcdefgh", 8) != 0)
				atomic_fetch_add(&g_errors, 1);
			close(fd);
		} else {
			atomic_fetch_add(&g_errors, 1);
		}
		if (unlink(path) != 0)
			atomic_fetch_add(&g_errors, 1);
		atomic_fetch_add(&g_done, 1);
	}
	return NULL;
}

static int start_workers(pthread_t *threads)
{
	int started = 0;

	for (long t = 0; t < NTHREADS; t++) {
		int rc = pthread_create(&threads[started], NULL, worker,
					(void *)t);

		if (rc) {
			printf("init: start worker %ld: %s\n", t, strerror(rc));
			atomic_fetch_add(&g_errors, 1);
		} else {
			started++;
		}
	}
	return started;
}

static void join_workers(pthread_t *threads, int started)
{
	for (int i = 0; i < started; i++) {
		int rc = pthread_join(threads[i], NULL);

		if (rc) {
			printf("init: join worker: %s\n", strerror(rc));
			atomic_fetch_add(&g_errors, 1);
		}
	}
	if (atomic_load(&g_done) != NTHREADS * NROUNDS) {
		printf("init: incomplete stress run, expected %d ops\n",
		       NTHREADS * NROUNDS);
		atomic_fetch_add(&g_errors, 1);
	}
}

static void load(const char *path)
{
	int fd, rc;

	/*
	 * The module is loaded the way the device loads it when a loader is present: through the module's own
	 * lkmloader, which resolves the symbols this kernel does not export before the module is asked for
	 * them. A bare finit_module is what a kernel with every symbol exported needs, and it is the fallback.
	 */
	if (access("/lkmloader", X_OK) == 0) {
		pid_t pid = fork();

		if (pid == 0) {
			execl("/lkmloader", "lkmloader", path, (char *)NULL);
			printf("init: exec lkmloader: %s\n", strerror(errno));
			_exit(127);
		}
		{
			int status;

			if (wait_child(pid, &status) < 0) {
				atomic_fetch_add(&g_errors, 1);
				return;
			}
			if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
				atomic_fetch_add(&g_errors, 1);
			printf("init: lkmloader -> exit %d (%s)\n",
			       WIFEXITED(status) ? WEXITSTATUS(status) : -1,
			       WIFEXITED(status) && WEXITSTATUS(status) == 0 ?
				       "loaded" :
				       "failed");
			return;
		}
	}

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		printf("init: open %s: %s\n", path, strerror(errno));
		return;
	}
	rc = syscall(__NR_finit_module, fd, "", 0);
	printf("init: finit_module -> %d %s\n", rc,
	       rc ? strerror(errno) : "(loaded)");
	close(fd);
}

static int g_nomatch;
static unsigned long long g_tprev;

// The side-channel hunt (tosya.sc): its own translation unit, included here so one compile does it.
#include "sidechannel.inc"

#ifdef COLLIDE_PROBE
/* The mix-key names: len and both eight-byte edges fixed, only the middle moves. */
static void mix_base(char *out, unsigned int len, unsigned int tag)
{
	unsigned int i;

	for (i = 0; i < len; i++)
		out[i] = (char)('a' + ((i * 7u + tag * 3u) % 26u));
	out[len] = 0;
}

static void mix_cand(char *out, const char *base, unsigned int len,
		     unsigned int j)
{
	unsigned int mid = len - 16u;
	unsigned int i, v = j + 1u;

	memcpy(out, base, len);
	out[len] = 0;
	for (i = 0; i < 4u && i < mid; i++) {
		out[8u + i] = (char)('a' + (v % 26u));
		v /= 26u;
	}
	if (memcmp(out, base, len) == 0)
		out[8] = out[8] == 'a' ? 'b' : 'a';
}
#endif

/* Run the optional state daemon check and reap only the child we started. */
static void check_stated(void)
{
	pid_t pid;

	mkdir("/stated-root", 0700);
	int salt =
		open("/stated-root/.salt", O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (salt >= 0) {
		unsigned char secret[32];
		for (int i = 0; i < (int)sizeof(secret); i++)
			secret[i] = (unsigned char)(i * 7 + 3);
		(void)!write(salt, secret, sizeof(secret));
		close(salt);
	}
	pid = fork();
	if (pid < 0) {
		atomic_fetch_add(&g_errors, 1);
		printf("init: fork stated: %s\n", strerror(errno));
		return;
	}
	if (pid == 0) {
		setenv("STATED_ROOT", "/stated-root", 1);
		setenv("STATED_PEER_UID", "0", 1);
		execl("/stated", "stated", (char *)NULL);
		printf("init: exec stated: %s\n", strerror(errno));
		_exit(127);
	}
	sleep(4);
	printf("init: stated log:\n");
	int log = open("/stated-root/daemon.log", O_RDONLY);
	if (log >= 0) {
		char buf[4096];
		ssize_t got = read(log, buf, sizeof(buf) - 1);
		if (got > 0) {
			buf[got] = '\0';
			printf("%s", buf);
		}
		close(log);
	}
	if (kill(pid, SIGKILL) < 0 && errno != ESRCH) {
		atomic_fetch_add(&g_errors, 1);
		printf("init: kill stated: %s\n", strerror(errno));
		return;
	}
	if (wait_child(pid, NULL) < 0)
		atomic_fetch_add(&g_errors, 1);
}

int main(void)
{
	struct sockaddr_nl sa;
	struct stat st;
	struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
	char names_buf[NFILES][64];
	const char *names[NFILES];
	unsigned long long inos[NFILES];
	struct rec recs[NFILES];
	unsigned int inodes = 0, offered = 0, updates = 0;
	int sc_mode;
	int n, i;

	int rc;

	/*
	 * devtmpfs first: the kernel makes the device nodes itself, so the disk below is at a path
	 * without this program having to know a major number.
	 */
	mkdir("/dev", 0755);
	fs_mount("devtmpfs", "/dev", "devtmpfs");
	fs_mount("proc", "/proc", "proc");
	fs_mount("sysfs", "/sys", "sysfs");
	// The command line is only readable once proc is up, which is why this is not a declaration.
	sc_mode = cmdline_has("tosya.sc");
	/*
	 * The files are on a disk, not in the initramfs: their inode numbers have to be the same ones
	 * a second look would find, and a tmpfs hands out new numbers from a counter every time.
	 */
	mkdir("/work", 0700);
	/*
	 * The way Android names a partition: ueventd makes a link under by-name for every label in
	 * the table, and a mount names that link instead of a controller path. This program is not
	 * ueventd, so it makes the link itself; the fallback is the node the kernel would have made.
	 */
	mkdir("/dev/block", 0755);
	mkdir("/dev/block/by-name", 0755);
	{
		const char *blk = "/dev/nvme0n1p1";

		if (ueventd_by_name("nvme0n1p1", "nvme0n1p1") != 0) {
			blk = "/dev/sda1";
			for (i = 0; i < 100; i++) {
				if (access("/sys/class/block/sda1/dev", F_OK) ==
				    0)
					break;
				usleep(50000);
			}
			ueventd_by_name("sda1", "sda1");
		}
		symlink(blk, "/dev/block/by-name/userdata");
		rc = mount("/dev/block/by-name/userdata", "/work", "ext4", 0,
			   NULL);
		if (rc)
			rc = mount(blk, "/work", "ext4", 0, NULL);
	}
	printf("init: by-name/userdata on /work: %s\n",
	       rc ? strerror(errno) : "ok");
	/*
	 * The protected parents have to exist before the module is loaded: it looks for them when it
	 * starts and again when a set arrives, and a parent it never found answers walks itself. They
	 * live on the disk, not on the initramfs: a negative dentry on ext4 is cached, so a name that is
	 * not there costs what a name nobody has costs -- which is the comparison this test is for.
	 */
	mkdir("/work/data", 0755);
	mkdir("/work/data/user", 0771);
	mkdir("/work/data/user/0", 0771);
	mkdir("/work/data/user/0/com.hidden.one", 0700);
	mkdir("/work/data/user/0/com.hidden.one/child", 0700);
	mkdir("/work/data/user/0/com.hidden.two", 0700);
	mkdir("/work/data/user/0/com.visible.one", 0700);
	mkdir("/work/data/user_de", 0771);
	mkdir("/work/data/user_de/0", 0771);
	mkdir("/work/data/user_de/0/com.hidden.one", 0700);
	mkdir("/data", 0755);
	if (mount("/work/data", "/data", NULL, MS_BIND, NULL) != 0)
		printf("init: bind /data: %s\n", strerror(errno));
	if (!cmdline_has("tosya.noload"))
		load("/tosya.ko");

	if (cmdline_has("tosya.stated") && access("/stated", X_OK) == 0)
		check_stated();

	/*
	 * The ratio a native-root detector reads: syscall 45 is truncate on an unpatched kernel, and the
	 * two shapes are a long absolute path and an empty one. The point of this module's fast path is
	 * that it adds nothing that grows with the name, so the ratio must stay where the kernel puts it.
	 * The side-channel run has its own timer and skips this one.
	 */
	if (!sc_mode) {
		char longpath[128];
		char shortpath[33];
		enum { ITER = 20000 };
		unsigned long long tf = 0, te = 0, shortt = 0, freq = 0;
		unsigned long long a, b, c, d;

		memset(longpath, 'A', sizeof(longpath) - 1);
		longpath[0] = '/';
		longpath[sizeof(longpath) - 1] = '\0';
		memset(shortpath, 'A', sizeof(shortpath) - 1);
		shortpath[0] = '/';
		shortpath[sizeof(shortpath) - 1] = '\0';
		/* The counter the detector reads: a syscall costs a few hundred ticks, not micros. */
		asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
		syscall(45, longpath, 0x1000);
		syscall(45, "", 0x1000);
		syscall(45, shortpath, 0x1000);
		for (int i = 0; i < ITER; i++) {
			asm volatile("isb; mrs %0, cntvct_el0" : "=r"(a));
			syscall(45, longpath, 0x1000);
			asm volatile("isb; mrs %0, cntvct_el0" : "=r"(b));
			syscall(45, "", 0x1000);
			asm volatile("isb; mrs %0, cntvct_el0" : "=r"(c));
			syscall(45, shortpath, 0x1000);
			asm volatile("isb; mrs %0, cntvct_el0" : "=r"(d));
			tf += b - a;
			te += c - b;
			shortt += d - c;
		}
		printf("init: sc full=%.3fus empty=%.3fus short=%.3fus ratio=%.2f short_ratio=%.2f\n",
		       (double)tf / ((double)freq * ITER) * 1e6,
		       (double)te / ((double)freq * ITER) * 1e6,
		       (double)shortt / ((double)freq * ITER) * 1e6,
		       te ? (double)tf / (double)te : 0.0,
		       te ? (double)shortt / (double)te : 0.0);
	}

	/*
	 * What one walk into a protected parent costs above a walk into any other directory. Both names are the
	 * same length and both are absent, so the filesystem does the same work in both cases and the difference
	 * is this module: the guard test, the caller bitmap and the key it does not have to finish. Measured in
	 * the same boot, which is what makes the number small enough to see. Off unless asked for: it creates six
	 * hundred entries and makes forty thousand syscalls, and a run that is checking something else should not
	 * pay for that or have its own numbers disturbed by it.
	 */
	if (cmdline_has("tosya.gcost")) {
		char guarded[64];
		char plain[64];
		enum { PAIR = 20000 };
		unsigned long long freq = 0, ga = 0, pl = 0, a, b, c;
		int i;

		snprintf(guarded, sizeof(guarded), "/data/user/0/absent-%s",
			 "A");
		/*
		 * The directory the plain name goes into has to have the shape of the guarded one, or the difference
		 * measured here is the filesystem's index and not this module. It is filled with the same number of
		 * names as /data/user/0 holds before the loop below starts.
		 */
		mkdir("/data/local", 0755);
		mkdir("/data/local/tmp", 0777);
		mkdir("/data/local/tmp/big", 0700);
		snprintf(plain, sizeof(plain), "/data/local/tmp/big/absent-%s",
			 "A");
		for (i = 0; i < 600; i++) {
			char mk[64];
			int fd;

			snprintf(mk, sizeof(mk), "/data/local/tmp/big/e%d", i);
			fd = open(mk, O_CREAT | O_RDONLY, 0600);
			if (fd >= 0)
				close(fd);
		}
		printf("init: guard-cost filling done\n");
		asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
		syscall(45, guarded, 0x1000);
		syscall(45, plain, 0x1000);
		for (int i = 0; i < PAIR; i++) {
			asm volatile("isb; mrs %0, cntvct_el0" : "=r"(a));
			syscall(45, guarded, 0x1000);
			asm volatile("isb; mrs %0, cntvct_el0" : "=r"(b));
			syscall(45, plain, 0x1000);
			asm volatile("isb; mrs %0, cntvct_el0" : "=r"(c));
			ga += b - a;
			pl += c - b;
		}
		printf("init: guard-cost guarded=%.1fns plain=%.1fns delta=%.1fns\n",
		       (double)ga / ((double)freq * PAIR) * 1e9,
		       (double)pl / ((double)freq * PAIR) * 1e9,
		       ((double)ga - (double)pl) / ((double)freq * PAIR) * 1e9);
	}

	g_fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	bind(g_fd, (void *)&sa, sizeof(sa));
	// A reply that never comes is not a hang: a request the module answers nothing to is fine.
	setsockopt(g_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	{
		char buf[4096];
		char nm[] = "tosya";
		struct nlmsghdr *nlh = (void *)buf;
		struct genlmsghdr *gh;
		int total = NLMSG_HDRLEN + GENL_HDRLEN;
		struct nlattr *a;

		memset(buf, 0, sizeof(buf));
		nlh->nlmsg_type = GENL_ID_CTRL;
		nlh->nlmsg_flags = NLM_F_REQUEST;
		nlh->nlmsg_seq = 1;
		gh = (void *)NLMSG_DATA(nlh);
		gh->cmd = CTRL_CMD_GETFAMILY;
		gh->version = 1;
		a = (void *)(buf + total);
		a->nla_type = CTRL_ATTR_FAMILY_NAME;
		a->nla_len = NLA_HDRLEN + sizeof(nm);
		memcpy((char *)a + NLA_HDRLEN, nm, sizeof(nm));
		total += NLA_ALIGN(a->nla_len);
		nlh->nlmsg_len = total;
		send(g_fd, buf, total, 0);
		n = recv(g_fd, buf, sizeof(buf), 0);
		if (n > 0) {
			struct nlmsghdr *r = (void *)buf;
			struct genlmsghdr *rg = (void *)NLMSG_DATA(r);
			int left = r->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
			struct nlattr *ra = (void *)((char *)rg + GENL_HDRLEN);
			for (; left > 0;
			     left -= NLA_ALIGN(ra->nla_len),
			     ra = (void *)((char *)ra + NLA_ALIGN(ra->nla_len)))
				if ((ra->nla_type & NLA_TYPE_MASK) ==
				    CTRL_ATTR_FAMILY_ID) {
					unsigned short id;
					memcpy(&id, (char *)ra + NLA_HDRLEN, 2);
					g_family = id;
				}
		}
	}
	printf("init: %d cpus, family %d\n", (int)sysconf(_SC_NPROCESSORS_ONLN),
	       g_family);
	if (g_family <= 0) {
		if (!cmdline_has("tosya.noload"))
			atomic_fetch_add(&g_errors, 1);
		printf("init: no family, stopping\n");
		goto out;
	}

	/* The files exist once, so their names and numbers are real, and then their inodes are let go:
	 * what the records name is what a later open will build again. */
	// The cache goes first, so every open builds its inode again and the rule reaches it through the
	// hook rather than through the sweep a push runs.
	drop_caches();
	for (i = 0; i < NFILES; i++) {
		snprintf(names_buf[i], sizeof(names_buf[i]), "f%03d", i);
		char p[128];
		snprintf(p, sizeof(p), "/work/%s", names_buf[i]);
		int fd = open(p, O_CREAT | O_WRONLY, 0644);
		write(fd, "x", 1);
		close(fd);
	}
	drop_caches();
	n = dir_inos("/work", names, inos, NFILES);
	printf("init: %d files named from the directory\n", n);
	for (i = 0; i < n; i++) {
		recs[i].op = OP_ADD;
		recs[i].uid = 10000u + 123u;
		recs[i].dev = 0;
		recs[i].ino_low = (unsigned int)inos[i];
		recs[i].ino_high = (unsigned int)(inos[i] >> 32);
		recs[i].path_bytes = (unsigned int)strlen(names[i]);
		char p[128];
		snprintf(p, sizeof(p), "/work/%s", names[i]);
		if (stat(p, &st) == 0) {
			recs[i].dev = (unsigned int)st.st_dev;
			recs[i].ino_low = (unsigned int)st.st_ino;
			recs[i].ino_high =
				(unsigned int)((unsigned long long)st.st_ino >>
					       32);
		}
	}
	g_nomatch = cmdline_has("tosya.nomatch");
	g_tprev = now_us();
	if (g_nomatch)
		for (i = 0; i < n; i++)
			recs[i].ino_high = 1u; /* a number no file can have */
	// One stream per file: the module answers each end with its own line saying how many of its
	// records met an inode, so a file that was never met is named by the pair.
	if (cmdline_has("tosya.probe")) {
		for (i = 0; i < n; i++) {
			struct rec one = recs[i];
			struct stat st;
			char p[128];
			int sr;

			snprintf(p, sizeof(p), "/work/%s", names[i]);
			sr = stat(p, &st);
			one.path_bytes = 0;
			printf("init: probe %d %s low=%u high=%u dev=%u stat=%d",
			       i, names[i], one.ino_low, one.ino_high, one.dev,
			       sr);
			puts("");
			push_adds(&one, 1, NULL);
		}
	}
	printf("init: pushing %d records\n", n);
	push_adds(recs, n, names);
	status_read(&inodes, &offered, &updates);
	printf("init: t_push %llu ms", (now_us() - g_tprev) / 1000ull);
	puts("");
	g_tprev = now_us();
	printf("init: after push: inodes=%u offered=%u updates=%u\n", inodes,
	       offered, updates);

	// The side-channel hunt: the whole run is its own experiments, and it powers off at the end.
	if (sc_mode)
		sc_main();

	/*
	 * The directory half. The records above named this process's own apk, and the open loop below
	 * is what gives it that identity -- so the walk that follows is the one an app makes.
	 */
	status_read(&inodes, &offered, &updates);
	{
		static const char *const hidden_names[] = { "com.hidden.one" };
		static const char *const other_names[] = { "com.hidden.two" };
		struct stat d;
		unsigned long long t0;
		int r_hidden, r_visible, r_de, r_other;

		/*
		 * The names this process may not see, published for the caller the records named
		 * (uid 10123). A second name is published for a caller this process is not, which is
		 * the control: the same walk, a different caller, visible.
		 */
		/*
		 * One stream carries the whole set: a second stream's END would replace the first. Both
		 * names go up together, one per caller.
		 */
		{
			static const char *const both[] = { "com.hidden.one",
							    "com.hidden.two" };
			static const unsigned int who[] = { 10000u + 123u,
							    10000u + 124u };

			r_hidden = push_names(both, who, 2);
			r_other = r_hidden;
		}

		/* Without an identity every name is visible: the walk has not been told who is asking. */
		r_visible = stat("/data/user/0/com.hidden.one", &d);
		printf("init: before identity hidden-name stat=%d\n",
		       r_visible);

		/*
	 * The identity comes from the framework, not from a name: a change of uid marks the task, and the
	 * first open of a file the records name gives it that app's number. Only then is the walk asked
	 * a question it can answer for a caller.
	 */
		drop_caches();
		{
			/*
		 * A child does the asking: the identity is taken by changing uid and then opening a file the
		 * records name, and a process that has done that is no longer root -- the parent keeps root
		 * for the poweroff at the end.
		 */
			pid_t kid = fork();

			if (kid == 0) {
				int fd;

				if (setuid(10000u + 123u) != 0) {
					printf("init: setuid failed: %s\n",
					       strerror(errno));
					_exit(2);
				}
				fd = open("/work/f000", O_RDONLY);
				if (fd >= 0)
					close(fd);

				r_hidden =
					stat("/data/user/0/com.hidden.one", &d);
				r_visible = stat("/data/user/0/com.visible.one",
						 &d);
				r_de = stat("/data/user_de/0/com.hidden.one",
					    &d);
				r_other =
					stat("/data/user/0/com.hidden.two", &d);
				printf("init: dir hidden=%d(%s) visible=%d de=%d(%s) other-caller=%d\n",
				       r_hidden,
				       r_hidden ? strerror(errno) : "visible",
				       r_visible, r_de,
				       r_de ? strerror(errno) : "visible",
				       r_other);

				if (r_hidden == 0 || r_de == 0 ||
				    r_visible != 0 || r_other != 0) {
					printf("init: DIR HIDING FAILED hidden=%d de=%d visible=%d other=%d\n",
					       r_hidden, r_de, r_visible,
					       r_other);
					_exit(1);
				}
				printf("init: DIR HIDING OK\n");

				/*
			 * The three answers, interleaved: a batch of one name, then of the next, rotating
			 * which goes first so the order cannot decide the result. Each round reports its own
			 * numbers, and the median of the rounds is what the verdict uses.
			 */
				{
					enum { ROUNDS = 41, BATCH = 128 };
					unsigned long long sum[3] = { 0, 0, 0 };
					unsigned long long per[3][ROUNDS];
					static const char *const path3[3] = {
						"/data/user/0/com.hidden.one",
						"/data/user/0/com.visible.one",
						"/data/user/0/com.absent.one",
					};
					int r, k, b;

					for (r = 0; r < ROUNDS; r++) {
						for (k = 0; k < 3; k++) {
							const int which =
								(k + r) % 3;

							t0 = now_us();
							for (b = 0; b < BATCH;
							     b++)
								(void)stat(
									path3[which],
									&d);
							per[which][r] =
								now_us() - t0;
							sum[which] +=
								per[which][r];
						}
					}
					for (k = 0; k < 3; k++) {
						int j, a;

						for (j = 1; j < ROUNDS; j++) {
							const unsigned long long
								v = per[k][j];

							for (a = j - 1;
							     a >= 0 &&
							     per[k][a] > v;
							     a--)
								per[k][a + 1] =
									per[k]
									   [a];
							per[k][a + 1] = v;
						}
						printf("init: t_%s median %llu us / %d (mean %llu)\n",
						       k == 0 ?
							       "hidden" :
							       (k == 1 ?
									"visible" :
									"absent"),
						       per[k][ROUNDS / 2],
						       BATCH,
						       sum[k] /
							       (unsigned long long)
								       ROUNDS);
					}
				}
				_exit(0);
			}
			check_child(kid);
		}
	}

	/*
	 * The uid half of the same question: a cgroup lists a running package as uid_<n>, and an app zygote
	 * reaches that listing with search only -- it never needs to read the directory, it asks for names it
	 * can make up. So the name itself has to answer as absent for the callers that hide that uid.
	 */
	mkdir("/sys/fs/cgroup", 0755);
	if (mount("cgroup2", "/sys/fs/cgroup", "cgroup2", 0, NULL) != 0)
		printf("init: cgroup2 mount: %s\n", strerror(errno));
	mkdir("/sys/fs/cgroup/apps", 0755);
	mkdir("/sys/fs/cgroup/apps/uid_10350", 0755);
	mkdir("/sys/fs/cgroup/apps/uid_10124", 0755);
	/* A system uid is listed under system/, and its name has no app id in it at all. */
	mkdir("/sys/fs/cgroup/system", 0755);
	mkdir("/sys/fs/cgroup/system/uid_999", 0755);
	/* A second user's app: the uid carries the user id (999), and the name carries the whole uid. */
	mkdir("/sys/fs/cgroup/apps/uid_99910350", 0755);
	{
		static const unsigned int pairs[] = {
			10000u + 123u,
			10350u,
			10000u + 123u,
			999u,
			999u * 100000u + 10000u + 123u,
			999u * 100000u + 10350u,
		};

		static const char *const one[] = { "com.hidden.one" };
		static const unsigned int who[] = { 10000u + 123u };

		printf("init: policy push %d\n", push_policy(pairs, 3));
		/* The set is applied by the names stream: it is where the uid names are derived too. */
		if (push_names(one, who, 1) != 0)
			printf("init: names push failed\n");
	}
	{
		pid_t kid = fork();

		if (kid == 0) {
			struct stat d;
			unsigned long long t0;
			int r_hidden, r_visible, r_absent, r_sys;

			if (setuid(10000u + 123u) != 0)
				_exit(2);
			/* The tag comes from the transition itself; nothing else names this process. */
			r_hidden = stat("/sys/fs/cgroup/apps/uid_10350", &d);
			r_visible = stat("/sys/fs/cgroup/apps/uid_10124", &d);
			r_absent = stat("/sys/fs/cgroup/apps/uid_99999", &d);
			{
				/* Through the hidden directory: the walk has to resolve the name first. */
				int r_child = stat(
					"/data/user/0/com.hidden.one/child",
					&d);
				int dir_fd = open(
					"/sys/fs/cgroup/apps/uid_10350",
					O_RDONLY | O_DIRECTORY | O_CLOEXEC);

				if (dir_fd >= 0)
					close(dir_fd);
				printf("init: through hidden dir: child=%d dirfd=%d(%s)\n",
				       r_child, dir_fd,
				       dir_fd >= 0 ? "opened" :
						     strerror(errno));
				if (r_child == 0 || dir_fd >= 0)
					_exit(1);
			}
			r_sys = stat("/sys/fs/cgroup/system/uid_999", &d);
			printf("init: cgroup hidden=%d(%s) visible=%d absent=%d(%s) sysuid=%d(%s)\n",
			       r_hidden, r_hidden ? strerror(errno) : "visible",
			       r_visible, r_absent,
			       r_absent ? strerror(errno) : "visible", r_sys,
			       r_sys ? strerror(errno) : "visible");
			if (r_hidden == 0 || r_visible != 0 || r_absent == 0 ||
			    r_sys == 0)
				_exit(1);

			{
				enum { ROUNDS = 41, BATCH = 128 };
				unsigned long long per[3][ROUNDS];
				static const char *const p3[3] = {
					"/sys/fs/cgroup/apps/uid_10350",
					"/sys/fs/cgroup/apps/uid_10124",
					"/sys/fs/cgroup/apps/uid_99999",
				};
				int r, k, b;

				for (r = 0; r < ROUNDS; r++) {
					for (k = 0; k < 3; k++) {
						const int which = (k + r) % 3;

						t0 = now_us();
						for (b = 0; b < BATCH; b++)
							(void)stat(p3[which],
								   &d);
						per[which][r] = now_us() - t0;
					}
				}
				for (k = 0; k < 3; k++) {
					int j, a;

					for (j = 1; j < ROUNDS; j++) {
						const unsigned long long v =
							per[k][j];

						for (a = j - 1;
						     a >= 0 && per[k][a] > v;
						     a--)
							per[k][a + 1] =
								per[k][a];
						per[k][a + 1] = v;
					}
					printf("init: cg_%s median %llu us / %d\n",
					       k == 0 ? "hidden" :
							(k == 1 ? "visible" :
								  "absent"),
					       per[k][ROUNDS / 2], BATCH);
				}
			}
			_exit(0);
		}
		check_child(kid);
	}

	{
		/* An untagged task keeps the tree: the hiding is per caller, not a property of the path. */
		struct stat d;
		int r_system_side = stat("/sys/fs/cgroup/system/uid_999", &d);

		printf("init: cgroup untagged sees uid_999=%d\n",
		       r_system_side);
		if (r_system_side != 0)
			atomic_fetch_add(&g_errors, 1);
	}
	{
		pid_t kid = fork();

		if (kid == 0) {
			struct stat d;
			int r_other_user;

			if (setuid(999u * 100000u + 10000u + 123u) != 0)
				_exit(2);
			r_other_user =
				stat("/sys/fs/cgroup/apps/uid_99910350", &d);
			printf("init: cgroup user-999 hidden=%d(%s)\n",
			       r_other_user,
			       r_other_user ? strerror(errno) : "visible");
			_exit(r_other_user == 0 ? 1 : 0);
		}
		check_child(kid);
	}

	/* Nothing has opened them since the push, so the records have met no inode yet. Opening is what
	 * makes one, and that is where the module puts its table on. */
	for (i = 0; i < n; i++) {
		char p[128];
		int fd;
		snprintf(p, sizeof(p), "/work/%s", names[i]);
		fd = open(p, O_RDONLY);
		if (fd >= 0)
			close(fd);
	}
	status_read(&inodes, &offered, &updates);
	printf("init: t_opens %llu ms", (now_us() - g_tprev) / 1000ull);
	puts("");
	g_tprev = now_us();
	printf("init: after opens: inodes=%u offered=%u updates=%u\n", inodes,
	       offered, updates);

	/* Eight threads through create, open, read and unlink while the ledger is pushed again: the
	 * index, the records and the two locks are all under contention for real here. */
	pthread_t th[NTHREADS];
	int started = start_workers(th);

	for (int round = 0; round < 40; round++) {
		push_adds(recs, n, names);
		usleep(20000);
	}
	join_workers(th, started);
	status_read(&inodes, &offered, &updates);
	printf("init: t_stress %llu ms", (now_us() - g_tprev) / 1000ull);
	puts("");
	g_tprev = now_us();
	printf("init: stress: %d ops, %d errors, inodes=%u updates=%u\n",
	       atomic_load(&g_done), atomic_load(&g_errors), inodes, updates);

	// Dropping what was named, with the push that follows it, gives the records back.
	for (i = 0; i < n; i++) {
		recs[i].op = OP_DEL;
		recs[i].path_bytes = 0;
		char p[128];
		snprintf(p, sizeof(p), "/work/%s", names[i]);
		unlink(p);
	}
	drop_caches();
	push_adds(recs, n, NULL);
	status_read(&inodes, &offered, &updates);
	printf("init: t_drops %llu ms", (now_us() - g_tprev) / 1000ull);
	puts("");
	g_tprev = now_us();
	printf("init: after drops: inodes=%u offered=%u updates=%u failed=%u total=%u\n",
	       inodes, offered, updates, g_failed, g_failed_total);

#ifdef COLLIDE_PROBE
	/*
	 * The collision run (scripts/run-collide-qemu.sh): probe.ko found two names of the same
	 * length with the same full_name_hash() under this parent and wrote them to
	 * /collide.txt.  Create a real directory with each name's bytes, push one as a hidden
	 * name for caller 10123, then ask for both as that caller.  The candidate must stay
	 * visible -- its first or last eight bytes differ -- while the hidden name must answer
	 * ENOENT even though the filesystem holds it.  Hash and length alone used to hide the
	 * candidate; the two fixed-width edges are what the query now also compares.
	 */
	{
		char buf[1024];
		char hidden[64] = { 0 };
		char cand[64] = { 0 };
		unsigned int hlen = 0, clen = 0;
		int fd;

		printf("init: collide: loading /probe.ko\n");
		load("/probe.ko");
		fd = open("/collide.txt", O_RDONLY);
		if (fd < 0) {
			printf("init: collide: /collide.txt: %s\n",
			       strerror(errno));
		} else {
			int got = read(fd, buf, sizeof(buf) - 1);

			close(fd);
			if (got > 0) {
				char *line, *save = NULL;

				buf[got] = '\0';
				for (line = strtok_r(buf, "\n", &save);
				     line != NULL;
				     line = strtok_r(NULL, "\n", &save)) {
					if (!strncmp(line, "hidden=", 7)) {
						snprintf(hidden, sizeof(hidden),
							 "%s", line + 7);
						hlen = (unsigned int)strlen(
							hidden);
					} else if (!strncmp(line,
							    "candidate=", 10)) {
						snprintf(cand, sizeof(cand),
							 "%s", line + 10);
						clen = (unsigned int)strlen(
							cand);
					} else {
						printf("init: collide: %s\n",
						       line);
					}
				}
			}
		}
		printf("init: collide: hidden=%s(%u) candidate=%s(%u) same=%d\n",
		       hidden, hlen, cand, clen, strcmp(hidden, cand) == 0);
		if (hlen != 0 && clen != 0 && strcmp(hidden, cand) != 0) {
			char path[256];
			char hpath[256];
			char ctrl[64];
			const char *one[1] = { hidden };
			unsigned int who[1] = { 10000u + 123u };
			struct stat d;
			int r;

			snprintf(path, sizeof(path), "/sys/fs/cgroup/apps/%s",
				 cand);
			snprintf(hpath, sizeof(hpath), "/sys/fs/cgroup/apps/%s",
				 hidden);
			snprintf(ctrl, sizeof(ctrl),
				 "/sys/fs/cgroup/apps/uid_10124");
			r = mkdir(path, 0755);
			printf("init: collide: mkdir %s -> %d (%s)\n", path, r,
			       r ? strerror(errno) : "ok");
			if (r != 0)
				atomic_fetch_add(&g_errors, 1);
			r = mkdir(hpath, 0755);
			printf("init: collide: mkdir %s -> %d (%s)\n", hpath, r,
			       r ? strerror(errno) : "ok");
			if (r != 0)
				atomic_fetch_add(&g_errors, 1);
			r = push_names(one, who, 1);
			printf("init: collide: names push -> %d\n", r);
			if (r != 0)
				atomic_fetch_add(&g_errors, 1);
			r = stat(path, &d);
			printf("init: collide: untagged sees candidate=%d (%s)\n",
			       r, r ? strerror(errno) : "exists");
			r = stat(hpath, &d);
			printf("init: collide: untagged sees hidden=%d (%s)\n",
			       r, r ? strerror(errno) : "exists");
			{
				pid_t kid = fork();

				if (kid == 0) {
					int r_cand, r_hidden, r_ctrl, r_absent;
					int e_hidden, e_absent;

					if (setuid(10000u + 123u) != 0)
						_exit(2);
					errno = 0;
					r_cand = stat(path, &d);
					errno = 0;
					r_hidden = stat(hpath, &d);
					e_hidden = errno;
					r_ctrl = stat(ctrl, &d);
					errno = 0;
					r_absent = stat(
						"/sys/fs/cgroup/apps/nosuch.name",
						&d);
					e_absent = errno;
					printf("init: collide: tagged candidate=%d(%s) hidden=%d(%s) control=%d absent=%d(%s)\n",
					       r_cand,
					       r_cand ? strerror(errno) :
							"visible",
					       r_hidden,
					       r_hidden ? strerror(e_hidden) :
							  "visible",
					       r_ctrl, r_absent,
					       r_absent ? strerror(e_absent) :
							  "visible");
					_exit((r_cand == 0 && r_hidden != 0 &&
					       e_hidden == ENOENT &&
					       r_absent != 0 &&
					       e_absent == ENOENT) ?
						      0 :
						      1);
				}
				if (check_child(kid) == 0)
					printf("init: collide: wide-key assertion ok\n");
			}
		}
	}

	/*
	 * The mixed key's construction in the real kernel: three hidden names of
	 * len 20, 32 and 64, and 30 candidates each that keep len and both edges
	 * and change only the middle. The candidates must stay visible; the hidden
	 * names must answer ENOENT although their directories exist.
	 */
	{
		enum { MIX_N = 3, MIX_C = 30 };
		static const unsigned int lens[MIX_N] = { 20u, 32u, 64u };
		char base[MIX_N][96];
		char hpath[MIX_N][160];
		const char *names[MIX_N];
		unsigned int who[MIX_N];
		pid_t kid;
		int i, j, r;

		for (i = 0; i < MIX_N; i++) {
			char path[160];

			mix_base(base[i], lens[i], (unsigned int)i);
			snprintf(hpath[i], sizeof(hpath[i]),
				 "/sys/fs/cgroup/apps/%s", base[i]);
			snprintf(path, sizeof(path), "/sys/fs/cgroup/apps/%s",
				 base[i]);
			r = mkdir(path, 0755);
			printf("init: mixkey: mkdir hidden len=%u -> %d (%s)\n",
			       lens[i], r, r ? strerror(errno) : "ok");
			if (r != 0)
				atomic_fetch_add(&g_errors, 1);
			names[i] = base[i];
			who[i] = 10000u + 123u;
		}
		r = push_names(names, who, MIX_N);
		printf("init: mixkey: names push -> %d\n", r);
		if (r != 0)
			atomic_fetch_add(&g_errors, 1);
		for (i = 0; i < MIX_N; i++)
			for (j = 0; j < MIX_C; j++) {
				char cand[96];
				char path[160];

				mix_cand(cand, base[i], lens[i],
					 (unsigned int)j);
				snprintf(path, sizeof(path),
					 "/sys/fs/cgroup/apps/%s", cand);
				r = mkdir(path, 0755);
				if (r != 0) {
					printf("init: mixkey: mkdir candidate %s -> %d (%s)\n",
					       cand, r, strerror(errno));
					atomic_fetch_add(&g_errors, 1);
				}
			}
		kid = fork();
		if (kid == 0) {
			int bad = 0;

			if (setuid(10000u + 123u) != 0)
				_exit(2);
			for (i = 0; i < MIX_N; i++) {
				struct stat d;

				errno = 0;
				if (stat(hpath[i], &d) == 0 || errno != ENOENT)
					bad++;
				for (j = 0; j < MIX_C; j++) {
					char cand[96];
					char path[160];

					mix_cand(cand, base[i], lens[i],
						 (unsigned int)j);
					snprintf(path, sizeof(path),
						 "/sys/fs/cgroup/apps/%s",
						 cand);
					errno = 0;
					if (stat(path, &d) != 0)
						bad++;
				}
			}
			printf("init: mixkey: candidates=%d,bad=%d\n",
			       MIX_N * MIX_C, bad);
			_exit(bad ? 1 : 0);
		}
		if (check_child(kid) == 0)
			printf("init: mixkey: assertion ok\n");
	}
#endif

out:
	printf("init: done, %d errors\n", atomic_load(&g_errors));
	sync();
	reboot(RB_POWER_OFF);
	/*
	 * A reboot that does not take must not end this process: init leaving is a panic, and a panic
	 * hides whatever the machine was doing at the time.
	 */
	for (;;)
		sleep(3600);
}

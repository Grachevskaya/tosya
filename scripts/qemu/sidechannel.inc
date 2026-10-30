/*
 * scripts/qemu/sidechannel.inc - what one lookup costs, measured inside the VM.
 *
 * Included by scripts/qemu/init.c: same translation unit, so it borrows the netlink helpers and
 * run-qemu.sh needs no extra source file. Enabled by tosya.sc on the kernel command line.
 *
 *   TOSYA_CMDLINE="tosya.sc" scripts/run-qemu.sh android14-6.1
 *
 * Every experiment prints CSV on the console, and only CSV, so a run's log is the data:
 *
 *   sc,<phase>,<group>,<param>,<round>,<ticks>,<batch>   one timed sample
 *   scsem,<phase>,<group>,<param>,<rc>,<errno>           the answer of one lookup
 *   sccache,raw|cache,<group>,...                        negative dentries, absolute and per pass
 *   scfreq,<hz>                                          CNTFRQ_EL0
 *   scfloor,<mean>,<min>                                 the two counter reads, back to back
 *   scpub,<phase>,<n>                                    names the harness published
 *
 * A sample of batch B lookups is (end - start) ticks for B lookups of one case, so
 * ns/lookup = ticks * 1e9 / (hz * batch). scripts/sc-report.py builds the tables from a log.
 *
 * The counter is read with isb around it. On this machine CNTFRQ_EL0 is 1 GHz, so a tick is a
 * nanosecond and one lookup (~6 us) is thousands of them; scfloor prints what the two reads cost
 * by themselves. A case set is measured in one of two shapes:
 *
 *   sc_rot()   groups take turns: every round a different group leads, and the index order inside
 *              a group is rotated too, so a group cannot be the one that always follows the
 *              expensive one. This is what makes a 1% difference readable.
 *   sc_single  one sample per lookup, for the states that exist once per name (first lookup).
 */
#define SC_NC 256u
#define SC_MAXNAME 256
#define SC_LENS 6

struct sc_case {
	const char *group;
	int param;
	char name[SC_MAXNAME];
};

struct sc_pub {
	char name[SC_MAXNAME];
	unsigned int caller;
};

struct sc_thread_arg {
	const char *name;
	int q;
	unsigned long long t0, t1;
};

static unsigned long long g_sc_freq;
static unsigned int g_sc_uid; /* uid the next child takes; 0 keeps root */
static int g_sc_occ; /* the set size the occupancy child measures */
static struct sc_case g_sc_c[3u * SC_NC];
static struct sc_case g_sc_pass[SC_NC];
static int g_sc_pass_n;
static const char *g_sc_pass_cwd;
static const char *g_sc_kphase = "K1";
static int g_sc_go;
static int g_sc_order = 1; /* which boot this is: the caller axis rotates with it */

static unsigned long long sc_tsc(void)
{
	unsigned long long v;

	__asm__ __volatile__("isb; mrs %0, cntvct_el0" : "=r"(v));
	return v;
}

static long sc_stat(const char *name)
{
	struct stat st;

	return syscall(__NR_newfstatat, AT_FDCWD, name, &st, 0);
}

static void sc_emit(const char *phase, const struct sc_case *c, int round,
		    unsigned long long ticks, int batch)
{
	printf("sc,%s,%s,%d,%d,%llu,%d\n", phase, c->group, c->param, round,
	       ticks, batch);
}

/*
 * Case set of ng groups of n cases each, laid out group by group. Every round the leading group
 * changes and the order inside a group is rotated, so each group spends the same share of rounds
 * first, last and in the middle.
 */
static void sc_rot(const char *phase, struct sc_case *cs, int ng, int n, int rounds,
		   int batch)
{
	int r, o, i, b;

	for (r = 0; r < rounds; r++) {
		for (o = 0; o < ng; o++) {
			const int g = (o + r) % ng;

			for (i = 0; i < n; i++) {
				struct sc_case *c = &cs[g * n + (i + r) % n];
				unsigned long long t0 = sc_tsc(), t1;

				for (b = 0; b < batch; b++)
					(void)sc_stat(c->name);
				t1 = sc_tsc();
				sc_emit(phase, c, r, t1 - t0, batch);
			}
		}
	}
}

/* Warm a case set: the measured state is the steady one, the cold one has its own phase. */
static void sc_warm(struct sc_case *cs, int n, int times)
{
	int t, i;

	for (t = 0; t < times; t++)
		for (i = 0; i < n; i++)
			(void)sc_stat(cs[(i + t) % n].name);
}

/* One timed lookup per case: the only way to see a state that exists once per name. */
static void sc_single(const char *phase, struct sc_case *cs, int n)
{
	int k;

	for (k = 0; k < n; k++) {
		unsigned long long t0 = sc_tsc(), t1;

		(void)sc_stat(cs[k].name);
		t1 = sc_tsc();
		sc_emit(phase, &cs[k], 1, t1 - t0, 1);
	}
}

/* One sample per @per consecutive lookups: for a state that exists once per name, averaged. */
static void sc_chunks(const char *phase, struct sc_case *cs, int n, int per)
{
	int i, b;

	for (i = 0; i + per <= n; i += per) {
		unsigned long long t0 = sc_tsc(), t1;

		for (b = 0; b < per; b++)
			(void)sc_stat(cs[i + b].name);
		t1 = sc_tsc();
		sc_emit(phase, &cs[i], i / per, t1 - t0, per);
	}
}

static void sc_quiet(struct sc_case *cs, int n, int round)
{
	int k;

	for (k = 0; k < n; k++)
		(void)sc_stat(cs[(k + round) % n].name);
}

static void sc_sem(const char *phase, struct sc_case *cs, int n)
{
	int i;

	for (i = 0; i < n; i++) {
		long rc;

		errno = 0;
		rc = sc_stat(cs[i].name);
		printf("scsem,%s,%s,%d,%ld,%d\n", phase, cs[i].group,
		       cs[i].param, rc, rc == 0 ? 0 : errno);
	}
}

/* 'a' * (len - 4) then a group letter and three digits: a package name of exactly len. */
static void sc_name(char *out, int len, char kind, int idx)
{
	int i;

	for (i = 0; i < len - 4; i++)
		out[i] = 'a';
	out[len - 4] = kind;
	out[len - 3] = (char)('0' + (idx / 100) % 10);
	out[len - 2] = (char)('0' + (idx / 10) % 10);
	out[len - 1] = (char)('0' + idx % 10);
	out[len] = 0;
}

static void sc_case_name(struct sc_case *c, const char *group, int param,
			 int len, char kind, int idx)
{
	c->group = group;
	c->param = param;
	sc_name(c->name, len, kind, idx);
}

static void sc_case_set(struct sc_case *c, const char *group, int param,
			const char *name)
{
	c->group = group;
	c->param = param;
	snprintf(c->name, sizeof(c->name), "%s", name);
}

static void sc_mkdir(const char *parent, const char *name)
{
	char p[600];

	snprintf(p, sizeof(p), "%s/%s", parent, name);
	if (mkdir(p, 0775) != 0 && errno != EEXIST)
		printf("sc: mkdir %s: %s\n", p, strerror(errno));
}

/*
 * One names stream, however many records: BEGIN, as many BATCH messages as the 8 KiB blob needs,
 * END. END is what builds and publishes the set, so a phase's set is complete before it runs.
 */
static int sc_publish(const struct sc_pub *pub, int n)
{
	char blob[8192];
	char reply[256];
	unsigned int kind = KIND_NAMES;
	int at, start = 0, got;

	send_cmd(CMD_BEGIN, &kind, 4);
	got = recv_into(reply, sizeof(reply));
	if (got > 0 && ((struct nlmsghdr *)reply)->nlmsg_type == NLMSG_ERROR &&
	    ((struct nlmsgerr *)NLMSG_DATA(reply))->error != 0) {
		printf("sc: names BEGIN refused\n");
		return -1;
	}
	while (start < n) {
		unsigned int count = 0;

		at = 4;
		while (start < n) {
			const int len = (int)strlen(pub[start].name);
			const int pad = (len + 3) & ~3;
			const unsigned int op = OP_ADD;
			const unsigned int l = (unsigned int)len;

			if (at + 12 + pad > 7900)
				break;
			memcpy(blob + at, &op, 4);
			at += 4;
			memcpy(blob + at, &pub[start].caller, 4);
			at += 4;
			memcpy(blob + at, &l, 4);
			at += 4;
			memcpy(blob + at, pub[start].name, (size_t)len);
			memset(blob + at + len, 0, (size_t)(pad - len));
			at += pad;
			count++;
			start++;
		}
		memcpy(blob, &count, 4);
		send_cmd(CMD_BATCH, blob, at);
		got = recv_into(reply, sizeof(reply));
		if (got > 0 &&
		    ((struct nlmsghdr *)reply)->nlmsg_type == NLMSG_ERROR &&
		    ((struct nlmsgerr *)NLMSG_DATA(reply))->error != 0) {
			printf("sc: names BATCH refused\n");
			return -1;
		}
	}
	send_cmd(CMD_END, NULL, 0);
	got = recv_into(reply, sizeof(reply));
	if (got > 0 && ((struct nlmsghdr *)reply)->nlmsg_type == NLMSG_ERROR &&
	    ((struct nlmsgerr *)NLMSG_DATA(reply))->error != 0) {
		printf("sc: names END refused\n");
		return -1;
	}
	return 0;
}

/* Fork a child in the next measurement's identity. The child's stdout is flushed from inside it. */
static pid_t sc_fork(int (*fn)(void))
{
	pid_t kid;

	fflush(stdout);
	kid = fork();
	if (kid != 0)
		return kid;
	if (g_sc_uid != 0 && setuid((uid_t)g_sc_uid) != 0) {
		printf("sc: setuid(%u): %s\n", g_sc_uid, strerror(errno));
		fflush(stdout);
		_exit(2);
	}
	{
		int rc = fn();

		fflush(stdout);
		_exit(rc == 0 ? 0 : 1);
	}
}

static int sc_child(int (*fn)(void), const char *what)
{
	pid_t kid = sc_fork(fn);
	int st = 0;

	if (kid < 0) {
		printf("sc: fork: %s\n", strerror(errno));
		return -1;
	}
	waitpid(kid, &st, 0);
	fflush(stdout);
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		printf("sc: %s failed (%d)\n", what, st);
		return -1;
	}
	return 0;
}

/*
 * The tree the measurements run over. Every name that is supposed to exist exists, so a name the
 * module hides is one the filesystem would answer with; a name that is supposed to be absent
 * exists nowhere; and the names the module hides are in the published set.
 */
static void sc_tree(void)
{
	static const int lens[SC_LENS] = { 4, 16, 32, 64, 127, 200 };
	char nm[SC_MAXNAME];
	int i;

	sc_mkdir("/work/data", "plain");
	sc_mkdir("/work/data/plain", "0");
	for (i = 0; i < SC_LENS; i++) {
		sc_name(nm, lens[i], 'h', 1);
		sc_mkdir("/work/data/user/0", nm);
		sc_name(nm, lens[i], 'v', 1);
		sc_mkdir("/work/data/user/0", nm);
	}
	for (i = 0; i < (int)SC_NC; i++) {
		sc_name(nm, 12, 'h', i);
		sc_mkdir("/work/data/user/0", nm);
		sc_name(nm, 12, 'v', i);
		sc_mkdir("/work/data/user/0", nm);
	}
	for (i = 300; i < 364; i++) {
		sc_name(nm, 12, 'h', i);
		sc_mkdir("/work/data/user/0", nm);
	}
	sc_name(nm, 16, 'h', 20);
	sc_mkdir("/work/data/user/0", nm);
	sc_name(nm, 16, 'v', 20);
	sc_mkdir("/work/data/user/0", nm);
	sc_name(nm, 16, 'w', 20);
	sc_mkdir("/work/data/user/0", nm);
}

static int sc_publish_lengths(void)
{
	static const int lens[SC_LENS] = { 4, 16, 32, 64, 127, 200 };
	struct sc_pub pub[SC_LENS];
	int i;

	for (i = 0; i < SC_LENS; i++) {
		sc_name(pub[i].name, lens[i], 'h', 1);
		pub[i].caller = 10000u + 123u;
	}
	if (sc_publish(pub, SC_LENS) != 0)
		return -1;
	printf("scpub,A,%d\n", SC_LENS);
	return 0;
}

/*
 * A: the length axis (hidden, absent and visible at six lengths, which is the fit T = I + S*len),
 * the collision axis (a name whose last byte is one away from a hidden one, and one 239 bytes
 * longer than anything in the set) and the prefix axis (every prefix of the hidden 16-byte name).
 */
static int sc_phase_a(void)
{
	static const int lens[SC_LENS] = { 4, 16, 32, 64, 127, 200 };
	static struct sc_case cs[3 * SC_LENS + 4 + 16];
	char h16[SC_MAXNAME], nm[SC_MAXNAME];
	int i, j, n;

	if (chdir("/data/user/0") != 0) {
		printf("sc: chdir data: %s\n", strerror(errno));
		return -1;
	}
	for (i = 0; i < SC_LENS; i++) {
		const int len = lens[i];

		sc_case_name(&cs[0 * SC_LENS + i], "hidden", len, len, 'h', 1);
		sc_case_name(&cs[1 * SC_LENS + i], "absent", len, len, 'x', 1);
		sc_case_name(&cs[2 * SC_LENS + i], "visible", len, len, 'v', 1);
	}
	for (i = 0; i < 3 * SC_LENS; i++)
		for (j = 0; j < 6; j++)
			(void)sc_stat(cs[i].name);
	sc_sem("A1", cs, 3 * SC_LENS);
	sc_rot("A1", cs, 3, SC_LENS, 40, 500);

	n = 3 * SC_LENS;
	sc_case_name(&cs[n + 0], "hidden", 16, 16, 'h', 1);
	sc_case_name(&cs[n + 1], "absent", 16, 16, 'x', 1);
	sc_case_name(&cs[n + 2], "near", 16, 16, 'h', 2);
	sc_case_name(&cs[n + 3], "long255", 255, 255, 'x', 9);
	sc_warm(&cs[n], 4, 6);
	sc_sem("A2", &cs[n], 4);
	sc_rot("A2", &cs[n], 4, 1, 40, 250);

	n += 4;
	sc_name(h16, 16, 'h', 1);
	for (i = 1; i < 16; i++) {
		memcpy(nm, h16, (size_t)i);
		for (j = i; j < 16; j++)
			nm[j] = 'z';
		nm[16] = 0;
		sc_case_set(&cs[n + i - 1], "prefix", i, nm);
	}
	sc_case_set(&cs[n + 15], "ref", 0, "zzzzzzzzzzzzzzzz");
	sc_warm(&cs[n], 16, 6);
	sc_rot("A4", &cs[n], 16, 1, 24, 500);
	return 0;
}

/* B: the same lookup with 1, 10 and 50 names in the published set. The set is the parent's. */
static int sc_phase_b(void)
{
	struct sc_case cs[3];

	sc_case_name(&cs[0], "hidden", g_sc_occ, 16, 'h', 10);
	sc_case_name(&cs[1], "absent", g_sc_occ, 16, 'x', 10);
	sc_case_name(&cs[2], "long255", g_sc_occ, 255, 'x', 9);
	/* A repeat of the one-name set, measured last: a set size that is not the phase's own. */
	if (chdir("/data/user/0") != 0)
		return -1;
	sc_warm(cs, 3, 6);
	sc_sem("B", cs, 3);
	sc_rot("B", cs, 3, 1, 40, 500);
	return 0;
}

static int sc_publish_occupancy(int n)
{
	struct sc_pub pub[50];
	int i;

	sc_name(pub[0].name, 16, 'h', 10);
	pub[0].caller = 10000u + 123u;
	for (i = 1; i < n; i++) {
		sc_name(pub[i].name, 16, 'b', 100 + i);
		pub[i].caller = 10000u + 123u;
	}
	if (sc_publish(pub, n) != 0)
		return -1;
	printf("scpub,B,%d\n", n);
	return 0;
}

/*
 * C: the negative cache, 256 names per group. Pass 1 is the first lookup of a name that was never
 * looked up, pass 2 the second, pass 100 the hundredth. The visible group is on disk and its
 * dentries were made by mkdir, which is the reference the other two are read against.
 */
static int sc_phase_c(void)
{
	int i, pass;

	if (chdir("/data/user/0") != 0)
		return -1;
	for (i = 0; i < (int)SC_NC; i++) {
		sc_case_name(&g_sc_c[0u * SC_NC + i], "hidden", 0, 12, 'h', i);
		sc_case_name(&g_sc_c[1u * SC_NC + i], "absent", 0, 12, 'x', i);
		sc_case_name(&g_sc_c[2u * SC_NC + i], "visible", 0, 12, 'v', i);
	}
	sc_single("C1", g_sc_c, 3 * (int)SC_NC);
	sc_rot("C2", g_sc_c, 3, (int)SC_NC, 24, 4);
	for (pass = 3; pass < 100; pass++)
		sc_quiet(g_sc_c, 3 * (int)SC_NC, pass);
	sc_rot("C100", g_sc_c, 3, (int)SC_NC, 24, 4);
	return 0;
}

static int sc_publish_negative(void)
{
	static struct sc_pub pub[SC_NC];
	int i;

	for (i = 0; i < (int)SC_NC; i++) {
		sc_name(pub[i].name, 12, 'h', i);
		pub[i].caller = 10000u + 123u;
	}
	if (sc_publish(pub, (int)SC_NC) != 0)
		return -1;
	printf("scpub,C,%u\n", SC_NC);
	return 0;
}

/*
 * D: the same three names asked by three callers at once. 10123 is the caller the set hides from,
 * 10124 is a caller with a tag of its own that hides nothing here, and 1000 is a uid outside the
 * app range, so that process is never tagged at all. The three run concurrently: a phase that runs
 * alone would measure the machine's drift as much as the difference.
 */
static int sc_phase_d(void)
{
	struct sc_case cs[4];
	char g1[32], g2[32], g3[32], g4[32];

	if (chdir("/data/user/0") != 0)
		return -1;
	snprintf(g1, sizeof(g1), "c%u_hidden", g_sc_uid);
	snprintf(g2, sizeof(g2), "c%u_wild", g_sc_uid);
	snprintf(g3, sizeof(g3), "c%u_visible", g_sc_uid);
	snprintf(g4, sizeof(g4), "c%u_absent", g_sc_uid);
	sc_case_name(&cs[0], g1, (int)g_sc_uid, 16, 'h', 20);
	sc_case_name(&cs[1], g2, (int)g_sc_uid, 16, 'w', 20);
	sc_case_name(&cs[2], g3, (int)g_sc_uid, 16, 'v', 20);
	sc_case_name(&cs[3], g4, (int)g_sc_uid, 16, 'x', 20);
	sc_warm(cs, 4, 6);
	sc_sem("D", cs, 4);
	sc_rot("D", cs, 4, 1, 40, 500);
	return 0;
}

/*
 * The three identities are measured one after another, and which one goes first rotates with the
 * boot: a running phase drifts, and over three boots each caller has been first, second and last.
 */
static void sc_phase_d_all(void)
{
	static const unsigned int uids[3] = { 10000u + 123u, 10000u + 124u, 1000u };
	const int base = (g_sc_order - 1) % 3;
	int i;

	for (i = 0; i < 3; i++) {
		const int which = (base + i) % 3;

		g_sc_uid = uids[which];
		sc_child(sc_phase_d, "D");
	}
	fflush(stdout);
}

static int sc_publish_callers(void)
{
	struct sc_pub pub[2];

	sc_name(pub[0].name, 16, 'h', 20);
	pub[0].caller = 10000u + 123u;
	sc_name(pub[1].name, 16, 'w', 20);
	pub[1].caller = 0;
	if (sc_publish(pub, 2) != 0)
		return -1;
	printf("scpub,D,2\n");
	return 0;
}

static void *sc_thread(void *p)
{
	struct sc_thread_arg *a = p;
	int i;

	while (!__atomic_load_n(&g_sc_go, __ATOMIC_ACQUIRE))
		;
	a->t0 = sc_tsc();
	for (i = 0; i < a->q; i++)
		(void)sc_stat(a->name);
	a->t1 = sc_tsc();
	return NULL;
}

/*
 * Throughput at 1, 2, 4 and 8 threads on one name: the aggregate of the threads' own intervals,
 * started together. The first run of a name is the warmup and is not reported.
 */
static void sc_concurrent(const char *phase, const char *group, const char *name,
			  int nt, int q, int rounds)
{
	int r, t;

	for (r = -1; r < rounds; r++) {
		pthread_t th[8];
		struct sc_thread_arg arg[8];
		unsigned long long lo = ~0ull, hi = 0;

		for (t = 0; t < nt; t++) {
			arg[t].name = name;
			arg[t].q = q;
			arg[t].t0 = ~0ull;
			arg[t].t1 = 0;
		}
		__atomic_store_n(&g_sc_go, 0, __ATOMIC_RELEASE);
		for (t = 0; t < nt; t++)
			pthread_create(&th[t], NULL, sc_thread, &arg[t]);
		__atomic_store_n(&g_sc_go, 1, __ATOMIC_RELEASE);
		for (t = 0; t < nt; t++)
			pthread_join(th[t], NULL);
		if (r < 0)
			continue;
		for (t = 0; t < nt; t++) {
			if (arg[t].t0 < lo)
				lo = arg[t].t0;
			if (arg[t].t1 > hi)
				hi = arg[t].t1;
		}
		printf("sc,%s,%s,%d,%d,%llu,%d\n", phase, group, nt, r, hi - lo,
		       nt * q);
	}
}

static int sc_phase_e(void)
{
	static const int nts[4] = { 1, 2, 4, 8 };
	char nm[2][SC_MAXNAME];
	int i;

	if (chdir("/data/user/0") != 0)
		return -1;
	sc_name(nm[0], 16, 'h', 20);
	sc_name(nm[1], 16, 'x', 20);
	for (i = 0; i < 4; i++) {
		sc_concurrent("E", "hidden", nm[0], nts[i], 1000, 4);
		sc_concurrent("E", "absent", nm[1], nts[i], 1000, 4);
	}
	if (chdir("/sys/fs/cgroup/apps") != 0) {
		printf("sc: chdir cgroup: %s\n", strerror(errno));
		return 0;
	}
	for (i = 0; i < 4; i++) {
		sc_concurrent("E", "cg_hidden", "uid_10350", nts[i], 1000, 4);
		sc_concurrent("E", "cg_absent", "uid_99999", nts[i], 1000, 4);
	}
	return 0;
}

/*
 * G: the same shapes on both filesystems the module protects, plus the shape of a name that has
 * never been looked up, which is what a cgroup directory makes of a hidden one.
 */
static int sc_phase_g(void)
{
	static struct sc_case rep[3];
	static struct sc_case fresh[SC_NC];
	char nm[SC_MAXNAME];
	int i;

	if (chdir("/sys/fs/cgroup/apps") != 0) {
		printf("sc: chdir cgroup: %s\n", strerror(errno));
		return -1;
	}
	sc_case_set(&rep[0], "cg_hidden", 0, "uid_10350");
	sc_case_set(&rep[1], "cg_visible", 0, "uid_10124");
	sc_case_set(&rep[2], "cg_absent", 0, "uid_99999");
	sc_warm(rep, 3, 6);
	sc_sem("G", rep, 3);
	sc_rot("G", rep, 3, 1, 64, 8);
	for (i = 0; i < (int)SC_NC; i++) {
		snprintf(nm, sizeof(nm), "uid_%d", 50000 + i);
		sc_case_set(&fresh[i], "cg_fresh", 0, nm);
	}
	sc_chunks("G", fresh, (int)SC_NC, 4);

	if (chdir("/sys/fs/cgroup/system") == 0) {
		sc_case_set(&rep[0], "sys_hidden", 0, "uid_10350");
		sc_case_set(&rep[1], "sys_absent", 0, "uid_99999");
		sc_warm(rep, 2, 6);
		sc_sem("G", rep, 2);
		sc_rot("G", rep, 2, 1, 64, 8);
	}

	if (chdir("/data/user/0") != 0)
		return -1;
	sc_case_name(&rep[0], "ex_hidden", 0, 16, 'h', 20);
	sc_case_name(&rep[1], "ex_absent", 0, 16, 'x', 20);
	sc_warm(rep, 2, 6);
	sc_sem("G", rep, 2);
	sc_rot("G", rep, 2, 1, 64, 8);
	for (i = 0; i < (int)SC_NC; i++)
		sc_case_name(&fresh[i], "ex_fresh", 0, 12, 'x', 400 + i);
	sc_chunks("G", fresh, (int)SC_NC, 4);
	return 0;
}

/* The policy pairs the cgroup phase needs, and the set the module derives the uid names from. */
static int sc_publish_kernfs(void)
{
	static unsigned int pairs[2 * 64];
	static struct sc_pub pub[1 + 64];
	char nm[SC_MAXNAME];
	int i;

	for (i = 0; i < 64; i++) {
		pairs[2 * i] = 10000u + 123u;
		pairs[2 * i + 1] = 10350u + (unsigned int)i;
	}
	if (push_policy(pairs, 64) != 0) {
		printf("sc: policy push refused\n");
		return -1;
	}
	sc_name(pub[0].name, 16, 'h', 20);
	pub[0].caller = 10000u + 123u;
	for (i = 0; i < 64; i++) {
		sc_name(nm, 12, 'h', 300 + i);
		snprintf(pub[1 + i].name, sizeof(pub[1 + i].name), "%s", nm);
		pub[1 + i].caller = 10000u + 123u;
	}
	if (sc_publish(pub, 65) != 0)
		return -1;
	printf("scpub,G,%d\n", 65 + 64);
	return 0;
}

/*
 * The negative dentries a lookup leaves behind, counted rather than timed: /proc/sys/fs/dentry-state
 * reports how many unused negative dentries the dcache holds. A planted dentry the parent's
 * revalidation rejects is gone before the next lookup, so a second pass over the same names leaves
 * another one per name behind, while a dentry that is kept leaves none.
 */
static int sc_dentry_state(long v[6])
{
	char buf[256];
	int fd, n;

	fd = open("/proc/sys/fs/dentry-state", O_RDONLY);
	if (fd < 0)
		return -1;
	n = (int)read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = 0;
	if (sscanf(buf, "%ld\t%ld\t%ld\t%ld\t%ld\t%ld", &v[0], &v[1], &v[2],
		   &v[3], &v[4], &v[5]) != 6)
		return -1;
	return 0;
}

static int sc_pass(void)
{
	int i;

	if (chdir(g_sc_pass_cwd) != 0) {
		printf("sc: chdir %s: %s\n", g_sc_pass_cwd, strerror(errno));
		return -1;
	}
	for (i = 0; i < g_sc_pass_n; i++)
		(void)sc_stat(g_sc_pass[i].name);
	return 0;
}

static void sc_cache_probe(const char *group, struct sc_case *cs, int n,
			  const char *cwd)
{
	long a[6], b[6], c[6];

	memcpy(g_sc_pass, cs, (size_t)n * sizeof(*cs));
	g_sc_pass_n = n;
	g_sc_pass_cwd = cwd;
	(void)sc_dentry_state(a);
	if (sc_child(sc_pass, group) != 0)
		return;
	(void)sc_dentry_state(b);
	if (sc_child(sc_pass, group) != 0)
		return;
	(void)sc_dentry_state(c);
	printf("sccache,raw,%s,%ld,%ld,%ld,%ld,%ld,%ld\n", group, a[0],
	       b[0] - a[0], c[0] - b[0], a[4], b[4] - a[4], c[4] - b[4]);
}

static int sc_cache_phase(void)
{
	static struct sc_case cs[SC_NC];
	char nm[SC_MAXNAME];
	int i;

	for (i = 0; i < 64; i++)
		sc_case_name(&cs[i], "ext4_hidden", 0, 12, 'h', 300 + i);
	sc_cache_probe("ext4_hidden", cs, 64, "/data/user/0");
	for (i = 0; i < 64; i++)
		sc_case_name(&cs[i], "ext4_absent", 0, 12, 'x', 300 + i);
	sc_cache_probe("ext4_absent", cs, 64, "/data/user/0");
	for (i = 0; i < 64; i++) {
		snprintf(nm, sizeof(nm), "uid_%d", 10350 + i);
		sc_case_set(&cs[i], "cg_hidden", 0, nm);
	}
	sc_cache_probe("cg_hidden", cs, 64, "/sys/fs/cgroup/apps");
	for (i = 0; i < 64; i++) {
		snprintf(nm, sizeof(nm), "uid_%d", 60000 + i);
		sc_case_set(&cs[i], "cg_absent", 0, nm);
	}
	sc_cache_probe("cg_absent", cs, 64, "/sys/fs/cgroup/apps");
	return 0;
}

/*
 * K: the yardstick. The same absent name in a protected parent and in a parent the module does not
 * guard: the difference is the guard scan and the fixed probe run, and it is the scale every other
 * difference in this report is read against. Absolute paths of the same depth on the same
 * filesystem, measured in one interleaved run.
 */
static int sc_phase_k(void)
{
	static struct sc_case cs[2];
	char p1[64], p2[64];

	sc_name(cs[0].name, 16, 'x', 30);
	snprintf(p1, sizeof(p1), "/data/user/0/%s", cs[0].name);
	snprintf(p2, sizeof(p2), "/data/plain/0/%s", cs[0].name);
	sc_case_set(&cs[0], "protected", 0, p1);
	sc_case_set(&cs[1], "plain", 0, p2);
	sc_warm(cs, 2, 6);
	sc_sem(g_sc_kphase, cs, 2);
	sc_rot(g_sc_kphase, cs, 2, 1, 80, 500);
	return 0;
}

static void sc_kernfs_tree(void)
{
	mkdir("/sys/fs/cgroup", 0755);
	if (mount("cgroup2", "/sys/fs/cgroup", "cgroup2", 0, NULL) != 0)
		printf("sc: cgroup2 mount: %s\n", strerror(errno));
	mkdir("/sys/fs/cgroup/apps", 0755);
	mkdir("/sys/fs/cgroup/apps/uid_10350", 0755);
	mkdir("/sys/fs/cgroup/apps/uid_10124", 0755);
	// The second tree the module protects: the same hidden names, a different kernfs node.
	mkdir("/sys/fs/cgroup/system", 0755);
}

static void sc_main(void)
{
	static char out[1 << 16];
	unsigned long long mean = 0, min = ~0ull;
	int i;

	setvbuf(stdout, out, _IOFBF, sizeof(out));
	for (i = 2; i >= 1; i--) {
		char word[32];

		snprintf(word, sizeof(word), "tosya.scorder=%d", i);
		if (cmdline_has(word))
			g_sc_order = i;
	}
	__asm__ __volatile__("mrs %0, cntfrq_el0" : "=r"(g_sc_freq));
	printf("scfreq,%llu\n", g_sc_freq);
	for (i = 0; i < 1000; i++) {
		const unsigned long long t0 = sc_tsc();
		const unsigned long long t1 = sc_tsc();
		const unsigned long long d = t1 - t0;

		mean += d;
		if (d < min)
			min = d;
	}
	printf("scfloor,%llu,%llu\n", mean / 1000, min);
	fflush(stdout);

	sc_tree();
	sc_kernfs_tree();

	if (cmdline_has("tosya.scdbg")) {
		g_sc_uid = 10000u + 123u;
		if (sc_publish_kernfs() == 0)
			sc_child(sc_cache_phase, "cache");
		goto out;
	}

	if (sc_publish_lengths() != 0)
		goto out;
	g_sc_uid = 10000u + 123u;
	sc_child(sc_phase_a, "A");
	g_sc_kphase = "K1";
	sc_child(sc_phase_k, "K");

	if (sc_publish_occupancy(1) == 0) {
		g_sc_occ = 1;
		sc_child(sc_phase_b, "B1");
	}
	if (sc_publish_occupancy(10) == 0) {
		g_sc_occ = 10;
		sc_child(sc_phase_b, "B10");
	}
	if (sc_publish_occupancy(50) == 0) {
		g_sc_occ = 50;
		sc_child(sc_phase_b, "B50");
	}
	if (sc_publish_occupancy(1) == 0) {
		g_sc_occ = 1001;
		sc_child(sc_phase_b, "B1b");
	}

	if (sc_publish_negative() == 0)
		sc_child(sc_phase_c, "C");

	if (sc_publish_callers() == 0)
		sc_phase_d_all();

	g_sc_uid = 10000u + 123u;
	if (sc_publish_kernfs() == 0) {
		sc_child(sc_phase_g, "G");
		sc_child(sc_phase_e, "E");
		sc_child(sc_cache_phase, "cache");
	}
	g_sc_uid = 1000u;
	g_sc_kphase = "K1000";
	sc_child(sc_phase_k, "K1000");
out:
	fflush(stdout);
	printf("sc: done\n");
	fflush(stdout);
	sync();
	reboot(RB_POWER_OFF);
	for (;;)
		sleep(3600);
}

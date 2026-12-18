#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROOT_MARKER "/data/local/tmp/UAR_ROOTED"
#define ROOT_LOG "/data/local/tmp/uar_root.log"
#define KSUD_PATH "/data/local/tmp/ksud-late"
#define KSU_LOG "/data/local/tmp/uar204.ksu.out"
#define KMI_DEFAULT "android16-6.12"

static void append_log(const char *fmt, ...)
{
	char buf[512];
	va_list ap;
	int n;
	int fd;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n <= 0)
		return;
	if (n > (int)sizeof(buf) - 1)
		n = (int)sizeof(buf) - 1;
	fd = open(ROOT_LOG, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
	if (fd >= 0) {
		(void)!write(fd, buf, (size_t)n);
		close(fd);
	}
}

static void write_marker(const char *extra)
{
	int fd = open(ROOT_MARKER, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
		      0666);
	if (fd >= 0) {
		char b[256];
		int n = snprintf(b, sizeof(b), "uid=%d euid=%d pid=%d %s\n",
				 getuid(), geteuid(), getpid(), extra ? extra : "");

		if (n > 0)
			(void)!write(fd, b, (size_t)n);
		close(fd);
		(void)chmod(ROOT_MARKER, 0666);
	}
}

static int module_live(void)
{
	return access("/sys/module/kernelsu", F_OK) == 0;
}

static void restore_enforce(void)
{
	int fd = open("/sys/fs/selinux/enforce", O_WRONLY | O_CLOEXEC);

	if (fd >= 0) {
		ssize_t n = write(fd, "1", 1);

		append_log("restore_enforce write n=%d errno=%d\n",
			   (int)n, errno);
		close(fd);
	} else {
		append_log("restore_enforce open errno=%d\n", errno);
	}
}

static void prepare_ksu_environment(void)
{
	int fd;
	ssize_t n;
	char buf[16];
	int got;

	/* Keep kptr_restrict readable so ksud can resolve /proc/kallsyms.
	 * vivo OS6 has no hooks_defend restoring this value. */
	fd = open("/proc/sys/kernel/kptr_restrict", O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		fd = open("/proc/sys/kernel/kptr_restrict",
			  O_RDWR | O_CLOEXEC);
	if (fd >= 0) {
		n = write(fd, "0\n", 2);
		append_log("kptr_restrict write=%zd errno=%d\n", n, errno);
		close(fd);
	} else {
		append_log("kptr_restrict open errno=%d\n", errno);
	}
	fd = open("/proc/sys/kernel/kptr_restrict", O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		got = (int)read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (got > 0) {
			buf[got] = 0;
			append_log("kptr_restrict now=%s", buf);
		}
	}
	/* Precreate the path substituted into ksud so its stat/open check
	 * succeeds even with fake credentials. */
	fd = open("/data/local/tmp/kptr_restrict2",
		  O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
	if (fd >= 0) {
		(void)!write(fd, "0\n", 2);
		(void)fchmod(fd, 0666);
		close(fd);
	}
	fd = open("/sys/fs/selinux/checkreqprot", O_WRONLY | O_CLOEXEC);
	if (fd >= 0) {
		(void)!write(fd, "0", 1);
		close(fd);
	}
}

static void run_ksud_loader(void)
{
	const char *kmi = getenv("UAR_KMI");
	char *const av[] = {
		(char *)"ksud-late", (char *)"late-load",
		(char *)"--kmi", (char *)(kmi && *kmi ? kmi : KMI_DEFAULT),
		(char *)"--allow-shell",
		(char *)"--package-name", (char *)"com.resukisu.resukisu",
		NULL
	};
	char *const env[] = {
		(char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
		(char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
		(char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
		(char *)"RUST_BACKTRACE=1", (char *)"RUST_LOG=trace", NULL
	};
	int lfd;
	pid_t p;
	int i;
	int status;
	int reaped;

	append_log("loader start uid=%d euid=%d kmi=%s\n", getuid(), geteuid(),
		   kmi && *kmi ? kmi : KMI_DEFAULT);
	prepare_ksu_environment();
	lfd = open(KSU_LOG, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
	p = fork();
	if (p < 0) {
		append_log("fork failed errno=%d\n", errno);
		return;
	}
	if (p == 0) {
		int ef;

		if (lfd >= 0) {
			(void)dup2(lfd, 1);
			(void)dup2(lfd, 2);
			if (lfd > 2)
				close(lfd);
		}
		/* Match the verified 99491 OS6 handoff domain. */
		ef = open("/proc/self/attr/exec", O_WRONLY | O_CLOEXEC);
		if (ef >= 0) {
			ssize_t n = write(ef, "u:r:shell:s0", 12);

			dprintf(2, "attr/exec shell n=%zd errno=%d\n", n, errno);
			close(ef);
		}
		execve(KSUD_PATH, av, env);
		dprintf(2, "execve %s failed errno=%d\n", KSUD_PATH, errno);
		_exit(127);
	}
	if (lfd >= 0)
		close(lfd);
	reaped = 0;
	for (i = 0; i < 750; i++) {
		pid_t r = waitpid(p, &status, WNOHANG);

		if (r == p) {
			reaped = 1;
			break;
		}
		if (module_live())
			break;
		usleep(20000);
	}
	if (!reaped)
		(void)waitpid(p, &status, WNOHANG);
	for (i = 0; i < 250; i++) {
		if (module_live())
			break;
		usleep(20000);
	}
	append_log("loader done reaped=%d status=%#x module=%d\n",
		   reaped, reaped ? status : 0, module_live());
	/* Always shorten the permissive window: vivo's watchdog dislikes a
	 * long-lived global permissive state even when the load failed. */
	restore_enforce();
}

static void serve_shell(void)
{
	int l = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	int one = 1;
	struct sockaddr_in a = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
		.sin_port = htons(14444)
	};

	if (l < 0) {
		append_log("socket errno=%d\n", errno);
		return;
	}
	setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (bind(l, (void *)&a, sizeof(a)) != 0 || listen(l, 8) != 0) {
		append_log("bind/listen failed errno=%d\n", errno);
		close(l);
		sleep(3600);
		return;
	}
	append_log("listen=ok pid=%d\n", getpid());
	for (;;) {
		int c = accept4(l, NULL, NULL, SOCK_CLOEXEC);

		if (c < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (fork() == 0) {
			dup2(c, 0);
			dup2(c, 1);
			dup2(c, 2);
			if (c > 2)
				close(c);
			execl("/system/bin/sh", "sh", NULL);
			_exit(127);
		}
		close(c);
	}
	sleep(3600);
}

int main(int argc, char **argv)
{
	int serve = 0;
	const char *kmi_arg = NULL;
	int i;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--serve") == 0)
			serve = 1;
		else if (strcmp(argv[i], "--kmi") == 0 && i + 1 < argc)
			kmi_arg = argv[++i];
	}
	/* The profile's KMI wins; UAR_KMI stays as a manual override. */
	if (kmi_arg && *kmi_arg)
		setenv("UAR_KMI", kmi_arg, 1);

	(void)chmod(ROOT_LOG, 0666);
	append_log("payload start pid=%d uid=%d euid=%d serve=%d kmi=%s\n",
		   getpid(), getuid(), geteuid(), serve,
		   kmi_arg && *kmi_arg ? kmi_arg : "(default)");
	write_marker(serve ? "--serve" : "plain");
	if (!serve) {
		append_log("non-serve mode: not loading ksud\n");
		sleep(3600);
		return 0;
	}
	{
		pid_t lp = fork();

		if (lp == 0) {
			run_ksud_loader();
			_exit(0);
		}
	}
	serve_shell();
	return 0;
}

// root-помощник: start <ip сервера> | stop
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <spawn.h>
#include <arpa/inet.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <time.h>
extern char **environ;
extern int proc_pidpath(int, void *, uint32_t);
#define STATE "/var/run/xraysub.state"
#define T2S "/Applications/XraySub.app/tun2socks"

static int sh(const char *cmd) {
    char *a[] = {"/bin/sh", "-c", (char *)cmd, NULL};
    pid_t p; int st = 1;
    if (posix_spawn(&p, a[0], NULL, NULL, a, environ)) return 1;
    waitpid(p, &st, 0);
    return st;
}
#define WPID "/var/run/xraysub.watch"
static volatile sig_atomic_t quit;
static void onterm(int s) { (void)s; quit = 1; }

static pid_t run(char **a, const char *log) {
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 1, log, O_WRONLY | O_CREAT | O_APPEND, 0644);
    posix_spawn_file_actions_adddup2(&fa, 1, 2);
    pid_t p = 0;
    if (posix_spawn(&p, a[0], &fa, NULL, a, environ)) p = 0;
    posix_spawn_file_actions_destroy(&fa);
    return p;
}
static pid_t start_t2s(const char *ip) {
    char *a[] = {T2S, "-device", "utun123", "-proxy", "socks5://127.0.0.1:10808", "-loglevel", "warning", NULL};
    pid_t t = run(a, "/var/log/xraysub-tun.log");
    FILE *f = fopen(STATE, "w");
    if (f) { fprintf(f, "%d %s\n", t, ip); fclose(f); }
    sleep(1);
    return t;
}
static int port_open(void) {
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = htons(10808); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int ok = connect(fd, (struct sockaddr *)&a, sizeof a) == 0;
    close(fd);
    return ok;
}
static void note(const char *m) {
    time_t t = time(NULL);
    printf("%.19s %s\n", ctime(&t), m);
    fflush(stdout);
}
static void host_route(const char *ip) {
    char gw[64] = "", ifn[32] = "", line[256], cmd[256];
    struct in_addr x;
    FILE *p = popen("route -n get default", "r");
    while (p && fgets(line, sizeof line, p)) { sscanf(line, " gateway: %63s", gw); sscanf(line, " interface: %31s", ifn); }
    if (p) pclose(p);
    if (inet_pton(AF_INET, gw, &x) == 1) snprintf(cmd, sizeof cmd, "route -n add -host %s %s >/dev/null 2>&1", ip, gw);
    else if (*ifn) snprintf(cmd, sizeof cmd, "route -n add -host %s -interface %s >/dev/null 2>&1", ip, ifn);
    else return;
    sh(cmd);
}
static void watch(const char *ip, pid_t t) {
    if (fork()) return;
    setsid();
    signal(SIGTERM, onterm);
    freopen("/var/log/xraysub-watch.log", "w", stdout);
    dup2(1, 2);
    FILE *f = fopen(WPID, "w");
    if (f) { fprintf(f, "%d\n", getpid()); fclose(f); }
    pid_t x = 0;
    while (!quit) {
        sleep(5);
        if (quit) break;
        while (waitpid(-1, NULL, WNOHANG) > 0) {}
        if (!port_open()) {
            note("xray не отвечает, перезапуск");
            char *a[] = {"/Applications/XraySub.app/xray", "run", "-c", "/var/mobile/Documents/XraySub/config.json", NULL};
            x = run(a, "/var/log/xraysub-watch.log");
        }
        char path[4096] = "";
        if (proc_pidpath(t, path, sizeof path) <= 0 || !strstr(path, "tun2socks")) {
            note("tun2socks закрылся, перезапуск");
            t = start_t2s(ip);
        }
        host_route(ip);
        if (sh("route -n get 8.8.8.8 | grep -q utun123")) {
            note("маршруты сброшены, восстанавливаю");
            sh("ifconfig utun123 198.18.0.1 198.18.0.1 up");
            sh("route -n add -net 0.0.0.0/1 -interface utun123");
            sh("route -n add -net 128.0.0.0/1 -interface utun123");
        }
    }
    if (x > 0) kill(x, SIGTERM);
    _exit(0);
}
static void stop_watch(void) {
    FILE *f = fopen(WPID, "r");
    if (!f) return;
    int w = 0; char path[4096] = "";
    if (fscanf(f, "%d", &w) == 1 && w > 1 && proc_pidpath(w, path, sizeof path) > 0 && strstr(path, "XraySub.app/helper")) {
        kill(w, SIGTERM);
        for (int i = 0; i < 100 && !kill(w, 0); i++) usleep(100000);
    }
    fclose(f);
    unlink(WPID);
}
static void stop(void) {
    stop_watch();
    FILE *f = fopen(STATE, "r");
    if (!f) return;
    int pid = 0; char ip[64] = "", cmd[256], path[4096] = "";
    int n = fscanf(f, "%d %63s", &pid, ip);
    fclose(f);
    struct in_addr x;
    sh("route -n delete -net 0.0.0.0/1; route -n delete -net 128.0.0.0/1");
    sh("route -n delete -inet6 -net ::/1; route -n delete -inet6 -net 8000::/1");
    if (n == 2 && inet_pton(AF_INET, ip, &x) == 1) { snprintf(cmd, sizeof cmd, "route -n delete -host %s", ip); sh(cmd); }
    if (pid > 1 && proc_pidpath(pid, path, sizeof path) > 0 && strstr(path, "tun2socks")) kill(pid, SIGTERM);
    unlink(STATE);
}
int main(int argc, char **argv) {
    // Electra / Chimera требуют явного разрешения setuid
    void *jb = dlopen("/usr/lib/libjailbreak.dylib", RTLD_LAZY);
    if (jb) {
        void (*ent)(pid_t, uint32_t) = (void (*)(pid_t, uint32_t))dlsym(jb, "jb_oneshot_entitle_now");
        void (*fix)(pid_t) = (void (*)(pid_t))dlsym(jb, "jb_oneshot_fix_setuid_now");
        if (ent) ent(getpid(), 2);
        if (fix) fix(getpid());
    }
    setuid(0); setgid(0);
    if (getuid() != 0) { puts("нет root"); return 1; }
    setenv("PATH", "/sbin:/usr/sbin:/bin:/usr/bin", 1);
    if (argc < 2) return 1;
    stop();
    if (!strcmp(argv[1], "stop")) return 0;
    struct in_addr x;
    if (argc < 3 || inet_pton(AF_INET, argv[2], &x) != 1) { puts("плохой IP"); return 1; }

    char gw[64] = "", ifn[32] = "", line[256], cmd[256];
    FILE *p = popen("route -n get default", "r");
    while (p && fgets(line, sizeof line, p)) {
        sscanf(line, " gateway: %63s", gw);
        sscanf(line, " interface: %31s", ifn);
    }
    if (p) pclose(p);
    if (inet_pton(AF_INET, gw, &x) == 1) snprintf(cmd, sizeof cmd, "route -n add -host %s %s", argv[2], gw);
    else if (*ifn) snprintf(cmd, sizeof cmd, "route -n add -host %s -interface %s", argv[2], ifn);
    else { puts("нет сети или не установлен network-cmds"); return 1; }

    unlink("/var/log/xraysub-tun.log");
    pid_t t = start_t2s(argv[2]);
    if (!t) { puts("tun2socks не запустился"); return 1; }
    if (sh(cmd) || sh("ifconfig utun123 198.18.0.1 198.18.0.1 up") ||
        sh("route -n add -net 0.0.0.0/1 -interface utun123") ||
        sh("route -n add -net 128.0.0.0/1 -interface utun123")) {
        stop(); puts("не удалось настроить маршруты"); return 1;
    }
    sh("route -n add -inet6 -net ::/1 ::1 -reject; route -n add -inet6 -net 8000::/1 ::1 -reject");
    watch(argv[2], t);
    return 0;
}

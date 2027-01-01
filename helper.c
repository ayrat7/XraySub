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
static void stop(void) {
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

    char *a[] = {T2S, "-device", "utun123", "-proxy", "socks5://127.0.0.1:10808", "-loglevel", "warning", NULL};
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 1, "/var/log/xraysub-tun.log", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    posix_spawn_file_actions_adddup2(&fa, 1, 2);
    pid_t t;
    if (posix_spawn(&t, T2S, &fa, NULL, a, environ)) { puts("tun2socks не запустился"); return 1; }
    FILE *f = fopen(STATE, "w");
    if (f) { fprintf(f, "%d %s\n", t, argv[2]); fclose(f); }
    sleep(1);
    if (sh(cmd) || sh("ifconfig utun123 198.18.0.1 198.18.0.1 up") ||
        sh("route -n add -net 0.0.0.0/1 -interface utun123") ||
        sh("route -n add -net 128.0.0.0/1 -interface utun123")) {
        stop(); puts("не удалось настроить маршруты"); return 1;
    }
    sh("route -n add -inet6 -net ::/1 ::1 -reject; route -n add -inet6 -net 8000::/1 ::1 -reject");
    return 0;
}

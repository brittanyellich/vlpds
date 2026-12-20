// One launchd job per reader. All arguments come from the root-owned plist.
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <fcntl.h>
#include <launch.h>
#include <poll.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) _exit(1); } while (0)

static unsigned number(const char *s) {
    unsigned n;
    char canonical[16];
    CHECK(sscanf(s, "%u", &n) == 1 && n && n < 2147483647);
    snprintf(canonical, sizeof canonical, "%u", n);
    CHECK(strcmp(s, canonical) == 0);
    return n;
}

static void verify(const char *path, mode_t mode, uid_t uid, gid_t gid) {
    struct stat st;
    char resolved[PATH_MAX];
    CHECK(realpath(path, resolved) && !strcmp(path, resolved));
    CHECK(!lstat(path, &st) && st.st_uid == uid && st.st_gid == gid);
    CHECK((st.st_mode & (S_IFMT | 07777)) == mode);
}

static int matches_peer(int fd, uid_t expected) {
    uid_t uid;
    gid_t gid;
    return getpeereid(fd, &uid, &gid) == 0 && uid == expected;
}

static int take(const char *name, const char *path, uid_t expected) {
    int *fds = NULL;
    size_t count = 0;
    CHECK(!launch_activate_socket(name, &fds, &count) && count == 1);
    int listener = fds[0];
    free(fds);
    struct sockaddr_un addr = {0};
    socklen_t len = sizeof addr;
    CHECK(!getsockname(listener, (struct sockaddr *)&addr, &len));
    CHECK(addr.sun_family == AF_UNIX && !strncmp(addr.sun_path, path, sizeof addr.sun_path));
    struct pollfd p = { .fd = listener, .events = POLLIN };
    CHECK(poll(&p, 1, 120000) == 1 && (p.revents & POLLIN));
    int peer = accept(listener, NULL, NULL);
    close(listener);
    CHECK(peer >= 0 && matches_peer(peer, expected));
    int saved = fcntl(peer, F_DUPFD_CLOEXEC, 10);
    CHECK(saved >= 10);
    close(peer);
    return saved;
}

int main(int argc, char **argv) {
    CHECK(argc == 6);
    uid_t service = number(argv[1]), caller = number(argv[2]);
    gid_t group = number(argv[3]), primary = number(argv[4]);
    CHECK(service != caller && getuid() == service && geteuid() == service && getegid() == primary);
    CHECK(strlen(argv[5]) > 0 && strlen(argv[5]) <= 18 && argv[5][0] >= 'a' && argv[5][0] <= 'z');
    CHECK(!argv[5][strspn(argv[5], "abcdefghijklmnopqrstuvwxyz0123456789")]);
    char base[64], state[80], sock[80], tool[96], desk[96], node[96], entry[128];
    snprintf(base, sizeof base, "/Library/AgentReaders/%s", argv[5]);
    snprintf(state, sizeof state, "%s/state", base);
    snprintf(sock, sizeof sock, "%s/sock", base);
    snprintf(tool, sizeof tool, "%s/tool", sock);
    snprintf(desk, sizeof desk, "%s/desk", state);
    snprintf(node, sizeof node, "%s/node", base);
    snprintf(entry, sizeof entry, "%s/client/vault-service.mjs", base);
    verify("/Library/AgentReaders", S_IFDIR | 0755, 0, 0);
    verify(base, S_IFDIR | 0755, 0, 0);
    verify(state, S_IFDIR | 0700, service, primary);
    verify(sock, S_IFDIR | 0710, service, group);
    verify(tool, S_IFSOCK | 0660, 0, group);
    verify(desk, S_IFSOCK | 0600, 0, primary);
    verify(node, S_IFREG | 0555, 0, 0);
    verify(entry, S_IFREG | 0444, 0, 0);
    int client = take("Tool", tool, caller);
    int operator_fd = take("Desk", desk, 0);
    CHECK(dup2(client, 3) == 3 && dup2(operator_fd, 4) == 4);
    close(client);
    close(operator_fd);
    char *const args[] = {node, entry, base, NULL};
    char *const clean[] = {"PATH=/usr/bin:/bin", "NODE_NO_WARNINGS=1", NULL};
    execve(node, args, clean);
    return 1;
}

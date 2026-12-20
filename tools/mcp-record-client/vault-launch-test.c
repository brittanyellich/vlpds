// Offline macOS check. No filesystem socket, account or job creation.
#define main reader_main
#include "vault-launch.c"
#undef main

int main(void) {
    int pair[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    CHECK(matches_peer(pair[0], geteuid()));
    CHECK(!matches_peer(pair[1], geteuid() + 1));
    CHECK(!matches_peer(-1, geteuid()));
    close(pair[0]);
    close(pair[1]);
    return 0;
}

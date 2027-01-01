// SPDX-License-Identifier: MIT
// Loopback generator for interval_kernel_lab.py. Keep sending after an
// intentional nft drop so the kernel counters cover the entire observation.
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc != 2 || strcmp(argv[1], "800") ||
        access("/.proxy-guard-test-root", F_OK) || access("/etc/pgvm-fixture", F_OK))
        return 1;
    const struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(32105)
    };
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || bind(fd, (const struct sockaddr *)&addr, sizeof(addr))) return 2;
    struct timespec tick;
    if (clock_gettime(CLOCK_MONOTONIC, &tick)) return 3;
    for (unsigned sequence = 0; ; ++sequence) {
        ssize_t n = sendto(fd, &sequence, sizeof(sequence), 0,
                           (const struct sockaddr *)&addr, sizeof(addr));
        if (n != sizeof(sequence)) {
            if (n >= 0 || (errno != EPERM && errno != EACCES)) return 4;
            fprintf(stderr, "dropped %u (%d)\n", sequence, errno);
        }
        unsigned received;
        while (recv(fd, &received, sizeof(received), MSG_DONTWAIT) > 0) {}
        tick.tv_nsec += 1250000;
        if (tick.tv_nsec >= 1000000000) {
            tick.tv_nsec -= 1000000000;
            ++tick.tv_sec;
        }
        int rc;
        do { rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &tick, NULL); }
        while (rc == EINTR);
        if (rc) return 5;
    }
}

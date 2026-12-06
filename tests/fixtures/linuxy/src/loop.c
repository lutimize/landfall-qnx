/* Fixture: a small Linux-flavoured event loop. epoll_wait( in a comment is ignored. */
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <linux/limits.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#include "platform.h"

static char table[262144];          /* file scope: not on the stack */

#ifdef __linux__
#include <sys/inotify.h>
static int watch(const char *p) { return inotify_add_watch(inotify_init1(0), p, 0); }
#endif

int timerfd_create(int clockid, int flags);

int run(void)
{
    char scratch[1048576];          /* 1 MiB on the stack */
    const char *msg = "epoll_wait( inside a string is ignored";
    int ep = epoll_create1(0);
    int ev = eventfd(0, 0);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int fd = open("/proc/self/exe", O_PATH);
    int t = timerfd_create(1, 0);
    if (fork() == 0) { _exit(0); }
    struct epoll_event out[8];
    epoll_wait(ep, out, 8, -1);
    (void)scratch; (void)msg; (void)ev; (void)s; (void)fd; (void)t;
    return table[0];
}

char shared_buf[131072];            /* file scope, not static: still not on the stack */
struct frame { unsigned char payload[131072]; };   /* struct member */

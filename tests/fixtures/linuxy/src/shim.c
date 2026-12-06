/* The project ships its own timerfd_create, so it is not reported. */
int timerfd_create(int clockid, int flags)
{
    (void)clockid; (void)flags;
    return -1;
}

#if defined(__linux__)
#  define PLATFORM "linux"
#elif defined(__APPLE__)
#  define PLATFORM "mac"
#else
#  error "Unsupported platform"
#endif

#ifdef _WIN32
#  error "This platform needs the Win32 port"
#endif

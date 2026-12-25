/* Command execution sinks (CWE-78 provenance). */
#include "sink.h"

int system(const char *cmd)
{
    (void)cmd;
    return 0;
}

void *popen(const char *cmd, const char *mode)
{
    (void)cmd;
    (void)mode;
    return (void *)0;
}

int execve(const char *path, char *const argv[], char *const envp[])
{
    (void)path;
    (void)argv;
    (void)envp;
    return 0;
}

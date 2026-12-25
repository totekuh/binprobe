/* Command injection provenance — CWE-78 test cases.
 * system/popen/execve: command arg checked for non-constant origins. */
#include "../sink.h"

/* Variable command from function parameter. Finding expected. */
E2E_CASE long pos_system_param(char *cmd)
{
    return system(cmd);
}

/* Variable command built from recv return. Finding expected. */
E2E_CASE long pos_system_recv(int fd)
{
    char *buf = malloc(256);
    recv(fd, buf, 256, 0);
    return system(buf);
}

/* Deep chain: read into buffer, snprintf into cmd, popen. Finding expected. */
E2E_CASE long pos_popen_deep_chain(int fd)
{
    char *path = malloc(128);
    char *cmd = malloc(256);
    read(fd, path, 128);
    snprintf(cmd, 256, "cat %s", path);
    return (long)popen(cmd, "r");
}

/* Chain killed: memset overwrites buffer between snprintf and system. */
E2E_CASE long neg_cmd_chain_killed(int fd)
{
    char cmd[128];
    char *path = malloc(128);
    read(fd, path, 128);
    snprintf(cmd, 128, "cat %s", path);
    memset(cmd, 0, 128);
    return system(cmd);
}

/* Partial overwrite: single byte does not kill chain. Finding expected. */
E2E_CASE long pos_cmd_chain_partial(int fd)
{
    char cmd[128];
    char *path = malloc(128);
    read(fd, path, 128);
    snprintf(cmd, 128, "cat %s", path);
    cmd[0] = '/';
    return system(cmd);
}

/* Conditional memset does not kill chain (bug 8.4b). Finding expected. */
E2E_CASE long pos_cmd_conditional_memset(int fd, int flag)
{
    char cmd[128];
    char *path = malloc(128);
    read(fd, path, 128);
    snprintf(cmd, 128, "cat %s", path);
    if (flag)
        memset(cmd, 0, 128);
    return system(cmd);
}

/* Constant string command. No finding expected. */
E2E_CASE long neg_system_constant(void)
{
    return system("ls -la /tmp");
}

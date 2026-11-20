#ifndef SP_LOG_H
#define SP_LOG_H
#include <syslog.h>
/* printf() formats into a buffer and is fatal in WebContent; syslog(3) is
   proven safe from the loader. */
#define sp_log(fmt, ...) syslog(LOG_NOTICE, fmt, ##__VA_ARGS__)
#endif

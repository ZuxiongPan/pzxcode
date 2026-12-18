#ifndef _DCONF_H_
#define _DCONF_H_

#define ARMD_VERSION "1.1.0"

#define Success 0
#define Fail -1

#define EPOLL_EVENTS 256
#define COMPREC_HTABLE_SIZE 19U

#define TASK_QUEUE_SIZE (512 * 1024)
#define WORKER_MAXNUM 4
#define MONITOR_INTERVAL_SEC 3  // 3s interval

// a mailbox holds the tasks that arrived while its component was busy. they
// keep their pool slot reserved, so an unbounded depth lets one slow component
// starve the shared pool and make unrelated components fail to enqueue too
#define COMP_MAILBOX_MAXCNT 32U
#define ONCE_DTIMER_MAXCNT 128
#define LINUX_PAGE_SIZE 4096U

// UNIX_PATH_MAX in linux is 108 
#define UDS_PATH "/var/armd.sock"
#define SOCK_PROTO_DEBUG_TARGET "debug"
#define LISTENED_CLIENT_NUM 2
#define CLIENT_MAXNUM 5
#define TCP_PORT 8888
#define INPUT_EVENT_DEVICE "/dev/input/event0"

#endif

#ifndef _SOCK_PROTO_H_
#define _SOCK_PROTO_H_

/* srcid is the component that can reach the caller: the request is forwarded
 * with it as source, so whoever handles the command posts its answer back to it
 * with reply_msgid. the routed request always uses MSGID_INPUT_SOCKET */
int sock_proto_handle_input(unsigned int srcid, unsigned int reply_msgid,
    unsigned int data_size, const char *data);

#endif

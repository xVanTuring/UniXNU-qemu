/* SPDX-License-Identifier: MIT */
/*
 * fp_dead_xpc.h -- Shared helper for synthesizing a cancelled, dead-queue
 * anonymous XPC client connection when FairPlay Mach services are absent.
 *
 * Kept in a standalone header so both compat/AppleAuthStoreCompat.mm and the
 * host Darwin regression test (tests/test_fp_dead_xpc.m) exercise the exact
 * same production implementation.
 */
#ifndef UNIXNU_APPLE_AUTH_STORE_FP_DEAD_XPC_H
#define UNIXNU_APPLE_AUTH_STORE_FP_DEAD_XPC_H

#include <dispatch/dispatch.h>
#include <xpc/xpc.h>

#ifdef __cplusplus
extern "C" {
#endif

static inline dispatch_queue_t
rw_fp_dead_xpc_queue(void)
{
	static dispatch_queue_t s_dead_q = NULL;
	static dispatch_once_t s_once;
	dispatch_once(&s_once, ^{
		s_dead_q = dispatch_queue_create("org.unixnu.fp-dead-xpc", DISPATCH_QUEUE_SERIAL);
	});
	return s_dead_q;
}

/*
 * Synthesize a cancelled client xpc_connection_t backed by an anonymous
 * listener torn down on a dedicated private serial background queue.
 *
 * Never attach a caller-supplied target queue (especially
 * dispatch_get_main_queue()) to either the listener or the dead client:
 * on Darwin, calling xpc_connection_send_message_with_reply_sync() on the
 * main thread against a connection targeting the main queue deterministically
 * deadlocks libdispatch (_dispatch_mach_send_and_wait_for_reply -> mach_msg2_trap)
 * with peer == <self>.
 *
 * Setting a no-op event handler and cancelling client (without resuming it,
 * preserving the caller's initial resume/activate balance) guarantees:
 *   - send_message_with_reply_sync() returns XPC_ERROR_CONNECTION_INVALID
 *     immediately on both main and background threads (even when the caller
 *     omits xpc_connection_set_event_handler()).
 *   - send_message_with_reply() delivers XPC_ERROR_CONNECTION_INVALID async.
 *   - Any event handler installed by the caller before resume()/activate()
 *     still receives XPC_ERROR_CONNECTION_INVALID on the private queue.
 */
static inline XPC_RETURNS_RETAINED xpc_connection_t
rw_fp_create_dead_xpc_client(void)
{
	dispatch_queue_t dead_q = rw_fp_dead_xpc_queue();
	xpc_connection_t client = NULL;
	xpc_connection_t listener = xpc_connection_create(NULL, dead_q);
	if (listener != NULL) {
		xpc_endpoint_t ep = xpc_endpoint_create(listener);
		if (ep != NULL) {
			client = xpc_connection_create_from_endpoint(ep);
			if (client != NULL) {
				if (dead_q != NULL) {
					xpc_connection_set_target_queue(client, dead_q);
				}
				xpc_connection_set_event_handler(client, ^(xpc_object_t ev) {
					(void)ev;
				});
				xpc_connection_cancel(client);
			}
#if !OS_OBJECT_USE_OBJC || !__has_feature(objc_arc)
			xpc_release(ep);
#endif
		}
		xpc_connection_set_event_handler(listener, ^(xpc_object_t ev) {
			(void)ev;
		});
		xpc_connection_cancel(listener);
		xpc_connection_resume(listener);
#if !OS_OBJECT_USE_OBJC || !__has_feature(objc_arc)
		xpc_release(listener);
#endif
	}
	return client;
}

#ifdef __cplusplus
}
#endif

#ifdef __OBJC__
#import <objc/message.h>
#import <objc/runtime.h>

/*
 * Tear down an anonymous NSXPCListener and its paired client NSXPCConnection
 * on the dedicated private serial background queue without resuming conn
 * (preserving the caller's resume/activate balance).
 *
 * Resuming the invalidated listener ensures its Mach receive right is torn
 * down promptly on dead_q rather than remaining unresumed inside the caller
 * process where a synchronous NSXPCConnection send on the main thread can
 * deadlock against self.
 */
static inline void
rw_fp_finalize_dead_nsxpc(id listener, id conn)
{
	dispatch_queue_t dead_q = rw_fp_dead_xpc_queue();
	SEL s_set_q = sel_registerName("_setQueue:");
	SEL s_inv = sel_registerName("invalidate");
	SEL s_resume = sel_registerName("resume");
	if (dead_q != NULL) {
		if (listener != nil && [listener respondsToSelector:s_set_q]) {
			((void (*)(id, SEL, dispatch_queue_t))objc_msgSend)(listener, s_set_q, dead_q);
		}
		if (conn != nil && [conn respondsToSelector:s_set_q]) {
			((void (*)(id, SEL, dispatch_queue_t))objc_msgSend)(conn, s_set_q, dead_q);
		}
	}
	if (listener != nil && [listener respondsToSelector:s_inv]) {
		((void (*)(id, SEL))objc_msgSend)(listener, s_inv);
	}
	if (listener != nil && [listener respondsToSelector:s_resume]) {
		((void (*)(id, SEL))objc_msgSend)(listener, s_resume);
	}
	if (conn != nil && [conn respondsToSelector:s_inv]) {
		((void (*)(id, SEL))objc_msgSend)(conn, s_inv);
	}
}
#endif /* __OBJC__ */

#endif /* UNIXNU_APPLE_AUTH_STORE_FP_DEAD_XPC_H */

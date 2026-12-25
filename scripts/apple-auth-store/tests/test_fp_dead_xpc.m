// SPDX-License-Identifier: MIT
// Live Darwin host regression test for compat/fp_dead_xpc.h
// (rw_fp_create_dead_xpc_client used by hook_fp_xpc_create_mach).
//
// Uses a 2-second SIGALRM watchdog so any self-IPC deadlock fails loudly with
// exit code 142 instead of hanging CI.
#import <Foundation/Foundation.h>
#include <assert.h>
#include <dispatch/dispatch.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <xpc/xpc.h>

#include "../compat/fp_dead_xpc.h"

@protocol RWTestDeadProto
- (void)ping:(void (^)(NSString *))reply;
@end

static uint64_t
now_ms(void)
{
	struct timespec ts;
	assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void
on_watchdog_alarm(int sig)
{
	(void)sig;
	const char msg[] = "FAIL: DEADLOCKED (SIGALRM fired after 2s)\n";
	(void)write(STDERR_FILENO, msg, sizeof(msg) - 1u);
	_exit(142);
}

static void
test_main_thread_sync_with_main_queue_caller(void)
{
	/* Simulate hook_fp_xpc_create_mach() ignoring caller's targetq=dispatch_get_main_queue(). */
	dispatch_queue_t caller_targetq = dispatch_get_main_queue();
	(void)caller_targetq;

	uint64_t t0 = now_ms();
	xpc_connection_t c = rw_fp_create_dead_xpc_client();
	assert(c != NULL);
	xpc_connection_set_event_handler(c, ^(xpc_object_t ev) {
		(void)ev;
	});
	xpc_connection_resume(c);
	xpc_object_t msg = xpc_dictionary_create(NULL, NULL, 0);
	xpc_object_t r = xpc_connection_send_message_with_reply_sync(c, msg);
	uint64_t dt = now_ms() - t0;
	assert(r == XPC_ERROR_CONNECTION_INVALID);
	assert(dt < 50u);
	printf("PASS main_thread_sync: CONNECTION_INVALID in %llums\n", (unsigned long long)dt);
}

static void
test_main_thread_sync_without_caller_ev_handler(void)
{
	uint64_t t0 = now_ms();
	xpc_connection_t c = rw_fp_create_dead_xpc_client();
	assert(c != NULL);
	xpc_connection_resume(c);
	xpc_object_t msg = xpc_dictionary_create(NULL, NULL, 0);
	xpc_object_t r = xpc_connection_send_message_with_reply_sync(c, msg);
	uint64_t dt = now_ms() - t0;
	assert(r == XPC_ERROR_CONNECTION_INVALID);
	assert(dt < 50u);
	printf("PASS main_thread_sync_no_ev: CONNECTION_INVALID in %llums\n", (unsigned long long)dt);
}

static void
test_main_thread_activate_and_suspend_resume(void)
{
	uint64_t t0 = now_ms();
	xpc_connection_t c1 = rw_fp_create_dead_xpc_client();
	assert(c1 != NULL);
	xpc_connection_set_event_handler(c1, ^(xpc_object_t ev) { (void)ev; });
	xpc_connection_activate(c1);
	xpc_object_t msg1 = xpc_dictionary_create(NULL, NULL, 0);
	assert(xpc_connection_send_message_with_reply_sync(c1, msg1) == XPC_ERROR_CONNECTION_INVALID);

	xpc_connection_t c2 = rw_fp_create_dead_xpc_client();
	assert(c2 != NULL);
	xpc_connection_set_event_handler(c2, ^(xpc_object_t ev) { (void)ev; });
	xpc_connection_suspend(c2);
	xpc_connection_resume(c2);
	xpc_connection_resume(c2);
	xpc_object_t msg2 = xpc_dictionary_create(NULL, NULL, 0);
	assert(xpc_connection_send_message_with_reply_sync(c2, msg2) == XPC_ERROR_CONNECTION_INVALID);
	uint64_t dt = now_ms() - t0;
	assert(dt < 50u);
	printf("PASS activate_and_suspend_resume: CONNECTION_INVALID in %llums\n", (unsigned long long)dt);
}

static void
test_bg_thread_sync_while_main_blocked(void)
{
	uint64_t t0 = now_ms();
	__block xpc_object_t r = NULL;
	dispatch_semaphore_t sem = dispatch_semaphore_create(0);
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
		xpc_connection_t c = rw_fp_create_dead_xpc_client();
		assert(c != NULL);
		xpc_connection_set_event_handler(c, ^(xpc_object_t ev) { (void)ev; });
		xpc_connection_resume(c);
		xpc_object_t msg = xpc_dictionary_create(NULL, NULL, 0);
		r = xpc_connection_send_message_with_reply_sync(c, msg);
		dispatch_semaphore_signal(sem);
	});
	long rc = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 1000LL * NSEC_PER_MSEC));
	uint64_t dt = now_ms() - t0;
	assert(rc == 0);
	assert(r == XPC_ERROR_CONNECTION_INVALID);
	assert(dt < 50u);
	printf("PASS bg_thread_sync: CONNECTION_INVALID in %llums\n", (unsigned long long)dt);
}

static void
test_async_send_with_reply_and_event_handler(void)
{
	uint64_t t0 = now_ms();
	__block bool got_reply_invalid = false;
	__block bool got_ev_invalid = false;
	dispatch_semaphore_t sem_reply = dispatch_semaphore_create(0);
	dispatch_semaphore_t sem_ev = dispatch_semaphore_create(0);
	dispatch_queue_t reply_q = dispatch_queue_create("org.unixnu.test-reply", DISPATCH_QUEUE_SERIAL);

	xpc_connection_t c = rw_fp_create_dead_xpc_client();
	assert(c != NULL);
	xpc_connection_set_event_handler(c, ^(xpc_object_t ev) {
		if (ev == XPC_ERROR_CONNECTION_INVALID) {
			got_ev_invalid = true;
			dispatch_semaphore_signal(sem_ev);
		}
	});
	xpc_connection_resume(c);
	xpc_object_t msg = xpc_dictionary_create(NULL, NULL, 0);
	xpc_connection_send_message_with_reply(c, msg, reply_q, ^(xpc_object_t r) {
		got_reply_invalid = (r == XPC_ERROR_CONNECTION_INVALID);
		dispatch_semaphore_signal(sem_reply);
	});

	assert(dispatch_semaphore_wait(sem_reply, dispatch_time(DISPATCH_TIME_NOW, 1000LL * NSEC_PER_MSEC)) == 0);
	assert(dispatch_semaphore_wait(sem_ev, dispatch_time(DISPATCH_TIME_NOW, 1000LL * NSEC_PER_MSEC)) == 0);
	uint64_t dt = now_ms() - t0;
	assert(got_reply_invalid);
	assert(got_ev_invalid);
	assert(dt < 50u);
	printf("PASS async_reply_and_ev_handler: CONNECTION_INVALID in %llums\n", (unsigned long long)dt);
}

static void
test_stress_loop(void)
{
	uint64_t t0 = now_ms();
	for (int i = 0; i < 200; i++) {
		@autoreleasepool {
			xpc_connection_t c = rw_fp_create_dead_xpc_client();
			assert(c != NULL);
			xpc_connection_set_event_handler(c, ^(xpc_object_t ev) { (void)ev; });
			xpc_connection_resume(c);
			xpc_object_t msg = xpc_dictionary_create(NULL, NULL, 0);
			xpc_object_t r = xpc_connection_send_message_with_reply_sync(c, msg);
			assert(r == XPC_ERROR_CONNECTION_INVALID);
		}
	}
	uint64_t dt = now_ms() - t0;
	printf("PASS stress_200: 200/200 CONNECTION_INVALID in %llums\n", (unsigned long long)dt);
}

static void
test_nsxpc_dead_listener_sync_main_thread(void)
{
	uint64_t t0 = now_ms();

	/* Full hook_fp_xpc_init_mach() teardown path (both listener and conn). */
	NSXPCListener *l1 = [NSXPCListener anonymousListener];
	NSXPCListenerEndpoint *ep1 = [l1 endpoint];
	NSXPCConnection *c1 = [[NSXPCConnection alloc] initWithListenerEndpoint:ep1];
	rw_fp_finalize_dead_nsxpc(l1, c1);
	c1.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(RWTestDeadProto)];
	[c1 resume];
	__block NSInteger err1 = 0;
	id p1 = [c1 synchronousRemoteObjectProxyWithErrorHandler:^(NSError *err) {
		err1 = err.code;
	}];
	[p1 ping:^(NSString *s) { (void)s; }];
	assert(err1 == 4099);

	/*
	 * Listener-only teardown path: previously deadlocked on main thread when
	 * listener was invalidated without setting dead_q and resuming it.
	 */
	NSXPCListener *l2 = [NSXPCListener anonymousListener];
	NSXPCListenerEndpoint *ep2 = [l2 endpoint];
	NSXPCConnection *c2 = [[NSXPCConnection alloc] initWithListenerEndpoint:ep2];
	rw_fp_finalize_dead_nsxpc(l2, nil);
	c2.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(RWTestDeadProto)];
	[c2 resume];
	__block NSInteger err2 = 0;
	id p2 = [c2 synchronousRemoteObjectProxyWithErrorHandler:^(NSError *err) {
		err2 = err.code;
	}];
	[p2 ping:^(NSString *s) { (void)s; }];
	assert(err2 == 4099);

	uint64_t dt = now_ms() - t0;
	assert(dt < 200u);
	printf("PASS nsxpc_dead_listener_sync: err1=%ld err2=%ld in %llums\n",
	    (long)err1, (long)err2, (unsigned long long)dt);
}

int
main(void)
{
	assert(signal(SIGALRM, on_watchdog_alarm) != SIG_ERR);
	alarm(2);

	test_main_thread_sync_with_main_queue_caller();
	test_main_thread_sync_without_caller_ev_handler();
	test_main_thread_activate_and_suspend_resume();
	test_bg_thread_sync_while_main_blocked();
	test_async_send_with_reply_and_event_handler();
	test_stress_loop();
	test_nsxpc_dead_listener_sync_main_thread();

	alarm(0);
	printf("test_fp_dead_xpc: ALL PASSED\n");
	return 0;
}

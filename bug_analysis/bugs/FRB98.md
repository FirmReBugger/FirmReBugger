---
bug_id: FRB98
binary: loramac
mcu: STM32WLE5JC
cwes: [CWE-362, CWE-664]
benchmarks: [FirmBench, FirmBenchX]
status: confirmed
summary: Two threads that start the deferred log-processing timer concurrently can both run k_timer_start, whose abort and re-add are not atomic, so the timer is linked into the timeout list twice and sys_clock_announce later follows a NULL list pointer.
---

# Bug Description

`z_log_msg_post_finalize` starts `log_process_thread_timer` with `k_timer_start` whenever its atomic increment of the buffered-message count returns zero. The logging thread decrements that count as it drains messages, so after a drain a second producer can observe zero and start the timer again while an earlier `k_timer_start` on the same timer has not finished.

`k_timer_start` first calls `z_abort_timeout` and then `z_add_timeout`, each under its own lock acquisition. If a thread is preempted after the abort but before `z_add_timeout` takes the timeout lock, another thread can abort and re-add the timer in the meantime. When the first thread resumes, `z_add_timeout` appends a node that is already the tail of `timeout_list`: the append makes the node's `next` and `prev` point to itself. The next `sys_clock_announce` unlinks the expired timer through this self-reference, leaving the list head pointing at the cleared node, and the following iteration dereferences its NULL `prev` pointer in `remove_timeout`.

The preemption needs only an interrupt that readies another thread between the two calls, so the corruption is reachable with ordinary concurrent logging and crashes the kernel's timer handling.

// SPDX-License-Identifier: GPL-2.0-only
#include <linux/anon_inodes.h>
#include <linux/build_bug.h>
#include <linux/cred.h>
#include <linux/file.h>
#include <linux/kref.h>
#include <linux/hrtimer.h>
#include <linux/kvm_host.h>
#include <linux/futex.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/xarray.h>

#include <trace/events/kvm.h>

#define KVM_EXEC_SUPPORTED_FEATURES \
	(KVM_EXEC_FEATURE_BASE_OBJECTS | KVM_EXEC_FEATURE_INTRA_VM_CHAIN | \
	 KVM_EXEC_FEATURE_CROSS_VM_CHAIN | KVM_EXEC_FEATURE_DYNAMIC_DISPATCH | \
	 KVM_EXEC_FEATURE_SYNC_EXITS | KVM_EXEC_FEATURE_ASYNC_PIO_WRITE | \
	 KVM_EXEC_FEATURE_RETURN_KICK | KVM_EXEC_FEATURE_LIFECYCLE_STATE | \
	 KVM_EXEC_FEATURE_EXACT_INTERRUPT | \
	 KVM_EXEC_FEATURE_INTERRUPT_PUBLICATION | \
	 KVM_EXEC_FEATURE_LOCAL_APIC_DELIVERY | \
	 KVM_EXEC_FEATURE_NOTIFICATION_RING | \
	 KVM_EXEC_FEATURE_ASYNC_PIO_HANDOFF | \
	 KVM_EXEC_FEATURE_PIO_WRITE_GATE | \
	 KVM_EXEC_FEATURE_HANDOFF_ENTRY_OBSERVATION | \
	 KVM_EXEC_FEATURE_TSC_TIMING | \
	 KVM_EXEC_FEATURE_INTERRUPT_RESULT | KVM_EXEC_FEATURE_PORTABLE_EXITS | \
	 KVM_EXEC_FEATURE_COMMAND_WAIT | KVM_EXEC_FEATURE_RESUME_HALT | \
	 KVM_EXEC_FEATURE_MAPPED_HALT | KVM_EXEC_FEATURE_WAIT_CONTINUE)

/*
 * A consumed output builds on these negotiated mechanisms: KVM completes the
 * output through the capsule's native completion.  Mapped output is optional:
 * without it a capsule's other outputs return to its runner, which can then
 * sleep in the dispatcher while the capsule waits at a consumed output.
 */
#define KVM_EXEC_CONSUMED_OUTPUT_REQUIRED \
	(KVM_EXEC_FEATURE_DYNAMIC_DISPATCH | KVM_EXEC_FEATURE_PORTABLE_EXITS)

static_assert(sizeof(struct kvm_exec_consumed_output_status) == 64);
static_assert(sizeof(struct kvm_exec_consumed_output_waiter) == 64);
static_assert(offsetof(struct kvm_exec_consumed_output_status, failed_selection) == 40);
static_assert(offsetof(struct kvm_exec_consumed_output_status, failed_status) == 56);
static_assert(offsetof(struct kvm_exec_consumed_output_waiter, wake_word) == 8);
static_assert(offsetof(struct kvm_exec_consumed_output_waiter, wake_address) == 16);
static_assert(KVM_EXEC_CAPSULE_CONSUMED_STATUS_OFFSET ==
	      KVM_EXEC_CAPSULE_ENTRY_CONTROL_SIZE);
static_assert(KVM_EXEC_CAPSULE_ENTRY_CONTROL_SIZE ==
	      KVM_EXEC_CAPSULE_CONTROL_SIZE +
	      sizeof(struct kvm_exec_entry_progress) +
	      sizeof(struct kvm_exec_entry_observation));
static_assert(KVM_EXEC_CAPSULE_CONSUMED_WAITER_OFFSET ==
	      KVM_EXEC_CAPSULE_CONSUMED_STATUS_OFFSET + 64);
static_assert(KVM_EXEC_CAPSULE_CONSUMED_CONTROL_SIZE ==
	      KVM_EXEC_CAPSULE_CONSUMED_WAITER_OFFSET + 64);
/* The sleeping word sits on the KVM-written progress line of the header. */
static_assert(offsetof(struct kvm_exec_dispatch_header, dispatcher_state) ==
	      2 * 64 + 7 * sizeof(__u64));

struct kvm_exec_domain;
struct kvm_exec_executor;
struct kvm_exec_notification_runner;

struct kvm_exec_pending_interrupt {
	u64 sequence;
	u64 capsule_id;
	u64 lifecycle_generation;
	u32 vector;
	u32 flags;
	u32 delivery;
};

struct kvm_exec_interrupt_request {
	u64 domain_generation;
	u64 executor_generation;
	u64 request_sequence;
	u64 capsule_id;
	u64 lifecycle_generation;
	u64 correlation_cookie;
	u32 vector;
	u32 flags;
	u32 requested_delivery;
};

struct kvm_exec_interrupt_outcome {
	int result;
	u32 status;
	u32 actual_delivery;
	bool retain_halt_armed;
	u64 accepted_tsc;
	u64 publication_started_tsc;
};

static void
kvm_exec_interrupt_outcome_finish(struct kvm_exec_interrupt_outcome *outcome,
				  int result)
{
	outcome->result = result;
	if (outcome->status)
		return;

	switch (result) {
	case 0:
		outcome->status = KVM_EXEC_INTERRUPT_RESULT_ACCEPTED;
		break;
	case -EAGAIN:
		outcome->status = KVM_EXEC_INTERRUPT_RESULT_RETRY_BOUNDARY;
		break;
	case -ESTALE:
	case -ENOENT:
		outcome->status = KVM_EXEC_INTERRUPT_RESULT_STALE;
		break;
	case -EBUSY:
		outcome->status = KVM_EXEC_INTERRUPT_RESULT_BUSY;
		break;
	default:
		outcome->status = KVM_EXEC_INTERRUPT_RESULT_FAILED;
		break;
	}
}

static bool kvm_exec_delivery_uses_local_apic(u32 delivery)
{
	return delivery == KVM_EXEC_INTERRUPT_DELIVERY_LOCAL_APIC_KICK ||
	       delivery == KVM_EXEC_INTERRUPT_DELIVERY_POSTED;
}

struct kvm_exec_exit_state {
	u64 sequence;
	u64 async_executor_generation;
	u64 address;
	u64 data_offset;
	u32 count;
	u32 len;
	u32 reason;
	u16 run_flags;
	u8 direction;
	u8 data[8];
	bool payload_valid;
	bool completion_pending;
	bool async_request_pending;
	bool async_completion_ready;
	bool async_entry_authorized;
	bool async_reentry_required;
};

struct kvm_exec_entry_record {
	struct kvm_exec_entry_state state;
	u64 revision;
	u64 executor_generation;
	u64 command_sequence;
	u64 applied_groups;
	u32 phase;
	int error;
	bool authorized;
	/*
	 * REGISTERED_ENTRY_FPU: the capsule's validated legacy FPU image, written
	 * under domain->lock only while no entry is admitted and read when a
	 * SET_ENTRY naming it is admitted.  Cleared with the lifecycle.
	 */
	bool fpu_registered;
	u8 registered_fpu[416];
};

/* Allocated at attachment only for the negotiated portable protocol. */
struct kvm_exec_portable_state {
	struct kvm_exec_capsule_status *control;
	u64 revision;
	u64 boundary_epoch;
	u64 request_epoch;
	u64 accepted_sequence;
	u64 resolved_sequence;
	/* Rare exit classes retain immutable native metadata here. */
	u8 metadata[256];
	struct kvm_exec_capsule_response response;
	struct kvm_exec_native_completion native_completion;
	struct kvm_exec_entry_record *entry;
	bool service_pending;
	bool blocked;
	/*
	 * KVM_EXEC_FEATURE_CONSUMED_OUTPUT, under domain->lock.  consumed_sequence is
	 * also read by end waiters through READ_ONCE().
	 */
	wait_queue_head_t consumed_wait;
	u64 consumed_sequence;
	/* The capsule boundary epoch at its last consumed output. */
	u64 consumed_epoch;
	struct {
		u32 value;
		u16 port;
		u8 width;
	} consumed[KVM_EXEC_CONSUMED_OUTPUTS_MAX];
	u8 nr_consumed;
	/* The registration the last consumed output matched. */
	u8 consumed_index;
	bool consumed_registered;
	/* Outputs are consumed, and commands held, only inside an entry scope. */
	bool consumed_entry_scoped;
	/* A SET_ENTRY command applied, and no output was consumed since. */
	bool entry_scope_open;
	/* It consumed an output: no entry until a command selects it again. */
	bool at_consumed_output;
	/* Detach or domain stop: end waiters return. */
	bool consumed_cancelled;
	/*
	 * KVM_EXEC_FEATURE_CONSUMED_OUTPUT_WAKE, under domain->lock; end waiters read
	 * it through READ_ONCE().
	 */
	u64 wake_sequence;
	/*
	 * The entry image that opened the last closed entry scope.  The consumed output
	 * observes it: its applied phase needs no separate observation before
	 * the capsule's next image, so entry scopes can be chained.
	 */
	u64 consumed_entry_executor;
	u64 consumed_entry_command;
};

struct kvm_exec_capsule {
	struct kvm_exec_domain *domain;
	struct file *vcpu_file;
	struct kvm_vcpu *vcpu;
	struct kvm_exec_executor *owner;
	u64 capsule_id;
	u64 lifecycle_generation;
	u64 next_exit_sequence;
	struct kvm_exec_exit_state exit;
	atomic_t block_reason;
	/* Exclusive execution gives these statistics one writer at a time. */
	u32 last_cpu;
	u64 run_count;
	atomic64_t exit_count;
	atomic64_t halt_count;
	atomic64_t wake_count;
	u64 runtime_cycles;
	u32 trace_refs;
	/* Written under domain->lock, also observed by vCPU-mutex-only getters. */
	bool running;
	struct kvm_exec_portable_state *portable;
};

/*
 * Fields are grouped by writer, each group on its own cache lines: a thread
 * that wakes the dispatcher reads the first group on every kick, and must not
 * miss on it because the dispatcher wrote a neighbouring word.
 */
struct kvm_exec_executor {
	/* Fixed after creation, apart from the lifetime count and list links. */
	struct kref kref;
	u32 requested_cpu;
	u32 flags;
	bool listed;
	struct kvm_exec_domain *domain;
	void *dispatch_region;
	u64 generation;
	u64 cookie;
	struct list_head node;

	/* Written by threads that kick or wake the dispatcher. */
	wait_queue_head_t dispatch_wait ____cacheline_aligned_in_smp;
	atomic64_t kick_epoch;
	atomic64_t return_kick_epoch;
	/* Boundary returns: honored where no selected entry waits to enter. */
	atomic64_t boundary_return_epoch;

	/* Written by the dispatcher. */
	/* Serializes commands submitted through this executor fd. */
	struct mutex run_lock ____cacheline_aligned_in_smp;
	/* Serializes cancellation against the command apply point. */
	spinlock_t dispatch_lock;
	/* Protects the exact interrupt request independently of domain->lock. */
	spinlock_t interrupt_lock;
	/* Published with rcu_assign_pointer() under domain->lock. */
	struct kvm_exec_capsule __rcu *current_capsule;
	u64 consumed_return_kick_epoch;
	u64 consumed_boundary_return_epoch;
	/* BOUNDARY_REQUEST: the header counter value last honored. */
	u64 consumed_boundary_request;
	/*
	 * Written under domain->lock by mapped-exit publication and by a return
	 * kick that lands behind that publication; read with READ_ONCE() outside
	 * the lock by the immediate handoff check.  A stale read there only makes
	 * the dispatcher decline the immediate path and reach the same coalescing
	 * decision under the lock at the top of its loop.
	 */
	u64 mapped_boundary_return_kick_epoch;
	bool gated_command_waiting;
	u64 command_head;
	u64 completion_tail;
	u64 exit_request_tail;
	u64 exit_completion_head;
	u64 return_count;
	u64 corruption_count;
	/* run_lock makes these statistics single-writer. */
	u32 last_cpu;
	u64 run_count;
	atomic64_t switch_count;
	atomic64_t release_count;
	atomic64_t rejected_count;
	atomic64_t cancelled_count;
	atomic64_t exit_count;
	atomic64_t failure_count;
	u64 runtime_cycles;
	u64 last_dispatch_sequence;
	u64 inflight_sequence;
	u64 cancel_sequence;
	u64 last_terminal_sequence;
	u16 last_terminal_status;
	/* Exact applied command whose target has not attempted entry yet. */
	u64 pending_entry_sequence;
	u64 pending_entry_capsule_id;
	u64 pending_entry_lifecycle_generation;
	u32 pending_entry_timing_slot;
	/* Ownership-changing command awaiting its target's first entry. */
	u64 pending_handoff_entry_sequence;
	u64 pending_handoff_entry_capsule_id;
	u64 pending_handoff_entry_lifecycle_generation;
	u32 pending_handoff_entry_timing_slot;
	u64 pending_interrupt_sequence;
	u64 pending_interrupt_capsule_id;
	u64 pending_interrupt_lifecycle_generation;
	u64 last_interrupt_sequence;
	u64 interrupt_queued_count;
	u64 interrupt_applied_count;
	u64 interrupt_delivery_count;
	u64 interrupt_vector_queued_count;
	u64 interrupt_forced_kick_count;
	u64 interrupt_handler_delivery_count;
	u64 interrupt_eoi_count;
	u64 interrupt_coalesced_count;
	u64 interrupt_rejection_count;
	u64 interrupt_posted_count;
	u64 interrupt_posted_coalesced_count;
	u64 interrupt_posted_root_rejection_count;
	u64 interrupt_posted_boundary_state_rejection_count;
	u64 interrupt_posted_inactive_rejection_count;
	u64 interrupt_posted_stale_rejection_count;
	u64 interrupt_posted_disarmed_count;
	u64 interrupt_posted_superseded_count;
	u64 interrupt_posted_target_exit_count;
	u64 interrupt_posted_target_exit_baseline;
	u64 last_interrupt_accepted_ns;
	u64 last_interrupt_delivered_ns;
	u64 last_interrupt_accepted_tsc;
	u64 last_interrupt_delivered_tsc;
	u32 last_interrupt_delivery;
	u32 pending_interrupt_vector;
	u32 pending_interrupt_flags;
	u32 pending_interrupt_delivery;
	bool pending_interrupt_arch_queued;
	u64 retained_halt_capsule_id;
	u64 retained_halt_lifecycle_generation;
	u64 last_request_sequence;
	u32 last_interrupt_notification_cpu;
	bool pending_interrupt_handler_observed;
	/*
	 * WAIT_CONTINUE: wait_wake_sequence at the current capsule's previous
	 * wait boundary or selection. Written under the domain lock; the poll
	 * before a report reads it without, as a hint.
	 */
	u64 wait_wake_seen;
};

struct kvm_exec_notification_runner {
	struct kref kref;
	struct kvm_exec_domain *domain;
	void *region;
	/* Serializes entry to the long-running runner ioctl. */
	struct mutex run_lock;
	/* Protects runner lifecycle flags and state. */
	spinlock_t state_lock;
	wait_queue_head_t wait;
	u64 generation;
	u64 cookie;
	atomic64_t heartbeat;
	atomic64_t consumed_count;
	atomic64_t completed_count;
	atomic64_t full_count;
	atomic64_t malformed_count;
	atomic64_t stale_count;
	atomic64_t high_watermark;
	atomic64_t return_count;
	u64 runner_tid;
	u32 requested_cpu;
	atomic_t observed_cpu;
	u32 state;
	int last_error;
	bool listed;
	bool running;
	bool drain_requested;
	bool stop_requested;
	bool full_observed;
};

struct kvm_exec_domain {
	/*
	 * Read by every ioctl and dispatcher pass; written only by creation,
	 * configuration and lifecycle changes.  Keep words that a running
	 * dispatcher writes out of this group.
	 */
	struct kref kref;
	u32 interrupt_delivery;
	struct mm_struct *mm;
	const struct cred *cred;
	u64 generation;
	u64 negotiated_features;
	u32 max_capsules;
	u32 max_executors;
	struct kvm_exec_notification_runner *notification_runner;
	bool interrupt_delivery_configured;
	bool paused;
	bool stopping;
	u32 control_stride;
	void *control_region;
	size_t control_region_size;

	/* Protects object maps, ownership, lifecycle state, and counts. */
	struct mutex lock ____cacheline_aligned_in_smp;
	struct xarray capsules;
	struct list_head executors;
	u32 nr_capsule_slots;
	u32 nr_attached;
	u32 nr_executors;
	atomic_t active_runs;
	wait_queue_head_t drain_wait;
};

/*
 * executor->current_capsule is published under domain->lock and read either
 * under that mutex through kvm_exec_current_capsule(), which asserts it, or,
 * in kvm_exec_run_trace()'s per-step loop, against executor->run_lock, which
 * excludes the writer there and is named at the site.
 *
 * No grace period is needed before freeing a capsule.  Capsule memory is
 * released at exactly two places: the attach error path, which frees a capsule
 * that was never published, and kvm_exec_domain_free(), the domain's final
 * kref drop.  Detach clears vcpu and vcpu_file but leaves the object in
 * domain->capsules.  Every reader reaches the field through an executor that
 * holds a domain reference, so a published capsule outlives all of them.
 */
static struct kvm_exec_capsule *
kvm_exec_current_capsule(struct kvm_exec_executor *executor)
{
	return rcu_dereference_protected(executor->current_capsule,
					 lockdep_is_held(&executor->domain->lock));
}

static bool kvm_exec_consumed_output_negotiated(struct kvm_exec_domain *domain)
{
	return domain->negotiated_features & KVM_EXEC_FEATURE_CONSUMED_OUTPUT;
}

static bool kvm_exec_consumed_wake_negotiated(struct kvm_exec_domain *domain)
{
	return domain->negotiated_features & KVM_EXEC_FEATURE_CONSUMED_OUTPUT_WAKE;
}

static bool kvm_exec_consumed_futex_negotiated(struct kvm_exec_domain *domain)
{
	return domain->negotiated_features & KVM_EXEC_FEATURE_CONSUMED_OUTPUT_FUTEX;
}

static bool kvm_exec_boundary_request_negotiated(struct kvm_exec_domain *domain)
{
	return domain->negotiated_features & KVM_EXEC_FEATURE_BOUNDARY_REQUEST;
}

static bool kvm_exec_sleep_state_negotiated(struct kvm_exec_domain *domain)
{
	return domain->negotiated_features &
		(KVM_EXEC_FEATURE_CONSUMED_OUTPUT | KVM_EXEC_FEATURE_COMMAND_WAIT |
		 KVM_EXEC_FEATURE_HARDWARE_WAIT);
}

static bool kvm_exec_consumed_registered(struct kvm_exec_capsule *capsule)
{
	return capsule && capsule->portable && capsule->portable->consumed_registered;
}

static bool kvm_exec_entry_scope_open(struct kvm_exec_capsule *capsule)
{
	return kvm_exec_consumed_registered(capsule) && capsule->portable->entry_scope_open;
}

static struct kvm_exec_consumed_output_status *
kvm_exec_consumed_status(struct kvm_exec_capsule *capsule)
{
	return (void *)capsule->portable->control + KVM_EXEC_CAPSULE_CONSUMED_STATUS_OFFSET;
}

static struct kvm_exec_consumed_output_waiter *
kvm_exec_consumed_waiter(struct kvm_exec_capsule *capsule)
{
	return (void *)capsule->portable->control + KVM_EXEC_CAPSULE_CONSUMED_WAITER_OFFSET;
}

/*
 * CONSUMED_OUTPUT_FUTEX: wake a futex waiter of the capsule's end.  Bump the wake
 * word, which the waiter reads before it rechecks its conditions and sleeps
 * only while unchanged, then wake the user address it registered.  Both are
 * user-written words of the control record: a wrong address only fails the
 * wake or wakes another futex of the same process, since a private futex
 * wake is keyed by current->mm, which domain access requires to be the
 * domain's.  futex_wake orders the bump before its check for waiters.
 */
static void kvm_exec_wake_consumed_futex(struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_consumed_output_waiter *waiter = kvm_exec_consumed_waiter(capsule);
	u64 address;

	if (!kvm_exec_consumed_futex_negotiated(capsule->domain))
		return;
	atomic_inc((atomic_t *)&waiter->wake_word);
	address = READ_ONCE(waiter->wake_address);
	if (address)
		futex_wake_private_u32((u32 __user *)(unsigned long)address, INT_MAX);
}

/*
 * Implicit gating: while a capsule's entry scope is open, an exact command
 * naming it as expected current waits at the ring head for the capsule's next
 * consumed output, as an armed output gate waits for its output.
 * SKIP_CONSUMED_OUTPUT closes the scope explicitly instead; an explicit gate
 * on such a capsule is rejected by the consumer.  A command that continues
 * the open scope itself (the same capsule without a new entry image, such as
 * CONTINUE_ENTRY after an interrupted entry) is not held: it would wait for
 * its own output.  A capsule whose outputs are not entry scoped never opens a
 * scope; only gated commands naming one of its outputs wait.
 */
static bool kvm_exec_entry_scope_holds(struct kvm_exec_capsule *source,
				      const struct kvm_exec_command *command)
{
	/* The source may be absent; only an open entry scope holds anything. */
	if (!kvm_exec_entry_scope_open(source))
		return false;
	if (command->target_capsule_id == source->capsule_id &&
	    !(command->flags & KVM_EXEC_CMD_F_SET_ENTRY))
		return false;
	return !(command->flags & (KVM_EXEC_CMD_F_SKIP_CONSUMED_OUTPUT |
				   KVM_EXEC_CMD_F_PIO_WRITE_GATE)) &&
	       source->capsule_id == command->expected_current_id &&
	       source->lifecycle_generation == command->expected_current_generation;
}

/* The consumed output a gated command names, or -1. */
static int kvm_exec_named_consumed_output(struct kvm_exec_capsule *capsule,
					  const struct kvm_exec_command *command)
{
	struct kvm_exec_portable_state *portable;
	u8 i;

	if (!(command->flags & KVM_EXEC_CMD_F_PIO_WRITE_GATE) ||
	    !kvm_exec_consumed_registered(capsule) ||
	    capsule->portable->consumed_entry_scoped)
		return -1;
	portable = capsule->portable;
	for (i = 0; i < portable->nr_consumed; i++) {
		if (portable->consumed[i].port == command->gate_port &&
		    portable->consumed[i].width == command->gate_width &&
		    portable->consumed[i].value == command->gate_value)
			return i;
	}
	return -1;
}

/*
 * A published-output gate may name an epoch only as its target's guard, and
 * never against a source whose outputs are consumed only inside an entry
 * scope: that scope already holds every command naming the source.
 */
static bool kvm_exec_published_gate_valid(struct kvm_exec_domain *domain,
					  struct kvm_exec_capsule *source,
					  const struct kvm_exec_command *command)
{
	return (domain->negotiated_features & KVM_EXEC_FEATURE_PIO_WRITE_GATE) &&
	       !(kvm_exec_consumed_registered(source) &&
		 source->portable->consumed_entry_scoped) &&
	       ((command->flags & KVM_EXEC_CMD_F_GUARDED_TARGET) || !command->reserved);
}

/*
 * The capsule boundary epoch a gated command's consumed output must follow.
 * A command that also guards its target uses reserved for that guard and
 * names no epoch: it applies at the output its source waits at, as a gate on
 * a published output applies at its source's output.
 */
static u64 kvm_exec_at_output_epoch(const struct kvm_exec_command *command)
{
	return command->flags & KVM_EXEC_CMD_F_GUARDED_TARGET ? 0 : command->reserved;
}

/*
 * A gated command waits for one exact output of its expected-current capsule.
 * The capsule's registration, not the command, says what happens to that
 * output: a consumed output is completed by KVM and the command applies at the
 * consumption; any other output is published as an asynchronous PIO request
 * and the command applies at the publication (output-gated handoff).
 */
enum kvm_exec_gate_output {
	KVM_EXEC_GATE_PUBLISHED,
	KVM_EXEC_GATE_NOT_CONSUMED,
	KVM_EXEC_GATE_CONSUMED,
};

/*
 * Classify a gated command's output with one lookup.  A gate on a consumed
 * output is satisfied only while the capsule waits at the output the command
 * names, consumed after the capsule boundary epoch the command carries.  An
 * output consumed at or before that epoch, or another registered output,
 * never satisfies it.
 */
static enum kvm_exec_gate_output
kvm_exec_gate_output(struct kvm_exec_capsule *capsule,
		     const struct kvm_exec_command *command)
{
	struct kvm_exec_portable_state *portable;
	int named = kvm_exec_named_consumed_output(capsule, command);

	if (named < 0)
		return KVM_EXEC_GATE_PUBLISHED;
	portable = capsule->portable;
	return portable->at_consumed_output && portable->consumed_index == named &&
	       portable->consumed_epoch > kvm_exec_at_output_epoch(command) ?
	       KVM_EXEC_GATE_CONSUMED : KVM_EXEC_GATE_NOT_CONSUMED;
}

/*
 * Whether a gate still waits: on a consumed output not yet reached, or as a
 * valid gate on a published output.
 */
static bool kvm_exec_gate_waits(struct kvm_exec_domain *domain,
				struct kvm_exec_capsule *source,
				const struct kvm_exec_command *command)
{
	switch (kvm_exec_gate_output(source, command)) {
	case KVM_EXEC_GATE_PUBLISHED:
		return kvm_exec_published_gate_valid(domain, source, command);
	case KVM_EXEC_GATE_NOT_CONSUMED:
		return true;
	default:
		return false;
	}
}

/*
 * Whether the consumer may apply a gate: its source waits at the consumed
 * output, or it is a valid gate on a published output.
 */
static bool kvm_exec_gate_applies(struct kvm_exec_domain *domain,
				  struct kvm_exec_capsule *source,
				  const struct kvm_exec_command *command)
{
	switch (kvm_exec_gate_output(source, command)) {
	case KVM_EXEC_GATE_PUBLISHED:
		return kvm_exec_published_gate_valid(domain, source, command);
	case KVM_EXEC_GATE_CONSUMED:
		return true;
	default:
		return false;
	}
}

/* Wake the capsule's end waiter after a lifecycle change ends its wait. */
static void kvm_exec_cancel_consumed_waiters(struct kvm_exec_capsule *capsule)
{
	if (!capsule->portable)
		return;
	WRITE_ONCE(capsule->portable->consumed_cancelled, true);
	wake_up_all(&capsule->portable->consumed_wait);
	kvm_exec_wake_consumed_futex(capsule);
}

static bool kvm_exec_portable_advance(struct kvm_exec_capsule *capsule);
static void kvm_exec_publish_capsule_status(struct kvm_exec_capsule *capsule);
static void kvm_exec_notify_failed_selection(struct kvm_exec_executor *executor,
					     const struct kvm_exec_command *command,
					     u32 status);

static bool kvm_exec_entry_pending(struct kvm_exec_capsule *capsule)
{
	return capsule->portable &&
	       READ_ONCE(capsule->portable->native_completion.entry_pending);
}

/*
 * A capsule that waits at a consumed output, has not run since and owes
 * nothing: neither a dispatcher return nor a switch away changes anything an
 * entry could start from, so both keep its boundary epoch and a guarded
 * selection prepared after that output stays valid.  Only a registered output
 * puts a capsule there, so other capsules always advance.
 */
static bool kvm_exec_consumed_settled(struct kvm_exec_capsule *capsule)
{
	return kvm_exec_consumed_registered(capsule) &&
	       capsule->portable->at_consumed_output &&
	       !capsule->portable->service_pending &&
	       !kvm_exec_entry_pending(capsule);
}

static void kvm_exec_publish_entry(struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_entry_record *entry = capsule->portable->entry;
	struct kvm_exec_entry_progress *progress =
		(void *)capsule->portable->control + KVM_EXEC_CAPSULE_CONTROL_SIZE;

	/* The domain lock or exclusive running ownership serializes this writer. */
	if (entry->revision > U64_MAX - 2) {
		WRITE_ONCE(progress->revision, U64_MAX);
		return;
	}
	WRITE_ONCE(progress->revision, entry->revision + 1);
	/* Invalidate the old snapshot before changing any progress word. */
	smp_wmb();
	WRITE_ONCE(progress->executor_generation, entry->executor_generation);
	WRITE_ONCE(progress->command_sequence, entry->command_sequence);
	WRITE_ONCE(progress->lifecycle_generation, capsule->lifecycle_generation);
	WRITE_ONCE(progress->boundary_epoch, capsule->portable->boundary_epoch);
	WRITE_ONCE(progress->exit_sequence, capsule->exit.sequence);
	WRITE_ONCE(progress->phase, entry->phase);
	WRITE_ONCE(progress->error, entry->error);
	WRITE_ONCE(progress->applied_groups, entry->applied_groups);
	entry->revision += 2;
	/* Pairs with the ticket observer's acquire snapshot revision. */
	smp_store_release(&progress->revision, entry->revision);
}

static bool kvm_exec_entry_unobserved(struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_entry_record *entry;
	struct kvm_exec_entry_observation *observation;

	if (!capsule->portable || !capsule->portable->entry)
		return false;
	entry = capsule->portable->entry;
	if (READ_ONCE(entry->phase) == KVM_EXEC_ENTRY_PHASE_NONE)
		return false;
	if (kvm_exec_entry_pending(capsule))
		return true;
	if (capsule->portable->consumed_entry_command == entry->command_sequence &&
	    capsule->portable->consumed_entry_executor == entry->executor_generation)
		return false;
	observation = (void *)capsule->portable->control +
		KVM_EXEC_CAPSULE_CONTROL_SIZE + sizeof(struct kvm_exec_entry_progress);
	/* Pairs with command-sequence release publication by the ticket owner. */
	if (smp_load_acquire(&observation->command_sequence) != entry->command_sequence)
		return true;
	/* Sequences are executor-local; a new executor word also publishes observation. */
	return smp_load_acquire(&observation->executor_generation) != entry->executor_generation ||
	       READ_ONCE(observation->lifecycle_generation) != capsule->lifecycle_generation;
}

static void kvm_exec_free_capsule(struct kvm_exec_capsule *capsule)
{
	if (!capsule)
		return;
	if (capsule->portable)
		kfree(capsule->portable->entry);
	kfree(capsule->portable);
	kfree(capsule);
}

static void kvm_exec_portable_release(struct kvm_exec_capsule *capsule)
{
	if (!capsule->portable)
		return;
	if (!kvm_exec_consumed_settled(capsule))
		kvm_exec_portable_advance(capsule);
	if (kvm_exec_entry_pending(capsule)) {
		capsule->portable->entry->authorized = false;
		kvm_exec_publish_entry(capsule);
	}
	/* A later guarded selection needs this epoch even without pending I/O. */
	kvm_exec_publish_capsule_status(capsule);
}

static void kvm_exec_set_current_capsule(struct kvm_exec_executor *executor,
					 struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_dispatch_header *header = executor->dispatch_region;

	lockdep_assert_held(&executor->domain->lock);
	/* WAIT_CONTINUE counts advances from a new capsule's selection. */
	if ((executor->domain->negotiated_features & KVM_EXEC_FEATURE_WAIT_CONTINUE) &&
	    capsule != rcu_access_pointer(executor->current_capsule))
		WRITE_ONCE(executor->wait_wake_seen,
			   smp_load_acquire(&header->wait_wake_sequence));
	rcu_assign_pointer(executor->current_capsule, capsule);
}

static atomic64_t kvm_exec_domain_generation = ATOMIC64_INIT(0);
static atomic64_t kvm_exec_executor_generation = ATOMIC64_INIT(0);
static atomic64_t kvm_exec_notification_generation = ATOMIC64_INIT(0);

static const struct file_operations kvm_exec_domain_fops;
static const struct file_operations kvm_exec_executor_fops;
static const struct file_operations kvm_exec_notification_fops;

static void kvm_exec_interrupt_clear_retained_halt(
	struct kvm_exec_executor *executor);
static void
kvm_exec_interrupt_abort_capsule(struct kvm_exec_executor *executor,
				 struct kvm_exec_capsule *capsule,
				 bool superseded);
static void kvm_exec_interrupt_abort(struct kvm_exec_executor *executor,
				     bool superseded);
static bool
kvm_exec_interrupt_snapshot(struct kvm_exec_executor *executor,
			    struct kvm_exec_pending_interrupt *interrupt);

static struct kvm_exec_dispatch_header *
kvm_exec_dispatch_header(struct kvm_exec_executor *executor)
{
	return executor->dispatch_region;
}

static bool kvm_exec_tsc_timing_enabled(struct kvm_exec_executor *executor)
{
	return executor->domain->negotiated_features &
	       KVM_EXEC_FEATURE_TSC_TIMING;
}

static size_t kvm_exec_dispatch_region_size(struct kvm_exec_executor *executor)
{
	if (executor->domain->negotiated_features & KVM_EXEC_FEATURE_ENTRY_STATE_X86)
		return KVM_EXEC_ENTRY_STATE_MMAP_SIZE;
	return kvm_exec_tsc_timing_enabled(executor) ?
		KVM_EXEC_TSC_TIMING_MMAP_SIZE : KVM_EXEC_DISPATCH_MMAP_SIZE;
}

static struct kvm_exec_tsc_timing_header *
kvm_exec_tsc_timing_header(struct kvm_exec_executor *executor)
{
	return executor->dispatch_region + KVM_EXEC_TSC_TIMING_OFFSET;
}

/*
 * The dispatch header keeps KVM-written and userspace-written ring state on
 * separate 64-byte lines so that neither side's stores invalidate a line the
 * other side polls.  Pin the placement so that a field added to the wrong line
 * fails the build instead of reappearing as cross-core coherence traffic.
 */
#define KVM_EXEC_DISPATCH_LINE(index) ((index) * 64UL)
static_assert(sizeof(struct kvm_exec_dispatch_header) ==
	      KVM_EXEC_DISPATCH_LINE(8));
static_assert(sizeof(struct kvm_exec_dispatch_header) <=
	      KVM_EXEC_DISPATCH_COMMAND_OFFSET);
static_assert(offsetof(struct kvm_exec_dispatch_header, completion_tail) ==
	      KVM_EXEC_DISPATCH_LINE(1));
static_assert(offsetof(struct kvm_exec_dispatch_header, exit_request_tail) ==
	      KVM_EXEC_DISPATCH_LINE(1) + 8);
static_assert(offsetof(struct kvm_exec_dispatch_header, command_head) ==
	      KVM_EXEC_DISPATCH_LINE(2));
static_assert(offsetof(struct kvm_exec_dispatch_header, exit_completion_head) ==
	      KVM_EXEC_DISPATCH_LINE(2) + 8);
static_assert(offsetof(struct kvm_exec_dispatch_header,
		       kernel_corruption_count) == KVM_EXEC_DISPATCH_LINE(3));
static_assert(offsetof(struct kvm_exec_dispatch_header, last_entry_ns) ==
	      KVM_EXEC_DISPATCH_LINE(4));
static_assert(offsetof(struct kvm_exec_dispatch_header, command_tail) ==
	      KVM_EXEC_DISPATCH_LINE(5));
static_assert(offsetof(struct kvm_exec_dispatch_header, exit_completion_tail) ==
	      KVM_EXEC_DISPATCH_LINE(5) + 8);
static_assert(offsetof(struct kvm_exec_dispatch_header, boundary_return_request) ==
	      KVM_EXEC_DISPATCH_LINE(5) + 16);
static_assert(offsetof(struct kvm_exec_dispatch_header, dispatcher_doorbell) ==
	      KVM_EXEC_DISPATCH_LINE(5) + 24);
static_assert(offsetof(struct kvm_exec_dispatch_header, completion_head) ==
	      KVM_EXEC_DISPATCH_LINE(6));
static_assert(offsetof(struct kvm_exec_dispatch_header, exit_request_head) ==
	      KVM_EXEC_DISPATCH_LINE(6) + 8);
static_assert(offsetof(struct kvm_exec_dispatch_header, wait_wake_sequence) ==
	      KVM_EXEC_DISPATCH_LINE(6) + 16);
static_assert(offsetof(struct kvm_exec_dispatch_header, wait_continue_count) ==
	      KVM_EXEC_DISPATCH_LINE(4) + 16);

static void kvm_exec_dispatch_init(struct kvm_exec_executor *executor)
{
	struct kvm_exec_dispatch_header *header;
	struct kvm_exec_tsc_timing_header *timing;

	if (!executor->dispatch_region)
		return;
	header = kvm_exec_dispatch_header(executor);
	header->abi_version = KVM_EXEC_DISPATCH_ABI_VERSION;
	header->region_size = KVM_EXEC_DISPATCH_MMAP_SIZE;
	header->command_offset = KVM_EXEC_DISPATCH_COMMAND_OFFSET;
	header->completion_offset = KVM_EXEC_DISPATCH_COMPLETION_OFFSET;
	header->command_entries = KVM_EXEC_DISPATCH_RING_ENTRIES;
	header->completion_entries = KVM_EXEC_DISPATCH_RING_ENTRIES;
	header->command_entry_size = sizeof(struct kvm_exec_command);
	header->completion_entry_size = sizeof(struct kvm_exec_completion);
	header->exit_request_offset = KVM_EXEC_EXIT_REQUEST_OFFSET;
	header->exit_completion_offset = KVM_EXEC_EXIT_COMPLETION_OFFSET;
	header->exit_request_entries = KVM_EXEC_DISPATCH_RING_ENTRIES;
	header->exit_completion_entries = KVM_EXEC_DISPATCH_RING_ENTRIES;
	header->exit_request_entry_size = sizeof(struct kvm_exec_exit_request);
	header->exit_completion_entry_size =
		sizeof(struct kvm_exec_exit_completion);
	if (!kvm_exec_tsc_timing_enabled(executor))
		return;

	timing = kvm_exec_tsc_timing_header(executor);
	timing->abi_version = KVM_EXEC_TSC_TIMING_ABI_VERSION;
	timing->region_size = KVM_EXEC_TSC_TIMING_REGION_SIZE;
	timing->command_timing_offset = KVM_EXEC_TSC_COMMAND_TIMING_OFFSET;
	timing->exit_timing_offset = KVM_EXEC_TSC_EXIT_TIMING_OFFSET;
	timing->command_entries = KVM_EXEC_DISPATCH_RING_ENTRIES;
	timing->exit_entries = KVM_EXEC_DISPATCH_RING_ENTRIES;
	timing->command_entry_size = sizeof(struct kvm_exec_command_timing);
	timing->exit_entry_size = sizeof(struct kvm_exec_exit_timing);
}

bool __weak kvm_arch_vcpu_exec_domain_supported(struct kvm_vcpu *vcpu)
{
	return false;
}

u64 __weak kvm_arch_exec_host_tsc(void)
{
	return 0;
}

u64 __weak kvm_arch_exec_host_tsc_accounting(void)
{
	return 0;
}

u64 __weak kvm_arch_exec_tsc_delta_to_ns(u64 cycles)
{
	return 0;
}

bool __weak kvm_arch_vcpu_exec_completion_pending(struct kvm_vcpu *vcpu)
{
	return false;
}

bool __weak kvm_arch_vcpu_exec_copy_pio_data(struct kvm_vcpu *vcpu,
					     void *data, size_t len)
{
	return false;
}

void __weak kvm_arch_vcpu_exec_write_pio_data(struct kvm_vcpu *vcpu,
					   const void *data, size_t len)
{
}

bool __weak kvm_arch_vcpu_exec_portable_supported(struct kvm_vcpu *vcpu)
{
	return false;
}

int __weak kvm_arch_vcpu_exec_validate_entry(struct kvm_vcpu *vcpu,
					    const struct kvm_exec_entry_state *state)
{
	return -EOPNOTSUPP;
}

int __weak kvm_arch_vcpu_exec_apply_entry(struct kvm_vcpu *vcpu,
					 const struct kvm_exec_entry_state *state)
{
	return -EOPNOTSUPP;
}

u64 __weak kvm_arch_exec_supported_features(void)
{
	return 0;
}

int __weak kvm_arch_exec_monitor(const void *line)
{
	return -EOPNOTSUPP;
}

void __weak kvm_arch_exec_mwait(void)
{
}

int __weak kvm_arch_vcpu_exec_inject_interrupt(struct kvm_vcpu *vcpu,
					       u32 vector)
{
	return -EOPNOTSUPP;
}

bool __weak kvm_arch_vcpu_exec_direct_pending(struct kvm_vcpu *vcpu,
					      u32 vector)
{
	return false;
}

void __weak kvm_arch_vcpu_exec_cancel_direct(struct kvm_vcpu *vcpu, u32 vector)
{
}

int __weak
kvm_arch_vcpu_exec_configure_interrupt_delivery(struct kvm_vcpu *vcpu,
						 u32 delivery, bool enable)
{
	return -EOPNOTSUPP;
}

int __weak
kvm_arch_vcpu_exec_queue_local_apic_interrupt(struct kvm_vcpu *vcpu,
					       u32 vector, bool *coalesced)
{
	return -EOPNOTSUPP;
}

void __weak
kvm_arch_vcpu_exec_cancel_local_apic_interrupt(struct kvm_vcpu *vcpu,
					       u32 vector)
{
}

int __weak
kvm_arch_vcpu_exec_queue_posted_interrupt(struct kvm_vcpu *vcpu,
					    u32 vector, bool *coalesced)
{
	return -EOPNOTSUPP;
}

bool __weak
kvm_arch_vcpu_exec_posted_interrupt_active(struct kvm_vcpu *vcpu)
{
	return false;
}

u64 __weak
kvm_arch_vcpu_exec_posted_notification_exits(struct kvm_vcpu *vcpu)
{
	return 0;
}

static u64 kvm_exec_next_generation(atomic64_t *counter)
{
	u64 generation = atomic64_inc_return(counter);

	if (!generation)
		generation = atomic64_inc_return(counter);
	return generation;
}

u64 kvm_exec_supported_features(void)
{
	u64 features = KVM_EXEC_SUPPORTED_FEATURES |
		       kvm_arch_exec_supported_features();

	/* A consumed output completes through the portable native completion. */
	if (features & KVM_EXEC_FEATURE_ENTRY_STATE_X86)
		features |= KVM_EXEC_FEATURE_CONSUMED_OUTPUT |
			    KVM_EXEC_FEATURE_CONSUMED_OUTPUT_WAKE |
			    KVM_EXEC_FEATURE_CONSUMED_OUTPUT_FUTEX |
			    KVM_EXEC_FEATURE_BOUNDARY_REQUEST |
			    KVM_EXEC_FEATURE_REGISTERED_ENTRY_FPU;
	return features;
}

static int kvm_exec_domain_access(struct kvm_exec_domain *domain)
{
	if (domain->mm != current->mm)
		return -EIO;
	if (domain->cred != current_cred())
		return -EACCES;
	return 0;
}

bool kvm_exec_domain_vcpu_ioctl_allowed(struct kvm_vcpu *vcpu,
					unsigned int ioctl)
{
	struct kvm_exec_capsule *capsule = vcpu->exec_capsule;

	if (!capsule)
		return false;
	/* kvm_vcpu_ioctl() already serializes KVM_INTERRUPT with vCPU entry. */
	if (ioctl == KVM_INTERRUPT)
		return true;
	if (READ_ONCE(capsule->running))
		return false;

	/* The vCPU mutex excludes native continuation and entry during reads.
	 * Service stays pending: inspection neither responds nor retires I/O.
	 */
	if ((capsule->domain->negotiated_features &
	     KVM_EXEC_FEATURE_INSPECTION_X86) && capsule->portable &&
	    READ_ONCE(capsule->portable->service_pending) &&
	    !kvm_exec_domain_access(capsule->domain)) {
		switch (ioctl) {
		case KVM_GET_REGS:
		case KVM_GET_FPU:
		case KVM_GET_SREGS:
		case KVM_TRANSLATE:
			return true;
		}
	}

	return READ_ONCE(capsule->domain->paused) &&
	       !READ_ONCE(capsule->exit.completion_pending) &&
	       !READ_ONCE(capsule->exit.async_request_pending) &&
	       !READ_ONCE(capsule->exit.async_completion_ready) &&
	       !kvm_exec_entry_unobserved(capsule) &&
	       (!capsule->portable ||
		!READ_ONCE(capsule->portable->service_pending));
}

void kvm_exec_domain_vcpu_ioctl_complete(struct kvm_vcpu *vcpu,
					 unsigned int ioctl, long result)
{
	struct kvm_exec_capsule *capsule = vcpu->exec_capsule;

	if (!capsule || ioctl != KVM_INTERRUPT || result)
		return;
	if (!(capsule->domain->negotiated_features &
	      KVM_EXEC_FEATURE_LIFECYCLE_STATE))
		return;
	if (atomic_cmpxchg(&capsule->block_reason, KVM_EXEC_BLOCK_HLT,
			   KVM_EXEC_BLOCK_NONE) == KVM_EXEC_BLOCK_HLT)
		atomic64_inc(&capsule->wake_count);
}

bool kvm_exec_domain_vcpu_exit_on_hlt(struct kvm_vcpu *vcpu)
{
	struct kvm_exec_capsule *capsule = READ_ONCE(vcpu->exec_capsule);

	/*
	 * An attached lifecycle-aware capsule must reach the dispatcher on HLT
	 * even with an in-kernel LAPIC. Otherwise kvm_vcpu_run() sleeps inside
	 * the old capsule, hiding BLOCKED_HLT from the VMM and preventing exact
	 * ownership commands from being consumed. Retained-interrupt HLT is
	 * still handled by the dispatcher's existing retained-halt protocol.
	 */
	if (capsule && (capsule->domain->negotiated_features &
		       KVM_EXEC_FEATURE_LIFECYCLE_STATE))
		return true;

	return capsule &&
	       READ_ONCE(capsule->exit.completion_pending) &&
	       READ_ONCE(capsule->exit.async_completion_ready) &&
	       READ_ONCE(capsule->exit.async_entry_authorized) &&
	       !READ_ONCE(capsule->exit.async_reentry_required);
}

static int kvm_exec_vcpu_run(struct kvm_exec_capsule *capsule,
			     u64 *runtime_cycles)
{
	u64 start_tsc = kvm_arch_exec_host_tsc_accounting();
	int ret;

	if (capsule->portable) {
		capsule->portable->native_completion.attempted = false;
		capsule->portable->native_completion.entry_attempted = false;
	}
	ret = kvm_vcpu_run(capsule->vcpu);
	*runtime_cycles = kvm_arch_exec_host_tsc_accounting() - start_tsc;
	return ret;
}

static int kvm_exec_vcpu_complete_only(struct kvm_exec_capsule *capsule,
				       u64 *runtime_cycles)
{
	struct kvm_vcpu *vcpu = capsule->vcpu;
	u8 immediate_exit;
	int ret;

	lockdep_assert_held(&vcpu->mutex);
	/* x86 finishes userspace I/O before checking immediate_exit. */
	immediate_exit = READ_ONCE(vcpu->run->immediate_exit);
	WRITE_ONCE(vcpu->run->immediate_exit, 1);
	ret = kvm_exec_vcpu_run(capsule, runtime_cycles);
	WRITE_ONCE(vcpu->run->immediate_exit, immediate_exit);
	return ret;
}

int kvm_exec_vcpu_apply_entry(struct kvm_vcpu *vcpu)
{
	struct kvm_exec_capsule *capsule = vcpu->exec_capsule;
	struct kvm_exec_entry_record *entry = capsule->portable->entry;
	int ret;

	/* Admission retained the image; running ownership excludes every writer. */
	if (signal_pending(current) || READ_ONCE(vcpu->run->immediate_exit) ||
	    READ_ONCE(capsule->domain->paused) || READ_ONCE(capsule->domain->stopping) ||
	    kvm_test_request(KVM_REQ_EXEC_DOMAIN_EXIT, vcpu))
		return -EINTR;
	if (WARN_ON_ONCE(!entry->authorized))
		return -EIO;
	if (entry->revision > U64_MAX - 4)
		return -EOVERFLOW;
	capsule->portable->native_completion.entry_attempted = true;
	ret = kvm_arch_vcpu_exec_apply_entry(vcpu, &entry->state);
	if (!ret) {
		entry->applied_groups = entry->state.groups;
		WRITE_ONCE(entry->phase, KVM_EXEC_ENTRY_PHASE_APPLIED);
	} else {
		WRITE_ONCE(entry->phase, ret == -ECANCELED ?
			   KVM_EXEC_ENTRY_PHASE_BLOCKED : KVM_EXEC_ENTRY_PHASE_FAILED);
	}
	entry->error = ret;
	entry->authorized = false;
	WRITE_ONCE(capsule->portable->native_completion.entry_pending, false);
	kvm_exec_publish_entry(capsule);
	return ret;
}

static void kvm_exec_entry_after_run(struct kvm_exec_capsule *capsule,
				    int result, bool valid_exit)
{
	struct kvm_exec_entry_record *entry;
	struct kvm_exec_native_completion *native;

	if (!kvm_exec_entry_pending(capsule))
		return;
	entry = capsule->portable->entry;
	native = &capsule->portable->native_completion;
	entry->authorized = false;
	entry->error = result;
	if ((native->attempted && native->fault) ||
	    (valid_exit && capsule->portable->blocked)) {
		entry->phase = KVM_EXEC_ENTRY_PHASE_BLOCKED;
		native->entry_pending = false;
	} else if (valid_exit && capsule->portable->service_pending) {
		entry->phase = KVM_EXEC_ENTRY_PHASE_NEEDS_SERVICE;
	} else if (result == -EINTR || result == -EAGAIN) {
		entry->phase = KVM_EXEC_ENTRY_PHASE_INTERRUPTED;
	} else {
		entry->phase = KVM_EXEC_ENTRY_PHASE_FAILED;
		native->entry_pending = false;
		capsule->portable->blocked = true;
	}
	kvm_exec_publish_entry(capsule);
	kvm_exec_publish_capsule_status(capsule);
}

static void kvm_exec_account_run(struct kvm_exec_executor *executor,
				 struct kvm_exec_capsule *capsule, u32 cpu,
				 u64 runtime_cycles)
{
	WRITE_ONCE(capsule->last_cpu, cpu);
	WRITE_ONCE(capsule->run_count, READ_ONCE(capsule->run_count) + 1);
	WRITE_ONCE(capsule->runtime_cycles,
		   READ_ONCE(capsule->runtime_cycles) + runtime_cycles);
	WRITE_ONCE(executor->last_cpu, cpu);
	WRITE_ONCE(executor->run_count, READ_ONCE(executor->run_count) + 1);
	WRITE_ONCE(executor->runtime_cycles,
		   READ_ONCE(executor->runtime_cycles) + runtime_cycles);
}

static void kvm_exec_account_exit(struct kvm_exec_executor *executor,
				  struct kvm_exec_capsule *capsule,
				  u32 exit_reason)
{
	if (!(capsule->domain->negotiated_features &
	      KVM_EXEC_FEATURE_LIFECYCLE_STATE))
		return;
	atomic64_inc(&capsule->exit_count);
	atomic64_inc(&executor->exit_count);
	if (exit_reason == KVM_EXIT_HLT) {
		atomic_set(&capsule->block_reason, KVM_EXEC_BLOCK_HLT);
		atomic64_inc(&capsule->halt_count);
	} else {
		atomic_set(&capsule->block_reason, KVM_EXEC_BLOCK_VMM_EXIT);
	}
}

static bool kvm_exec_has_pending_exit_locked(struct kvm_exec_domain *domain)
{
	struct kvm_exec_capsule *capsule;
	unsigned long index;

	xa_for_each(&domain->capsules, index, capsule) {
		if (capsule->vcpu &&
		    (capsule->exit.completion_pending ||
		     capsule->exit.async_request_pending ||
		     capsule->exit.async_completion_ready ||
		     kvm_exec_entry_unobserved(capsule) ||
		     (capsule->portable && capsule->portable->service_pending)))
			return true;
	}
	return false;
}

static bool kvm_exec_control_valid(struct kvm_exec_domain_control *control)
{
	return control->size == sizeof(*control) && !control->flags &&
	       !memchr_inv(control->reserved, 0, sizeof(control->reserved));
}

/* Publication precedes the doorbell store. A hardware waiter either observes
 * the publication on its post-MONITOR readiness recheck or is woken by the
 * store to its monitored wake line. Linux waiters keep their waitqueue wake.
 */
static void kvm_exec_notify_dispatcher(struct kvm_exec_executor *executor)
{
	if (executor->domain->negotiated_features & KVM_EXEC_FEATURE_HARDWARE_WAIT) {
		struct kvm_exec_dispatch_header *header =
			kvm_exec_dispatch_header(executor);

		smp_mb();
		WRITE_ONCE(header->dispatcher_doorbell,
			   READ_ONCE(header->dispatcher_doorbell) + 1);
	}
	wake_up_interruptible(&executor->dispatch_wait);
}

static void kvm_exec_kick_running_locked(struct kvm_exec_domain *domain)
{
	struct kvm_exec_capsule *capsule;
	struct kvm_exec_executor *executor;
	unsigned long index;

	list_for_each_entry(executor, &domain->executors, node)
		kvm_exec_notify_dispatcher(executor);

	xa_for_each(&domain->capsules, index, capsule) {
		if (!capsule->vcpu || !capsule->running)
			continue;
		kvm_make_request(KVM_REQ_EXEC_DOMAIN_EXIT, capsule->vcpu);
		/* Break KVM's halt wait so x86 can consume the exit request. */
		kvm_make_request(KVM_REQ_UNBLOCK, capsule->vcpu);
		kvm_vcpu_kick(capsule->vcpu);
	}
}

static void kvm_exec_release_ownership_locked(struct kvm_exec_domain *domain)
{
	struct kvm_exec_executor *executor;
	struct kvm_exec_capsule *capsule;
	unsigned long index;

	list_for_each_entry(executor, &domain->executors, node) {
		kvm_exec_interrupt_abort(executor, false);
		kvm_exec_set_current_capsule(executor, NULL);
	}
	xa_for_each(&domain->capsules, index, capsule) {
		if (!capsule->running) {
			capsule->owner = NULL;
			kvm_exec_portable_release(capsule);
			atomic_cmpxchg(&capsule->block_reason,
				       KVM_EXEC_BLOCK_VMM_EXIT,
				       KVM_EXEC_BLOCK_NONE);
		}
	}
}

static bool
kvm_exec_has_pending_apic_interrupt_locked(struct kvm_exec_domain *domain)
{
	struct kvm_exec_executor *executor;
	struct kvm_exec_pending_interrupt interrupt;

	lockdep_assert_held(&domain->lock);
	list_for_each_entry(executor, &domain->executors, node) {
		if (kvm_exec_interrupt_snapshot(executor, &interrupt) &&
		    kvm_exec_delivery_uses_local_apic(interrupt.delivery))
			return true;
	}
	return false;
}

static int kvm_exec_domain_pause(struct kvm_exec_domain *domain)
{
	int ret = 0;

	mutex_lock(&domain->lock);
	if (domain->stopping) {
		ret = -ESHUTDOWN;
	} else if (kvm_exec_has_pending_apic_interrupt_locked(domain)) {
		ret = -EBUSY;
	} else {
		domain->paused = true;
		kvm_exec_kick_running_locked(domain);
	}
	mutex_unlock(&domain->lock);
	return ret;
}

static int kvm_exec_domain_drain(struct kvm_exec_domain *domain)
{
	int ret;

	if (!READ_ONCE(domain->paused))
		return -EBUSY;

	ret = wait_event_interruptible(domain->drain_wait,
				       !atomic_read(&domain->active_runs));
	if (ret)
		return ret;

	mutex_lock(&domain->lock);
	if (!domain->paused) {
		ret = -EBUSY;
	} else if (kvm_exec_has_pending_exit_locked(domain)) {
		ret = -EBUSY;
	} else {
		kvm_exec_release_ownership_locked(domain);
		ret = 0;
	}
	mutex_unlock(&domain->lock);
	return ret;
}

static int kvm_exec_domain_resume(struct kvm_exec_domain *domain)
{
	struct kvm_exec_capsule *capsule;
	unsigned long index;
	int ret = 0;

	mutex_lock(&domain->lock);
	if (domain->stopping) {
		ret = -ESHUTDOWN;
	} else if (!domain->paused || atomic_read(&domain->active_runs)) {
		ret = -EBUSY;
	} else {
		xa_for_each(&domain->capsules, index, capsule) {
			if (capsule->vcpu) {
				kvm_clear_request(KVM_REQ_EXEC_DOMAIN_EXIT,
						  capsule->vcpu);
				/* Invalidate observations across sanctioned state access. */
				if (capsule->portable) {
					kvm_exec_portable_advance(capsule);
					kvm_exec_publish_capsule_status(capsule);
				}
			}
		}
		domain->paused = false;
	}
	mutex_unlock(&domain->lock);
	return ret;
}

/* Publish stopped/service transitions, including portable ownership release. */
static void kvm_exec_publish_capsule_status(struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_portable_state *portable = capsule->portable;
	struct kvm_exec_capsule_status *status = portable->control;
	u64 flags = 0;

	lockdep_assert_held(&capsule->domain->lock);
	if (portable->service_pending)
		flags |= KVM_EXEC_CAPSULE_F_SERVICE_PENDING;
	if (capsule->exit.completion_pending)
		flags |= KVM_EXEC_CAPSULE_F_CONTINUATION_PENDING;
	if (!capsule->running)
		flags |= KVM_EXEC_CAPSULE_F_STOPPED;
	if (portable->blocked || !capsule->vcpu)
		flags |= KVM_EXEC_CAPSULE_F_BLOCKED;
	if (kvm_exec_entry_pending(capsule))
		flags |= KVM_EXEC_CAPSULE_F_ENTRY_PENDING;

	if (portable->revision > U64_MAX - 2) {
		/* An exhausted snapshot stays invalid; it must never alias an old one. */
		portable->blocked = true;
		WRITE_ONCE(status->revision, U64_MAX);
		return;
	}
	WRITE_ONCE(status->revision, portable->revision + 1);
	/* Invalidate old snapshots before changing any of their words. */
	smp_wmb();
	WRITE_ONCE(status->lifecycle_generation, capsule->lifecycle_generation);
	WRITE_ONCE(status->boundary_epoch, portable->boundary_epoch);
	WRITE_ONCE(status->exit_sequence, capsule->exit.sequence);
	WRITE_ONCE(status->accepted_sequence, portable->accepted_sequence);
	WRITE_ONCE(status->resolved_sequence, portable->resolved_sequence);
	WRITE_ONCE(status->request_epoch, portable->request_epoch);
	WRITE_ONCE(status->flags, flags);
	portable->revision += 2;
	/* Readers acquire the even revision after all snapshot words are visible. */
	smp_store_release(&status->revision, portable->revision);
}

static int kvm_exec_attach_vcpu(struct kvm_exec_domain *domain,
				void __user *argp)
{
	struct kvm_exec_attach_vcpu attach;
	struct kvm_exec_capsule *capsule, *new_capsule = NULL;
	struct file *vcpu_file;
	struct kvm_vcpu *vcpu;
	bool inserted_slot = false;
	int ret;

	if (copy_from_user(&attach, argp, sizeof(attach)))
		return -EFAULT;
	if (attach.size != sizeof(attach) || attach.flags || attach.reserved0 ||
	    !attach.capsule_id || !attach.lifecycle_generation ||
	    attach.capsule_id > ULONG_MAX ||
	    memchr_inv(attach.reserved, 0, sizeof(attach.reserved)))
		return -EINVAL;

	vcpu = kvm_vcpu_from_fd(attach.vcpu_fd, &vcpu_file);
	if (IS_ERR(vcpu))
		return PTR_ERR(vcpu);
	if (vcpu->kvm->mm != domain->mm) {
		ret = -EIO;
		goto out_file;
	}

	mutex_lock(&domain->lock);
	if (domain->stopping) {
		ret = -ESHUTDOWN;
		goto out_unlock;
	}

	capsule = xa_load(&domain->capsules, attach.capsule_id);
	if (capsule && capsule->vcpu) {
		ret = -EEXIST;
		goto out_unlock;
	}
	if (capsule && attach.lifecycle_generation <=
		       capsule->lifecycle_generation) {
		ret = -ESTALE;
		goto out_unlock;
	}
	if (capsule && capsule->portable &&
	    capsule->portable->revision > U64_MAX - 2) {
		ret = -EOVERFLOW;
		goto out_unlock;
	}
	if (!capsule) {
		if (domain->nr_capsule_slots == domain->max_capsules) {
			ret = -ENOSPC;
			goto out_unlock;
		}
		new_capsule = kzalloc(sizeof(*new_capsule), GFP_KERNEL_ACCOUNT);
		if (!new_capsule) {
			ret = -ENOMEM;
			goto out_unlock;
		}
		new_capsule->domain = domain;
		new_capsule->capsule_id = attach.capsule_id;
		if (domain->control_region) {
			new_capsule->portable = kzalloc(
				sizeof(*new_capsule->portable), GFP_KERNEL_ACCOUNT);
			if (!new_capsule->portable) {
				ret = -ENOMEM;
				goto out_unlock;
			}
			new_capsule->portable->control = domain->control_region +
				domain->nr_capsule_slots * domain->control_stride;
			init_waitqueue_head(&new_capsule->portable->consumed_wait);
			if (domain->negotiated_features & KVM_EXEC_FEATURE_ENTRY_STATE_X86) {
				new_capsule->portable->entry = kzalloc(
					sizeof(*new_capsule->portable->entry), GFP_KERNEL_ACCOUNT);
				if (!new_capsule->portable->entry) {
					ret = -ENOMEM;
					goto out_unlock;
				}
			}
		}
		ret = xa_err(xa_store(&domain->capsules, attach.capsule_id,
				      new_capsule, GFP_KERNEL_ACCOUNT));
		if (ret)
			goto out_unlock;
		domain->nr_capsule_slots++;
		inserted_slot = true;
		capsule = new_capsule;
		new_capsule = NULL;
	}

	if (!mutex_trylock(&vcpu->mutex)) {
		ret = -EBUSY;
		goto out_unlock;
	}
	if (vcpu->exec_capsule) {
		ret = -EBUSY;
	} else if (!kvm_arch_vcpu_exec_domain_supported(vcpu)) {
		ret = -EOPNOTSUPP;
	} else if (capsule->portable &&
		   !kvm_arch_vcpu_exec_portable_supported(vcpu)) {
		ret = -EOPNOTSUPP;
	} else {
		if (kvm_exec_delivery_uses_local_apic(
			    domain->interrupt_delivery)) {
			ret = kvm_arch_vcpu_exec_configure_interrupt_delivery(
				vcpu, domain->interrupt_delivery, true);
			if (ret)
				goto out_vcpu;
		}
		capsule->vcpu_file = vcpu_file;
		capsule->vcpu = vcpu;
		/* End waiters read it without the domain lock. */
		WRITE_ONCE(capsule->lifecycle_generation, attach.lifecycle_generation);
		capsule->next_exit_sequence = 0;
		memset(&capsule->exit, 0, sizeof(capsule->exit));
		atomic_set(&capsule->block_reason, KVM_EXEC_BLOCK_NONE);
		WRITE_ONCE(capsule->last_cpu, KVM_EXEC_CPU_ANY);
		WRITE_ONCE(capsule->run_count, 0);
		atomic64_set(&capsule->exit_count, 0);
		atomic64_set(&capsule->halt_count, 0);
		atomic64_set(&capsule->wake_count, 0);
		WRITE_ONCE(capsule->runtime_cycles, 0);
		vcpu->exec_capsule = capsule;
		domain->nr_attached++;
		if (capsule->portable) {
			struct kvm_exec_capsule_response *response =
				(void *)(capsule->portable->control + 1);

			/* No old service writer remains; the new lifecycle restarts sequences. */
			WRITE_ONCE(response->sequence, 0);
			vcpu->exec_native_completion =
				&capsule->portable->native_completion;
			capsule->portable->boundary_epoch = 1;
			capsule->portable->request_epoch = 0;
			capsule->portable->accepted_sequence = 0;
			capsule->portable->resolved_sequence = 0;
			capsule->portable->service_pending = false;
			capsule->portable->blocked = false;
			capsule->portable->native_completion.entry_pending = false;
			/*
			 * A new lifecycle starts unregistered with no end history.
			 * A waiter left from the old lifecycle sees the lifecycle
			 * change and returns.
			 */
			capsule->portable->consumed_registered = false;
			capsule->portable->consumed_entry_scoped = false;
			capsule->portable->nr_consumed = 0;
			capsule->portable->consumed_index = 0;
			capsule->portable->consumed_epoch = 0;
			capsule->portable->entry_scope_open = false;
			capsule->portable->at_consumed_output = false;
			WRITE_ONCE(capsule->portable->consumed_cancelled, false);
			WRITE_ONCE(capsule->portable->wake_sequence, 0);
			capsule->portable->consumed_entry_executor = 0;
			capsule->portable->consumed_entry_command = 0;
			WRITE_ONCE(capsule->portable->consumed_sequence, 0);
			if (kvm_exec_consumed_output_negotiated(domain)) {
				memset(kvm_exec_consumed_status(capsule), 0,
				       sizeof(struct kvm_exec_consumed_output_status));
				WRITE_ONCE(kvm_exec_consumed_waiter(capsule)->waiting, 0);
				WRITE_ONCE(kvm_exec_consumed_waiter(capsule)->wake_address, 0);
			}
			if (capsule->portable->entry) {
				struct kvm_exec_entry_record *entry = capsule->portable->entry;
				struct kvm_exec_entry_observation *observation =
					(void *)capsule->portable->control +
					KVM_EXEC_CAPSULE_CONTROL_SIZE +
					sizeof(struct kvm_exec_entry_progress);

				WRITE_ONCE(observation->command_sequence, 0);
				entry->phase = KVM_EXEC_ENTRY_PHASE_NONE;
				entry->executor_generation = 0;
				entry->command_sequence = 0;
				entry->applied_groups = 0;
				entry->error = 0;
				entry->authorized = false;
				entry->fpu_registered = false;
				kvm_exec_publish_entry(capsule);
			}
			kvm_exec_publish_capsule_status(capsule);
		}
		ret = 0;
	}
out_vcpu:
	mutex_unlock(&vcpu->mutex);
	if (!ret)
		vcpu_file = NULL;

out_unlock:
	if (ret && inserted_slot) {
		xa_erase(&domain->capsules, attach.capsule_id);
		domain->nr_capsule_slots--;
		kvm_exec_free_capsule(capsule);
	}
	mutex_unlock(&domain->lock);
	kvm_exec_free_capsule(new_capsule);
out_file:
	if (vcpu_file)
		fput(vcpu_file);
	return ret;
}

static int kvm_exec_detach_vcpu(struct kvm_exec_domain *domain,
				void __user *argp)
{
	struct kvm_exec_detach_vcpu detach;
	struct kvm_exec_capsule *capsule;
	struct file *vcpu_file = NULL;
	int ret = 0;

	if (copy_from_user(&detach, argp, sizeof(detach)))
		return -EFAULT;
	if (detach.size != sizeof(detach) ||
	    (detach.flags & ~KVM_EXEC_DETACH_F_DISCARD) ||
	    !detach.capsule_id || !detach.lifecycle_generation ||
	    detach.capsule_id > ULONG_MAX ||
	    memchr_inv(detach.reserved, 0, sizeof(detach.reserved)))
		return -EINVAL;

	if ((detach.flags & KVM_EXEC_DETACH_F_DISCARD) &&
	    !(domain->negotiated_features & KVM_EXEC_FEATURE_PORTABLE_EXITS))
		return -EOPNOTSUPP;

	mutex_lock(&domain->lock);
	if (domain->stopping) {
		ret = -ESHUTDOWN;
		goto out;
	}
	capsule = xa_load(&domain->capsules, detach.capsule_id);
	if (!capsule || !capsule->vcpu) {
		ret = -ENOENT;
		goto out;
	}
	if (capsule->lifecycle_generation != detach.lifecycle_generation) {
		ret = -ESTALE;
		goto out;
	}
	if (capsule->owner || capsule->running || capsule->trace_refs ||
	    kvm_exec_entry_unobserved(capsule) ||
	    (!(detach.flags & KVM_EXEC_DETACH_F_DISCARD) &&
	     (capsule->exit.completion_pending ||
		     capsule->exit.async_request_pending ||
		     capsule->exit.async_completion_ready ||
	      (capsule->portable && capsule->portable->service_pending)))) {
		ret = -EBUSY;
		goto out;
	}
	if (capsule->portable && capsule->portable->revision > U64_MAX - 2) {
		ret = -EOVERFLOW;
		goto out;
	}

	mutex_lock(&capsule->vcpu->mutex);
	if (kvm_exec_delivery_uses_local_apic(domain->interrupt_delivery)) {
		ret = kvm_arch_vcpu_exec_configure_interrupt_delivery(
			capsule->vcpu, domain->interrupt_delivery, false);
		if (ret) {
			mutex_unlock(&capsule->vcpu->mutex);
			goto out;
		}
	}
	/*
	 * Discard removes domain authority, never retires or fabricates I/O.
	 * The departing vCPU retains its native continuation until destruction.
	 */
	capsule->vcpu->exec_capsule = NULL;
	capsule->vcpu->exec_native_completion = NULL;
	mutex_unlock(&capsule->vcpu->mutex);
	vcpu_file = capsule->vcpu_file;
	capsule->vcpu_file = NULL;
	capsule->vcpu = NULL;
	domain->nr_attached--;
	if (capsule->portable) {
		kvm_exec_publish_capsule_status(capsule);
		kvm_exec_cancel_consumed_waiters(capsule);
	}
out:
	mutex_unlock(&domain->lock);
	if (vcpu_file)
		fput(vcpu_file);
	return ret;
}

static long kvm_exec_query_capsule(struct kvm_exec_domain *domain,
				   void __user *argp)
{
	struct kvm_exec_query_capsule query;
	struct kvm_exec_capsule *capsule;
	u32 block_reason;
	int ret = 0;

	if (!(domain->negotiated_features & KVM_EXEC_FEATURE_LIFECYCLE_STATE))
		return -EOPNOTSUPP;
	if (copy_from_user(&query, argp, sizeof(query)))
		return -EFAULT;
	if (query.size != sizeof(query) || query.flags || !query.capsule_id ||
	    !query.lifecycle_generation || query.capsule_id > ULONG_MAX ||
	    query.control_offset ||
	    memchr_inv(query.reserved, 0, sizeof(query.reserved)))
		return -EINVAL;
	if (query.domain_generation != domain->generation)
		return -ESTALE;

	mutex_lock(&domain->lock);
	capsule = xa_load(&domain->capsules, query.capsule_id);
	if (!capsule || !capsule->vcpu) {
		ret = -ENOENT;
		goto out;
	}
	if (capsule->lifecycle_generation != query.lifecycle_generation) {
		ret = -ESTALE;
		goto out;
	}

	block_reason = atomic_read(&capsule->block_reason);
	query.state = KVM_EXEC_CAPSULE_STATE_READY;
	if (domain->stopping)
		query.state = KVM_EXEC_CAPSULE_STATE_STOPPING;
	else if (capsule->exit.completion_pending ||
		     capsule->exit.async_request_pending ||
		     capsule->exit.async_completion_ready ||
		 (capsule->portable && capsule->portable->service_pending))
		query.state = KVM_EXEC_CAPSULE_STATE_COMPLETION_PENDING;
	else if (capsule->running)
		query.state = KVM_EXEC_CAPSULE_STATE_RUNNING;
	else if (block_reason == KVM_EXEC_BLOCK_HLT)
		query.state = KVM_EXEC_CAPSULE_STATE_BLOCKED_HLT;
	else if (block_reason == KVM_EXEC_BLOCK_VMM_EXIT)
		query.state = KVM_EXEC_CAPSULE_STATE_BLOCKED_VMM;
	/*
	 * The dispatcher marks a capsule running before it takes the vCPU mutex
	 * to enter it, and entry ends an HLT block only when it injects the
	 * pending interrupt after that.  A running capsule is not blocked.
	 */
	query.block_reason = query.state == KVM_EXEC_CAPSULE_STATE_RUNNING ?
			     KVM_EXEC_BLOCK_NONE : block_reason;
	query.owner_executor_generation = capsule->owner ?
		capsule->owner->generation : 0;
	query.owner_cookie = capsule->owner ? capsule->owner->cookie : 0;
	query.exit_sequence = capsule->exit.sequence;
	query.run_count = READ_ONCE(capsule->run_count);
	query.exit_count = atomic64_read(&capsule->exit_count);
	query.halt_count = atomic64_read(&capsule->halt_count);
	query.wake_count = atomic64_read(&capsule->wake_count);
	query.runtime_ns = kvm_arch_exec_tsc_delta_to_ns(
		READ_ONCE(capsule->runtime_cycles));
	query.last_cpu = READ_ONCE(capsule->last_cpu);
	query.reserved0 = 0;
	query.control_offset = capsule->portable ?
		(void *)capsule->portable->control - domain->control_region : 0;
	memset(query.reserved, 0, sizeof(query.reserved));
out:
	mutex_unlock(&domain->lock);
	if (ret)
		return ret;
	return copy_to_user(argp, &query, sizeof(query)) ? -EFAULT : 0;
}

static void kvm_exec_domain_free(struct kref *kref)
{
	struct kvm_exec_domain *domain =
		container_of(kref, struct kvm_exec_domain, kref);
	struct kvm_exec_capsule *capsule;
	unsigned long index;

	xa_for_each(&domain->capsules, index, capsule)
		kvm_exec_free_capsule(capsule);
	xa_destroy(&domain->capsules);
	vfree(domain->control_region);
	put_cred(domain->cred);
	mmdrop(domain->mm);
	kfree(domain);
}

static void kvm_exec_executor_free(struct kref *kref)
{
	struct kvm_exec_executor *executor =
		container_of(kref, struct kvm_exec_executor, kref);

	if (executor->dispatch_region)
		free_pages_exact(executor->dispatch_region,
				 kvm_exec_dispatch_region_size(executor));
	kref_put(&executor->domain->kref, kvm_exec_domain_free);
	kfree(executor);
}

static int kvm_exec_executor_release(struct inode *inode, struct file *file)
{
	struct kvm_exec_executor *executor = file->private_data;
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_capsule *capsule, *current_capsule;
	unsigned long index;

	mutex_lock(&domain->lock);
	/*
	 * A detached capsule can still carry a snapshotted PIO completion that
	 * is bound to this executor generation.  Closing that executor would
	 * otherwise strand the only authority allowed to apply the response.
	 * Fail the domain closed instead of silently losing architectural state.
	 */
	xa_for_each(&domain->capsules, index, capsule) {
		if (!capsule->portable && capsule->vcpu &&
		    (capsule->exit.completion_pending || capsule->exit.async_request_pending ||
		     capsule->exit.async_completion_ready) &&
		    capsule->exit.async_executor_generation == executor->generation) {
			WRITE_ONCE(domain->stopping, true);
			kvm_exec_kick_running_locked(domain);
			break;
		}
	}
	current_capsule = kvm_exec_current_capsule(executor);
	if (current_capsule && !current_capsule->running) {
		struct kvm_exec_pending_interrupt interrupt;

		if (kvm_exec_interrupt_snapshot(executor, &interrupt) &&
		    interrupt.delivery == KVM_EXEC_INTERRUPT_DELIVERY_POSTED)
			WRITE_ONCE(domain->stopping, true);
		kvm_exec_interrupt_abort(executor, false);
		current_capsule->owner = NULL;
		kvm_exec_portable_release(current_capsule);
		kvm_exec_set_current_capsule(executor, NULL);
	}
	if (executor->listed) {
		list_del(&executor->node);
		domain->nr_executors--;
		executor->listed = false;
	}
	mutex_unlock(&domain->lock);

	kref_put(&executor->kref, kvm_exec_executor_free);
	return 0;
}

static int kvm_exec_create_executor(struct kvm_exec_domain *domain,
				    void __user *argp)
{
	struct kvm_exec_create_executor create;
	struct kvm_exec_executor *executor;
	struct file *file;
	int fd, ret;

	if (copy_from_user(&create, argp, sizeof(create)))
		return -EFAULT;
	if (create.size != sizeof(create) ||
	    create.flags & ~KVM_EXECUTOR_F_STRICT_CPU || create.reserved0 ||
	    create.entry_mmap_size || create.entry_state_offset ||
	    create.entry_state_stride || create.reserved ||
	    ((create.flags & KVM_EXECUTOR_F_STRICT_CPU) &&
	     create.requested_cpu == KVM_EXEC_CPU_ANY) ||
	    (create.requested_cpu != KVM_EXEC_CPU_ANY &&
	     (create.requested_cpu >= nr_cpu_ids ||
	      !cpu_possible(create.requested_cpu))))
		return -EINVAL;

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0)
		return fd;
	executor = kzalloc(sizeof(*executor), GFP_KERNEL_ACCOUNT);
	if (!executor) {
		put_unused_fd(fd);
		return -ENOMEM;
	}

	executor->domain = domain;
	kref_init(&executor->kref);
	executor->generation =
		kvm_exec_next_generation(&kvm_exec_executor_generation);
	executor->cookie = create.executor_cookie;
	executor->requested_cpu = create.requested_cpu;
	executor->last_interrupt_notification_cpu = KVM_EXEC_CPU_ANY;
	executor->flags = create.flags;
	mutex_init(&executor->run_lock);
	spin_lock_init(&executor->dispatch_lock);
	spin_lock_init(&executor->interrupt_lock);
	init_waitqueue_head(&executor->dispatch_wait);
	atomic64_set(&executor->kick_epoch, 0);
	atomic64_set(&executor->return_kick_epoch, 0);
	atomic64_set(&executor->boundary_return_epoch, 0);
	WRITE_ONCE(executor->last_cpu, KVM_EXEC_CPU_ANY);
	WRITE_ONCE(executor->run_count, 0);
	atomic64_set(&executor->switch_count, 0);
	atomic64_set(&executor->release_count, 0);
	atomic64_set(&executor->rejected_count, 0);
	atomic64_set(&executor->cancelled_count, 0);
	atomic64_set(&executor->exit_count, 0);
	atomic64_set(&executor->failure_count, 0);
	WRITE_ONCE(executor->runtime_cycles, 0);
	INIT_LIST_HEAD(&executor->node);
	kref_get(&domain->kref);
	if (domain->negotiated_features & KVM_EXEC_FEATURE_DYNAMIC_DISPATCH) {
		executor->dispatch_region =
			alloc_pages_exact(kvm_exec_dispatch_region_size(executor),
					  GFP_KERNEL_ACCOUNT | __GFP_ZERO);
		if (!executor->dispatch_region) {
			kref_put(&domain->kref, kvm_exec_domain_free);
			kfree(executor);
			put_unused_fd(fd);
			return -ENOMEM;
		}
		kvm_exec_dispatch_init(executor);
	}

	file = anon_inode_getfile("kvm-executor", &kvm_exec_executor_fops,
				  executor, O_RDWR);
	if (IS_ERR(file)) {
		ret = PTR_ERR(file);
		kref_put(&executor->kref, kvm_exec_executor_free);
		put_unused_fd(fd);
		return ret;
	}

	mutex_lock(&domain->lock);
	if (domain->stopping) {
		ret = -ESHUTDOWN;
	} else if (domain->nr_executors == domain->max_executors) {
		ret = -ENOSPC;
	} else {
		list_add_tail(&executor->node, &domain->executors);
		domain->nr_executors++;
		executor->listed = true;
		ret = 0;
	}
	mutex_unlock(&domain->lock);
	if (ret)
		goto out_file;

	create.executor_generation = executor->generation;
	if (domain->negotiated_features & KVM_EXEC_FEATURE_ENTRY_STATE_X86) {
		create.entry_mmap_size = kvm_exec_dispatch_region_size(executor);
		create.entry_state_offset = KVM_EXEC_ENTRY_STATE_OFFSET;
		create.entry_state_stride = KVM_EXEC_ENTRY_STATE_SIZE;
	}
	if (copy_to_user(argp, &create, sizeof(create))) {
		ret = -EFAULT;
		goto out_file;
	}

	fd_install(fd, file);
	return fd;

out_file:
	fput(file);
	put_unused_fd(fd);
	return ret;
}

static void kvm_exec_abort_run(struct kvm_exec_executor *executor,
			       struct kvm_exec_capsule *capsule,
			       bool release_claim)
{
	struct kvm_exec_domain *domain = executor->domain;

	mutex_lock(&domain->lock);
	WRITE_ONCE(capsule->running, false);
	if (release_claim && capsule->owner == executor) {
		capsule->owner = NULL;
		kvm_exec_set_current_capsule(executor, NULL);
	}
	atomic_dec(&domain->active_runs);
	mutex_unlock(&domain->lock);
	wake_up_all(&domain->drain_wait);
}

static long kvm_exec_run(struct kvm_exec_executor *executor, void __user *argp)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_capsule *capsule;
	struct kvm_exec_run run;
	bool new_claim = false;
	u32 initial_cpu, final_cpu;
	int ret;

	if (copy_from_user(&run, argp, sizeof(run)))
		return -EFAULT;
	if (run.size != sizeof(run) || run.flags || !run.request_sequence ||
	    !run.target_capsule_id || !run.target_lifecycle_generation ||
	    run.target_capsule_id > ULONG_MAX ||
	    memchr_inv(run.reserved, 0, sizeof(run.reserved)))
		return -EINVAL;
	ret = kvm_exec_domain_access(domain);
	if (ret)
		return ret;
	if (domain->negotiated_features & KVM_EXEC_FEATURE_SYNC_EXITS)
		return -EOPNOTSUPP;
	if (mutex_lock_killable(&executor->run_lock))
		return -EINTR;

	if (run.domain_generation != domain->generation ||
	    run.executor_generation != executor->generation ||
	    run.request_sequence <= executor->last_request_sequence) {
		ret = -ESTALE;
		goto out_executor;
	}

	initial_cpu = get_cpu();
	put_cpu();
	if ((executor->flags & KVM_EXECUTOR_F_STRICT_CPU) &&
	    initial_cpu != executor->requested_cpu) {
		ret = -EXDEV;
		goto out_executor;
	}

	mutex_lock(&domain->lock);
	if (domain->stopping) {
		ret = -ESHUTDOWN;
		goto out_domain;
	}
	if (domain->paused) {
		ret = -EBUSY;
		goto out_domain;
	}
	capsule = xa_load(&domain->capsules, run.target_capsule_id);
	if (!capsule || !capsule->vcpu) {
		ret = -ENOENT;
		goto out_domain;
	}
	if (capsule->lifecycle_generation !=
	    run.target_lifecycle_generation) {
		ret = -ESTALE;
		goto out_domain;
	}
	if ((kvm_exec_current_capsule(executor) &&
	     kvm_exec_current_capsule(executor) != capsule) ||
	    (capsule->owner && capsule->owner != executor) || capsule->running) {
		ret = -EBUSY;
		goto out_domain;
	}
	if (!capsule->owner) {
		capsule->owner = executor;
		kvm_exec_set_current_capsule(executor, capsule);
		new_claim = true;
	}
	WRITE_ONCE(capsule->running, true);
	atomic_inc(&domain->active_runs);
	executor->last_request_sequence = run.request_sequence;
	mutex_unlock(&domain->lock);

	if (mutex_lock_killable(&capsule->vcpu->mutex)) {
		ret = -EINTR;
		kvm_exec_abort_run(executor, capsule, new_claim);
		goto out_executor;
	}
	if (READ_ONCE(domain->stopping) || READ_ONCE(domain->paused)) {
		ret = -EBUSY;
		mutex_unlock(&capsule->vcpu->mutex);
		kvm_exec_abort_run(executor, capsule, new_claim);
		goto out_executor;
	}
	if (capsule->vcpu->exec_capsule != capsule ||
	    !kvm_arch_vcpu_exec_domain_supported(capsule->vcpu)) {
		ret = -EOPNOTSUPP;
		mutex_unlock(&capsule->vcpu->mutex);
		kvm_exec_abort_run(executor, capsule, new_claim);
		goto out_executor;
	}

	ret = kvm_vcpu_run(capsule->vcpu);
	final_cpu = get_cpu();
	put_cpu();
	run.run_result = ret;
	run.vcpu_exit_reason = capsule->vcpu->run->exit_reason;
	mutex_unlock(&capsule->vcpu->mutex);

	kvm_exec_abort_run(executor, capsule, false);
	if (READ_ONCE(domain->stopping))
		run.return_reason = KVM_EXEC_RETURN_DOMAIN_STOPPING;
	else if (READ_ONCE(domain->paused))
		run.return_reason = KVM_EXEC_RETURN_DOMAIN_PAUSED;
	else if ((executor->flags & KVM_EXECUTOR_F_STRICT_CPU) &&
		 final_cpu != executor->requested_cpu)
		run.return_reason = KVM_EXEC_RETURN_CPU_MIGRATED;
	else if (ret == -EINTR)
		run.return_reason = KVM_EXEC_RETURN_SIGNAL;
	else
		run.return_reason = KVM_EXEC_RETURN_VCPU_EXIT;
	run.current_cpu = final_cpu;
	run.owned_capsule_id = capsule->capsule_id;
	run.owned_lifecycle_generation = capsule->lifecycle_generation;
	memset(run.reserved, 0, sizeof(run.reserved));
	ret = copy_to_user(argp, &run, sizeof(run)) ? -EFAULT : 0;
	goto out_executor;

out_domain:
	mutex_unlock(&domain->lock);
out_executor:
	mutex_unlock(&executor->run_lock);
	return ret;
}

static void
kvm_exec_trace_put_refs_locked(struct kvm_exec_capsule **capsules, u32 nr_capsules)
{
	u32 i;

	for (i = 0; i < nr_capsules; i++) {
		if (WARN_ON_ONCE(!capsules[i]->trace_refs))
			continue;
		capsules[i]->trace_refs--;
	}
}

static long kvm_exec_run_trace(struct kvm_exec_executor *executor,
			       void __user *argp)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_trace_entry *entries;
	struct kvm_exec_capsule **capsules;
	struct kvm_exec_capsule *capsule, *next;
	struct kvm_exec_run_trace trace;
	struct kvm *trace_kvm = NULL;
	u64 total_steps, step;
	u64 handoff_start, handoff_end;
	u32 initial_cpu, final_cpu, i;
	bool active = false;
	int run_ret, ret;

	if (copy_from_user(&trace, argp, sizeof(trace)))
		return -EFAULT;
	if (trace.size != sizeof(trace) || trace.flags ||
	    !trace.request_sequence || !trace.nr_entries ||
	    trace.nr_entries > KVM_EXEC_TRACE_MAX_ENTRIES ||
	    !trace.repeat_count ||
	    memchr_inv(trace.reserved, 0, sizeof(trace.reserved)))
		return trace.nr_entries > KVM_EXEC_TRACE_MAX_ENTRIES ?
			-E2BIG : -EINVAL;
	total_steps = (u64)trace.nr_entries * trace.repeat_count;
	if (total_steps > KVM_EXEC_TRACE_MAX_STEPS)
		return -E2BIG;

	ret = kvm_exec_domain_access(domain);
	if (ret)
		return ret;
	if (domain->negotiated_features & KVM_EXEC_FEATURE_SYNC_EXITS)
		return -EOPNOTSUPP;
	if (!(domain->negotiated_features &
	      KVM_EXEC_FEATURE_INTRA_VM_CHAIN))
		return -EOPNOTSUPP;

	entries = memdup_array_user(u64_to_user_ptr(trace.entries),
				    trace.nr_entries, sizeof(*entries));
	if (IS_ERR(entries))
		return PTR_ERR(entries);
	capsules = kcalloc(trace.nr_entries, sizeof(*capsules),
			   GFP_KERNEL_ACCOUNT);
	if (!capsules) {
		ret = -ENOMEM;
		goto out_entries;
	}

	for (i = 0; i < trace.nr_entries; i++) {
		if (!entries[i].capsule_id ||
		    !entries[i].lifecycle_generation || entries[i].reserved ||
		    entries[i].capsule_id > ULONG_MAX) {
			ret = -EINVAL;
			goto out_capsules;
		}
	}

	if (mutex_lock_killable(&executor->run_lock)) {
		ret = -EINTR;
		goto out_capsules;
	}
	if (trace.domain_generation != domain->generation ||
	    trace.executor_generation != executor->generation ||
	    trace.request_sequence <= executor->last_request_sequence) {
		ret = -ESTALE;
		goto out_executor;
	}

	initial_cpu = get_cpu();
	put_cpu();
	final_cpu = initial_cpu;
	if ((executor->flags & KVM_EXECUTOR_F_STRICT_CPU) &&
	    initial_cpu != executor->requested_cpu) {
		ret = -EXDEV;
		goto out_executor;
	}

	mutex_lock(&domain->lock);
	if (domain->stopping) {
		ret = -ESHUTDOWN;
		goto out_domain;
	}
	if (domain->paused) {
		ret = -EBUSY;
		goto out_domain;
	}

	for (i = 0; i < trace.nr_entries; i++) {
		capsule = xa_load(&domain->capsules, entries[i].capsule_id);
		if (!capsule || !capsule->vcpu) {
			ret = -ENOENT;
			goto out_domain;
		}
		if (capsule->lifecycle_generation !=
		    entries[i].lifecycle_generation) {
			ret = -ESTALE;
			goto out_domain;
		}
		if (!trace_kvm) {
			trace_kvm = capsule->vcpu->kvm;
		} else if (trace_kvm != capsule->vcpu->kvm &&
			   !(domain->negotiated_features &
			     KVM_EXEC_FEATURE_CROSS_VM_CHAIN)) {
			ret = -EXDEV;
			goto out_domain;
		}
		if ((capsule->vcpu->guest_debug &
		     (KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_SINGLESTEP)) !=
		    (KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_SINGLESTEP)) {
			ret = -EINVAL;
			goto out_domain;
		}
		if ((capsule->owner &&
		     (capsule->owner != executor ||
		      kvm_exec_current_capsule(executor) != capsule)) ||
		    capsule->running) {
			ret = -EBUSY;
			goto out_domain;
		}
		capsules[i] = capsule;
	}

	capsule = capsules[0];
	if ((kvm_exec_current_capsule(executor) &&
	     kvm_exec_current_capsule(executor) != capsule) ||
	    (capsule->owner && capsule->owner != executor)) {
		ret = -EBUSY;
		goto out_domain;
	}
	for (i = 0; i < trace.nr_entries; i++)
		capsules[i]->trace_refs++;
	if (!capsule->owner) {
		capsule->owner = executor;
		kvm_exec_set_current_capsule(executor, capsule);
	}
	WRITE_ONCE(capsule->running, true);
	atomic_inc(&domain->active_runs);
	active = true;
	executor->last_request_sequence = trace.request_sequence;
	mutex_unlock(&domain->lock);

	trace.return_reason = 0;
	trace.run_result = 0;
	trace.vcpu_exit_reason = 0;
	trace.current_cpu = initial_cpu;
	trace.owned_capsule_id = capsule->capsule_id;
	trace.owned_lifecycle_generation = capsule->lifecycle_generation;
	trace.completed_steps = 0;
	trace.switch_count = 0;
	trace.first_switch_ns = 0;
	trace.last_switch_ns = 0;
	trace.ownership_handoff_ns = 0;

	for (step = 0; step < total_steps; step++) {
		final_cpu = get_cpu();
		put_cpu();
		trace.current_cpu = final_cpu;
		if ((executor->flags & KVM_EXECUTOR_F_STRICT_CPU) &&
		    final_cpu != executor->requested_cpu) {
			trace.return_reason = KVM_EXEC_RETURN_CPU_MIGRATED;
			trace.run_result = -EXDEV;
			goto finish_run;
		}

		/*
		 * Read outside domain->lock: the trace loop drops it to run
		 * the guest.  executor->run_lock, held across the whole loop,
		 * excludes the dispatcher, which is the only writer that runs
		 * for this executor while a trace is in flight.
		 */
		capsule = rcu_dereference_check(executor->current_capsule,
				lockdep_is_held(&executor->run_lock));
		if (mutex_lock_killable(&capsule->vcpu->mutex)) {
			trace.return_reason = KVM_EXEC_RETURN_SIGNAL;
			trace.run_result = -EINTR;
			goto finish_run;
		}
		if (READ_ONCE(domain->stopping) || READ_ONCE(domain->paused)) {
			trace.return_reason = READ_ONCE(domain->stopping) ?
				KVM_EXEC_RETURN_DOMAIN_STOPPING :
				KVM_EXEC_RETURN_DOMAIN_PAUSED;
			trace.run_result = -EINTR;
			mutex_unlock(&capsule->vcpu->mutex);
			goto finish_run;
		}
		if (capsule->vcpu->exec_capsule != capsule ||
		    !kvm_arch_vcpu_exec_domain_supported(capsule->vcpu)) {
			trace.return_reason = KVM_EXEC_RETURN_VCPU_EXIT;
			trace.run_result = -EOPNOTSUPP;
			mutex_unlock(&capsule->vcpu->mutex);
			goto finish_run;
		}

		run_ret = kvm_vcpu_run(capsule->vcpu);
		final_cpu = get_cpu();
		put_cpu();
		trace.run_result = run_ret;
		trace.vcpu_exit_reason = capsule->vcpu->run->exit_reason;
		trace.current_cpu = final_cpu;
		mutex_unlock(&capsule->vcpu->mutex);

		mutex_lock(&domain->lock);
		WRITE_ONCE(capsule->running, false);
		if (domain->stopping) {
			trace.return_reason = KVM_EXEC_RETURN_DOMAIN_STOPPING;
			goto finish_locked;
		}
		if (domain->paused) {
			trace.return_reason = KVM_EXEC_RETURN_DOMAIN_PAUSED;
			goto finish_locked;
		}
		if ((executor->flags & KVM_EXECUTOR_F_STRICT_CPU) &&
		    final_cpu != executor->requested_cpu) {
			trace.return_reason = KVM_EXEC_RETURN_CPU_MIGRATED;
			goto finish_locked;
		}
		if (run_ret == -EINTR) {
			trace.return_reason = KVM_EXEC_RETURN_SIGNAL;
			goto finish_locked;
		}
		if (run_ret || trace.vcpu_exit_reason != KVM_EXIT_DEBUG) {
			trace.return_reason = KVM_EXEC_RETURN_VCPU_EXIT;
			goto finish_locked;
		}

		trace.completed_steps++;
		if (step + 1 == total_steps) {
			trace.return_reason = KVM_EXEC_RETURN_TRACE_COMPLETE;
			goto finish_locked;
		}

		next = capsules[(step + 1) % trace.nr_entries];
		if (next == capsule) {
			WRITE_ONCE(capsule->running, true);
			mutex_unlock(&domain->lock);
			continue;
		}

		handoff_start = ktime_get_ns();
		if (next->owner || next->running) {
			trace.return_reason = KVM_EXEC_RETURN_TRACE_TARGET_BUSY;
			trace.run_result = -EBUSY;
			goto finish_locked;
		}
		capsule->owner = NULL;
		next->owner = executor;
		kvm_exec_set_current_capsule(executor, next);
		WRITE_ONCE(next->running, true);
		handoff_end = ktime_get_ns();
		trace.switch_count++;
		if (!trace.first_switch_ns)
			trace.first_switch_ns = handoff_end;
		trace.last_switch_ns = handoff_end;
		trace.ownership_handoff_ns += handoff_end - handoff_start;
		mutex_unlock(&domain->lock);
	}

finish_run:
	mutex_lock(&domain->lock);
	capsule = kvm_exec_current_capsule(executor);
	if (capsule && capsule->running)
		WRITE_ONCE(capsule->running, false);
finish_locked:
	capsule = kvm_exec_current_capsule(executor);
	if (capsule) {
		trace.owned_capsule_id = capsule->capsule_id;
		trace.owned_lifecycle_generation =
			capsule->lifecycle_generation;
	}
	if (active) {
		kvm_exec_trace_put_refs_locked(capsules, trace.nr_entries);
		atomic_dec(&domain->active_runs);
	}
	mutex_unlock(&domain->lock);
	wake_up_all(&domain->drain_wait);
	memset(trace.reserved, 0, sizeof(trace.reserved));
	ret = copy_to_user(argp, &trace, sizeof(trace)) ? -EFAULT : 0;
	goto out_executor;

out_domain:
	mutex_unlock(&domain->lock);
out_executor:
	mutex_unlock(&executor->run_lock);
out_capsules:
	kfree(capsules);
out_entries:
	kfree(entries);
	return ret;
}

static struct kvm_exec_command *
kvm_exec_dispatch_commands(struct kvm_exec_executor *executor)
{
	return executor->dispatch_region + KVM_EXEC_DISPATCH_COMMAND_OFFSET;
}

static struct kvm_exec_completion *
kvm_exec_dispatch_completions(struct kvm_exec_executor *executor)
{
	return executor->dispatch_region + KVM_EXEC_DISPATCH_COMPLETION_OFFSET;
}

static struct kvm_exec_exit_request *
kvm_exec_exit_requests(struct kvm_exec_executor *executor)
{
	return executor->dispatch_region + KVM_EXEC_EXIT_REQUEST_OFFSET;
}

static struct kvm_exec_exit_completion *
kvm_exec_exit_completions(struct kvm_exec_executor *executor)
{
	return executor->dispatch_region + KVM_EXEC_EXIT_COMPLETION_OFFSET;
}

static struct kvm_exec_command_timing *
kvm_exec_command_timing(struct kvm_exec_executor *executor, u32 slot)
{
	struct kvm_exec_tsc_timing_header *header =
		kvm_exec_tsc_timing_header(executor);

	return (void *)header + KVM_EXEC_TSC_COMMAND_TIMING_OFFSET +
	       slot * sizeof(struct kvm_exec_command_timing);
}

static struct kvm_exec_exit_timing *
kvm_exec_exit_timing(struct kvm_exec_executor *executor, u32 slot)
{
	struct kvm_exec_tsc_timing_header *header =
		kvm_exec_tsc_timing_header(executor);

	return (void *)header + KVM_EXEC_TSC_EXIT_TIMING_OFFSET +
	       slot * sizeof(struct kvm_exec_exit_timing);
}

static u64 kvm_exec_performance_ns(struct kvm_exec_executor *executor)
{
	return kvm_exec_tsc_timing_enabled(executor) ? 0 : ktime_get_ns();
}

static bool kvm_exec_dispatch_header_valid(struct kvm_exec_executor *executor)
{
	struct kvm_exec_dispatch_header *header =
		kvm_exec_dispatch_header(executor);

	return READ_ONCE(header->abi_version) == KVM_EXEC_DISPATCH_ABI_VERSION &&
	       READ_ONCE(header->region_size) == KVM_EXEC_DISPATCH_MMAP_SIZE &&
	       READ_ONCE(header->command_offset) ==
			KVM_EXEC_DISPATCH_COMMAND_OFFSET &&
	       READ_ONCE(header->completion_offset) ==
			KVM_EXEC_DISPATCH_COMPLETION_OFFSET &&
	       READ_ONCE(header->command_entries) ==
			KVM_EXEC_DISPATCH_RING_ENTRIES &&
	       READ_ONCE(header->completion_entries) ==
			KVM_EXEC_DISPATCH_RING_ENTRIES &&
	       READ_ONCE(header->command_entry_size) ==
			sizeof(struct kvm_exec_command) &&
	       READ_ONCE(header->completion_entry_size) ==
			sizeof(struct kvm_exec_completion) &&
	       READ_ONCE(header->exit_request_offset) ==
			KVM_EXEC_EXIT_REQUEST_OFFSET &&
	       READ_ONCE(header->exit_completion_offset) ==
			KVM_EXEC_EXIT_COMPLETION_OFFSET &&
	       READ_ONCE(header->exit_request_entries) ==
			KVM_EXEC_DISPATCH_RING_ENTRIES &&
	       READ_ONCE(header->exit_completion_entries) ==
			KVM_EXEC_DISPATCH_RING_ENTRIES &&
	       READ_ONCE(header->exit_request_entry_size) ==
			sizeof(struct kvm_exec_exit_request) &&
	       READ_ONCE(header->exit_completion_entry_size) ==
			sizeof(struct kvm_exec_exit_completion) &&
	       !READ_ONCE(header->reserved0[0]) &&
	       !READ_ONCE(header->reserved0[1]);
}

static int kvm_exec_dispatch_corrupt(struct kvm_exec_executor *executor)
{
	struct kvm_exec_dispatch_header *header =
		kvm_exec_dispatch_header(executor);

	executor->corruption_count++;
	WRITE_ONCE(header->kernel_corruption_count,
		   executor->corruption_count);
	return -EPROTO;
}

static int kvm_exec_dispatch_ring_state(struct kvm_exec_executor *executor,
					bool *has_command,
					bool *completion_full)
{
	struct kvm_exec_dispatch_header *header =
		kvm_exec_dispatch_header(executor);
	u64 command_tail, completion_head;

	if (!kvm_exec_dispatch_header_valid(executor) ||
	    READ_ONCE(header->command_head) != executor->command_head ||
	    READ_ONCE(header->completion_tail) != executor->completion_tail)
		return kvm_exec_dispatch_corrupt(executor);

	/*
	 * The release/acquire pairs are the ownership transfer for each SPSC
	 * entry.  Unsigned subtraction deliberately remains correct if a logical
	 * ring counter wraps; a distance larger than the ring is corruption.
	 */
	/* Pairs with userspace's release publication of a command entry. */
	command_tail = smp_load_acquire(&header->command_tail);
	/* Pairs with userspace's release consumption of a completion entry. */
	completion_head = smp_load_acquire(&header->completion_head);
	if (command_tail - executor->command_head >
			KVM_EXEC_DISPATCH_RING_ENTRIES ||
	    executor->completion_tail - completion_head >
			KVM_EXEC_DISPATCH_RING_ENTRIES)
		return kvm_exec_dispatch_corrupt(executor);

	*has_command = command_tail != executor->command_head;
	*completion_full = executor->completion_tail - completion_head ==
				  KVM_EXEC_DISPATCH_RING_ENTRIES;
	return 0;
}

static bool kvm_exec_entry_command_supported(struct kvm_exec_domain *domain,
					     const struct kvm_exec_command *command)
{
	if ((command->flags & KVM_EXEC_CMD_F_SKIP_CONSUMED_OUTPUT) &&
	    !kvm_exec_consumed_output_negotiated(domain))
		return false;
	return !(command->flags & (KVM_EXEC_CMD_F_SET_ENTRY | KVM_EXEC_CMD_F_CONTINUE_ENTRY)) ||
	       (domain->negotiated_features & KVM_EXEC_FEATURE_ENTRY_STATE_X86);
}

static bool kvm_exec_dispatch_command_shape_valid(struct kvm_exec_command *cmd)
{
	u64 gate_mask;

	if (cmd->size != sizeof(*cmd) ||
	    cmd->flags & ~(KVM_EXEC_CMD_F_PIO_WRITE_GATE |
			   KVM_EXEC_CMD_F_GUARDED_TARGET | KVM_EXEC_CMD_F_SET_ENTRY |
			   KVM_EXEC_CMD_F_CONTINUE_ENTRY |
			   KVM_EXEC_CMD_F_SKIP_CONSUMED_OUTPUT | KVM_EXEC_CMD_F_RESUME_HALT) ||
	    ((cmd->flags & KVM_EXEC_CMD_F_SKIP_CONSUMED_OUTPUT) &&
	     (!cmd->expected_current_id ||
	      (cmd->flags & KVM_EXEC_CMD_F_PIO_WRITE_GATE))) ||
	    !cmd->request_sequence ||
	    memchr_inv(cmd->reserved0, 0, sizeof(cmd->reserved0)) ||
	    (!(cmd->flags & (KVM_EXEC_CMD_F_GUARDED_TARGET |
			     KVM_EXEC_CMD_F_RESUME_HALT |
			     KVM_EXEC_CMD_F_PIO_WRITE_GATE)) && cmd->reserved))
		return false;
	if ((cmd->flags & KVM_EXEC_CMD_F_RESUME_HALT) &&
	    (cmd->flags != KVM_EXEC_CMD_F_RESUME_HALT ||
	     cmd->opcode != KVM_EXEC_CMD_SWITCH || !cmd->reserved))
		return false;
	if ((cmd->flags & KVM_EXEC_CMD_F_GUARDED_TARGET) &&
	    (cmd->opcode != KVM_EXEC_CMD_SWITCH || !cmd->reserved))
		return false;
	if ((cmd->flags & (KVM_EXEC_CMD_F_SET_ENTRY | KVM_EXEC_CMD_F_CONTINUE_ENTRY)) &&
	    (!(cmd->flags & KVM_EXEC_CMD_F_GUARDED_TARGET) ||
	     (cmd->flags & (KVM_EXEC_CMD_F_SET_ENTRY | KVM_EXEC_CMD_F_CONTINUE_ENTRY)) ==
	     (KVM_EXEC_CMD_F_SET_ENTRY | KVM_EXEC_CMD_F_CONTINUE_ENTRY)))
		return false;
	if (!!cmd->expected_current_id != !!cmd->expected_current_generation)
		return false;
	if (cmd->flags & KVM_EXEC_CMD_F_PIO_WRITE_GATE) {
		/*
		 * One exact output in the gate fields; a switch away from the
		 * named expected-current capsule.  On a consumed output reserved
		 * is the boundary epoch that output must follow, unless the
		 * command guards its target (checked against the source).
		 */
		if ((cmd->gate_width != 1 && cmd->gate_width != 2 &&
		     cmd->gate_width != 4) ||
		    cmd->opcode != KVM_EXEC_CMD_SWITCH ||
		    !cmd->expected_current_id ||
		    (cmd->target_capsule_id == cmd->expected_current_id &&
		     cmd->target_lifecycle_generation ==
				cmd->expected_current_generation))
			return false;
		gate_mask = cmd->gate_width == 4 ? U32_MAX :
			   (1ULL << (cmd->gate_width * 8)) - 1;
		if (cmd->gate_value & ~gate_mask)
			return false;
	} else if (cmd->gate_port || cmd->gate_width || cmd->gate_value) {
		return false;
	}
	if (cmd->opcode == KVM_EXEC_CMD_SWITCH)
		return cmd->target_capsule_id &&
		       cmd->target_lifecycle_generation;
	if (cmd->opcode == KVM_EXEC_CMD_RELEASE)
		return !cmd->target_capsule_id &&
		       !cmd->target_lifecycle_generation;
	return false;
}

static bool
kvm_exec_pio_gate_matches(struct kvm_exec_capsule *source,
			  const struct kvm_exec_command *command)
{
	u64 value = 0;

	if (!(command->flags & KVM_EXEC_CMD_F_PIO_WRITE_GATE))
		return true;
	if (!source->exit.async_request_pending ||
	    source->exit.reason != KVM_EXIT_IO ||
	    source->exit.direction != KVM_EXIT_IO_OUT ||
	    source->exit.address != command->gate_port ||
	    source->exit.len != command->gate_width ||
	    source->exit.count != 1 || !source->exit.payload_valid)
		return false;
	memcpy(&value, source->exit.data, source->exit.len);
	return value == command->gate_value;
}

static bool
kvm_exec_async_handoff_command(struct kvm_exec_executor *executor,
			       struct kvm_exec_capsule *source,
			       const struct kvm_exec_command *command)
{
	return source &&
	       (executor->domain->negotiated_features &
		KVM_EXEC_FEATURE_ASYNC_PIO_HANDOFF) &&
	       source->exit.reason == KVM_EXIT_IO &&
	       source->exit.async_request_pending &&
	       source->exit.async_executor_generation == executor->generation &&
	       command->opcode == KVM_EXEC_CMD_SWITCH &&
	       command->expected_current_id == source->capsule_id &&
	       command->expected_current_generation ==
			source->lifecycle_generation &&
	       command->target_capsule_id != source->capsule_id &&
	       kvm_exec_pio_gate_matches(source, command) &&
	       kvm_exec_gate_output(source, command) == KVM_EXEC_GATE_PUBLISHED;
}

#define KVM_EXEC_HANDOFF_NONE	0
#define KVM_EXEC_HANDOFF_READY	1
#define KVM_EXEC_HANDOFF_ARMED	2

static bool kvm_exec_dispatch_cancelled(struct kvm_exec_executor *executor,
					u64 sequence);

static int kvm_exec_async_handoff_ready(struct kvm_exec_executor *executor)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_capsule *source;
	struct kvm_exec_command command;
	bool has_command, completion_full;
	int readiness;
	int ret;

	if (!(domain->negotiated_features & KVM_EXEC_FEATURE_ASYNC_PIO_HANDOFF))
		return 0;
	ret = kvm_exec_dispatch_ring_state(executor, &has_command,
					   &completion_full);
	if (ret || !has_command)
		return ret;
	if (completion_full)
		return -ENOSPC;

	memcpy(&command,
	       &kvm_exec_dispatch_commands(executor)
		[executor->command_head % KVM_EXEC_DISPATCH_RING_ENTRIES],
	       sizeof(command));
	if (!kvm_exec_dispatch_command_shape_valid(&command) ||
	    !kvm_exec_entry_command_supported(domain, &command) ||
	    command.domain_generation != domain->generation ||
	    command.executor_generation != executor->generation ||
	    ((command.flags & KVM_EXEC_CMD_F_GUARDED_TARGET) &&
	     !domain->control_region))
		return KVM_EXEC_HANDOFF_NONE;
	if (kvm_exec_dispatch_cancelled(executor, command.request_sequence))
		return KVM_EXEC_HANDOFF_READY;

	mutex_lock(&domain->lock);
	source = kvm_exec_current_capsule(executor);
	if (kvm_exec_entry_scope_holds(source, &command))
		readiness = KVM_EXEC_HANDOFF_ARMED;
	else if (kvm_exec_async_handoff_command(executor, source, &command))
		readiness = KVM_EXEC_HANDOFF_READY;
	else if ((command.flags & KVM_EXEC_CMD_F_PIO_WRITE_GATE) && source &&
		 source->capsule_id == command.expected_current_id &&
		 source->lifecycle_generation ==
			command.expected_current_generation)
		readiness = kvm_exec_gate_waits(domain, source, &command) ?
			    KVM_EXEC_HANDOFF_ARMED : KVM_EXEC_HANDOFF_NONE;
	else
		readiness = KVM_EXEC_HANDOFF_NONE;
	mutex_unlock(&domain->lock);
	return readiness;
}

static void kvm_exec_snapshot_exit(struct kvm_vcpu *vcpu, u32 reason,
				   bool completion_pending,
				   struct kvm_exec_exit_state *exit)
{
	struct kvm_run *run = vcpu->run;

	memset(exit, 0, sizeof(*exit));
	exit->reason = reason;
	exit->run_flags = run->flags;
	exit->completion_pending = completion_pending;
	if (reason == KVM_EXIT_IO) {
		u64 bytes = (u64)run->io.count * run->io.size;

		exit->address = run->io.port;
		exit->data_offset = run->io.data_offset;
		exit->count = run->io.count;
		exit->len = run->io.size;
		exit->direction = run->io.direction;
		if (bytes <= sizeof(exit->data) &&
		    run->io.data_offset >= PAGE_SIZE &&
		    run->io.data_offset < 2 * PAGE_SIZE &&
		    bytes <= 2 * PAGE_SIZE - run->io.data_offset)
			exit->payload_valid =
				kvm_arch_vcpu_exec_copy_pio_data(vcpu,
								 exit->data, bytes);
	} else if (reason == KVM_EXIT_MMIO) {
		exit->address = run->mmio.phys_addr;
		exit->len = run->mmio.len;
		exit->direction = run->mmio.is_write;
	}
}

static bool kvm_exec_portable_advance(struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_portable_state *portable = capsule->portable;

	lockdep_assert_held(&capsule->domain->lock);
	if (portable->boundary_epoch == U64_MAX ||
	    portable->revision > U64_MAX - 4) {
		portable->blocked = true;
		return false;
	}
	portable->boundary_epoch++;
	return true;
}

static void kvm_exec_portable_capture(struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_portable_state *portable = capsule->portable;
	struct kvm_run *run = capsule->vcpu->run;
	bool service_pending = true;

	kvm_exec_portable_advance(capsule);
	portable->request_epoch = portable->boundary_epoch;
	/* PIO/MMIO already have bounded geometry in capsule->exit. */
	switch (capsule->exit.reason) {
	case KVM_EXIT_IO:
	case KVM_EXIT_MMIO:
		break;
	case KVM_EXIT_HLT:
	case KVM_EXIT_IRQ_WINDOW_OPEN:
	case KVM_EXIT_INTR:
		/* Companion policy events still require userspace disposition. */
		service_pending = capsule->exit.run_flags != 0;
		break;
	case KVM_EXIT_SET_TPR:
		/* Unlike other rare exits, SET_TPR uses a field outside the union. */
		memcpy(portable->metadata, &run->cr8, sizeof(run->cr8));
		break;
	default:
		memcpy(portable->metadata, run->padding,
		       sizeof(portable->metadata));
		switch (capsule->exit.reason) {
		case KVM_EXIT_HYPERCALL:
		case KVM_EXIT_X86_RDMSR:
		case KVM_EXIT_X86_WRMSR:
		case KVM_EXIT_EXCEPTION:
		case KVM_EXIT_DEBUG:
		case KVM_EXIT_TPR_ACCESS:
		case KVM_EXIT_IOAPIC_EOI:
		case KVM_EXIT_DIRTY_RING_FULL:
		case KVM_EXIT_MEMORY_FAULT:
		case KVM_EXIT_X86_BUS_LOCK:
			break;
		case KVM_EXIT_HYPERV:
			portable->blocked |=
				run->hyperv.type != KVM_EXIT_HYPERV_SYNIC &&
				run->hyperv.type != KVM_EXIT_HYPERV_HCALL &&
				run->hyperv.type != KVM_EXIT_HYPERV_SYNDBG;
			break;
		case KVM_EXIT_XEN:
			portable->blocked |= run->xen.type != KVM_EXIT_XEN_HCALL;
			break;
		case KVM_EXIT_NOTIFY:
			portable->blocked |= run->notify.flags != 0;
			break;
		default:
			/* Terminal, unsupported-profile and unknown exits need recovery. */
			portable->blocked = true;
			break;
		}
		break;
	}
	/*
	 * Inspection checks this flag without the domain lock. Publish only the
	 * final classification, so a non-service exit never permits inspection.
	 * A stop needs lifecycle recovery, never a device ACK.
	 */
	WRITE_ONCE(portable->service_pending, service_pending && !portable->blocked);
	kvm_exec_publish_capsule_status(capsule);
}

/* Compare a rare exit's immutable union, excluding its native result field. */
static bool kvm_exec_portable_metadata_valid(struct kvm_exec_capsule *capsule,
					    size_t offset, size_t len)
{
	const u8 *saved = capsule->portable->metadata;
	const u8 *live = (const u8 *)capsule->vcpu->run->padding;

	return !memcmp(saved, live, offset) &&
	       !memcmp(saved + offset + len, live + offset + len,
		       sizeof(capsule->portable->metadata) - offset - len);
}

#define KVM_EXEC_RESULT_OFFSET(member) \
	(offsetof(struct kvm_run, member) - offsetof(struct kvm_run, padding))

/*
 * Stage, but do not consume, the unique capsule response.  The domain lock
 * spans this preflight and the existing cancellation/ownership apply point.
 */
static int kvm_exec_portable_preflight(struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_portable_state *portable = capsule->portable;
	struct kvm_exec_capsule_response *shared = (void *)(portable->control + 1);
	struct kvm_exec_capsule_response *response = &portable->response;
	struct kvm_exec_exit_state *exit = &capsule->exit;
	struct kvm_run *run = capsule->vcpu->run;
	size_t offset = 0, result_size = 0;
	u32 len = 0, flags = 0;
	u64 sequence;
	bool metadata_valid;

	lockdep_assert_held(&capsule->domain->lock);
	if (portable->blocked)
		return -EPERM;
	if (portable->boundary_epoch == U64_MAX ||
	    portable->revision > U64_MAX - 4 ||
	    capsule->next_exit_sequence == U64_MAX)
		return -EOVERFLOW;
	if (!portable->service_pending)
		return 0;

	/* Pairs with the service owner's release publication, not an executor ring. */
	sequence = smp_load_acquire(&shared->sequence);
	if (sequence != exit->sequence)
		return -EAGAIN;
	memcpy(response, shared, sizeof(*response));
	if (response->sequence != sequence ||
	    response->lifecycle_generation != capsule->lifecycle_generation ||
	    response->request_epoch != portable->request_epoch ||
	    response->reason != exit->reason || response->reserved0 ||
	    response->reserved || run->exit_reason != exit->reason ||
	    run->flags != exit->run_flags)
		return -EINVAL;

	switch (exit->reason) {
	case KVM_EXIT_HLT:
	case KVM_EXIT_IRQ_WINDOW_OPEN:
	case KVM_EXIT_INTR:
		/* These boundaries have no exit-union request or result fields. */
		metadata_valid = true;
		break;
	case KVM_EXIT_IO:
		metadata_valid = run->io.port == exit->address &&
			run->io.data_offset == exit->data_offset &&
			run->io.count == exit->count && run->io.size == exit->len &&
			run->io.direction == exit->direction;
		if (!exit->count || (exit->len != 1 && exit->len != 2 && exit->len != 4) ||
		    exit->data_offset != PAGE_SIZE ||
		    (u64)exit->count * exit->len > PAGE_SIZE ||
		    exit->direction > KVM_EXIT_IO_OUT)
			return -EINVAL;
		if (exit->direction == KVM_EXIT_IO_IN) {
			len = exit->count * exit->len;
			flags = response->flags & KVM_EXEC_RESPONSE_F_RUN_BUFFER;
			if (!flags && len > sizeof(response->data))
				return -EINVAL;
		}
		break;
	case KVM_EXIT_MMIO:
		metadata_valid = run->mmio.phys_addr == exit->address &&
			run->mmio.len == exit->len &&
			run->mmio.is_write == exit->direction;
		if (!exit->len || exit->len > sizeof(run->mmio.data) ||
		    exit->direction > 1)
			return -EINVAL;
		if (!exit->direction)
			len = exit->len;
		break;
	case KVM_EXIT_X86_RDMSR:
	case KVM_EXIT_X86_WRMSR:
		/* Native error/data are outputs; reason/index and WRMSR data are fixed. */
		metadata_valid = !memcmp(portable->metadata + 8, run->padding + 8,
			exit->reason == KVM_EXIT_X86_WRMSR ? 16 : 8);
		flags = response->flags & KVM_EXEC_RESPONSE_F_ERROR;
		if (!flags && exit->reason == KVM_EXIT_X86_RDMSR)
			len = sizeof(u64);
		break;
	case KVM_EXIT_HYPERCALL:
		offset = KVM_EXEC_RESULT_OFFSET(hypercall.ret);
		result_size = len = sizeof(u64);
		goto rare;
	case KVM_EXIT_HYPERV:
		if (run->hyperv.type == KVM_EXIT_HYPERV_HCALL) {
			offset = KVM_EXEC_RESULT_OFFSET(hyperv.u.hcall.result);
			result_size = len = sizeof(u64);
		} else if (run->hyperv.type == KVM_EXIT_HYPERV_SYNDBG) {
			offset = KVM_EXEC_RESULT_OFFSET(hyperv.u.syndbg.status);
			result_size = len = sizeof(u64);
		}
		goto rare;
	case KVM_EXIT_XEN:
		offset = KVM_EXEC_RESULT_OFFSET(xen.u.hcall.result);
		result_size = len = sizeof(u64);
		goto rare;
	case KVM_EXIT_SET_TPR:
		metadata_valid = !memcmp(portable->metadata, &run->cr8,
					 sizeof(run->cr8));
		break;
	default:
rare:
		metadata_valid = kvm_exec_portable_metadata_valid(capsule,
								 offset, result_size);
		break;
	}
	if (!metadata_valid || response->flags != flags || response->len != len)
		return -EINVAL;
	/* In-page read responses do not also carry an inline copy. */
	if (flags & KVM_EXEC_RESPONSE_F_RUN_BUFFER)
		len = 0;
	if (memchr_inv((u8 *)response->data + len, 0, sizeof(response->data) - len))
		return -EINVAL;
	return 0;
}

static void kvm_exec_portable_accept(struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_portable_state *portable = capsule->portable;
	struct kvm_exec_capsule_response *response = &portable->response;
	struct kvm_run *run = capsule->vcpu->run;

	kvm_exec_portable_advance(capsule);
	capsule->exit.async_entry_authorized = true;
	capsule->exit.async_reentry_required = false;
	if (!portable->service_pending)
		return;
	switch (capsule->exit.reason) {
	case KVM_EXIT_IO:
		if (response->len && !(response->flags & KVM_EXEC_RESPONSE_F_RUN_BUFFER))
			kvm_arch_vcpu_exec_write_pio_data(capsule->vcpu,
							response->data, response->len);
		break;
	case KVM_EXIT_MMIO:
		if (response->len)
			memcpy(run->mmio.data, response->data, response->len);
		break;
	case KVM_EXIT_X86_RDMSR:
		if (response->len)
			run->msr.data = response->data[0];
		fallthrough;
	case KVM_EXIT_X86_WRMSR:
		run->msr.error = !!(response->flags & KVM_EXEC_RESPONSE_F_ERROR);
		break;
	case KVM_EXIT_HYPERCALL:
		run->hypercall.ret = response->data[0];
		break;
	case KVM_EXIT_HYPERV:
		if (run->hyperv.type == KVM_EXIT_HYPERV_HCALL)
			run->hyperv.u.hcall.result = response->data[0];
		else if (run->hyperv.type == KVM_EXIT_HYPERV_SYNDBG)
			run->hyperv.u.syndbg.status = response->data[0];
		break;
	case KVM_EXIT_XEN:
		run->xen.u.hcall.result = response->data[0];
		break;
	}
	WRITE_ONCE(portable->service_pending, false);
	portable->accepted_sequence = capsule->exit.sequence;
	if (!capsule->exit.completion_pending)
		portable->resolved_sequence = capsule->exit.sequence;
	capsule->exit.async_request_pending = false;
	capsule->exit.async_completion_ready = capsule->exit.completion_pending;
	capsule->exit.async_entry_authorized = true;
	capsule->exit.async_reentry_required = false;
}

static u64 kvm_exec_entry_groups(struct kvm_exec_domain *domain)
{
	u64 groups = KVM_EXEC_ENTRY_GROUP_GPRS | KVM_EXEC_ENTRY_GROUP_LEGACY_FPU;

	if (domain->negotiated_features & KVM_EXEC_FEATURE_REGISTERED_ENTRY_FPU)
		groups |= KVM_EXEC_ENTRY_GROUP_REGISTERED_FPU;
	return groups;
}

static int kvm_exec_entry_preflight(struct kvm_exec_executor *executor,
				    struct kvm_exec_capsule *capsule,
				    const struct kvm_exec_command *command, u32 slot)
{
	struct kvm_exec_entry_record *entry = capsule->portable->entry;
	struct kvm_exec_entry_state *shared;
	struct {
		u64 command_sequence, capsule_id, lifecycle_generation, boundary_epoch;
		u64 groups, origin_executor_generation, origin_command_sequence, reserved;
	} header;

	if (!(command->flags & (KVM_EXEC_CMD_F_SET_ENTRY | KVM_EXEC_CMD_F_CONTINUE_ENTRY)))
		return kvm_exec_entry_pending(capsule) ? -EINPROGRESS : 0;
	if (!entry || entry->revision > U64_MAX - 4)
		return -EOVERFLOW;
	shared = executor->dispatch_region + KVM_EXEC_ENTRY_STATE_OFFSET +
		slot * KVM_EXEC_ENTRY_STATE_SIZE;
	static_assert(sizeof(header) == offsetof(struct kvm_exec_entry_state, gprs));
	memcpy(&header, shared, sizeof(header));
	if (header.command_sequence != command->request_sequence ||
	    header.capsule_id != capsule->capsule_id ||
	    header.lifecycle_generation != capsule->lifecycle_generation ||
	    header.boundary_epoch != command->reserved || header.reserved)
		return -EINVAL;
	if (command->flags & KVM_EXEC_CMD_F_CONTINUE_ENTRY) {
		if (!kvm_exec_entry_pending(capsule) || header.groups ||
		    header.origin_executor_generation != entry->executor_generation ||
		    header.origin_command_sequence != entry->command_sequence)
			return -ESTALE;
		return 0;
	}
	if (kvm_exec_entry_pending(capsule))
		return -EINPROGRESS;
	if (kvm_exec_entry_unobserved(capsule))
		return -EBUSY;
	if (header.origin_executor_generation || header.origin_command_sequence ||
	    !header.groups || header.groups & ~kvm_exec_entry_groups(executor->domain) ||
	    ((header.groups & KVM_EXEC_ENTRY_GROUP_REGISTERED_FPU) &&
	     ((header.groups & KVM_EXEC_ENTRY_GROUP_LEGACY_FPU) || !entry->fpu_registered)) ||
	    memchr_inv(shared->reserved, 0, sizeof(shared->reserved)))
		return -EINVAL;
	/*
	 * Provisional bytes are cold storage, not an admitted intent or vCPU state.
	 * A registered image is copied from private memory, already validated,
	 * and applied as a legacy FPU group.
	 */
	entry->state.groups = header.groups & ~KVM_EXEC_ENTRY_GROUP_REGISTERED_FPU;
	if (header.groups & KVM_EXEC_ENTRY_GROUP_GPRS)
		memcpy(entry->state.gprs, shared->gprs, sizeof(shared->gprs));
	if (header.groups & KVM_EXEC_ENTRY_GROUP_LEGACY_FPU)
		memcpy(entry->state.legacy_fpu, shared->legacy_fpu, sizeof(shared->legacy_fpu));
	if (header.groups & KVM_EXEC_ENTRY_GROUP_REGISTERED_FPU) {
		entry->state.groups |= KVM_EXEC_ENTRY_GROUP_LEGACY_FPU;
		memcpy(entry->state.legacy_fpu, entry->registered_fpu,
		       sizeof(entry->state.legacy_fpu));
	}
	return kvm_arch_vcpu_exec_validate_entry(capsule->vcpu, &entry->state);
}

static void kvm_exec_entry_admit(struct kvm_exec_capsule *capsule,
				 const struct kvm_exec_command *command)
{
	struct kvm_exec_entry_record *entry = capsule->portable->entry;

	if (!(command->flags & (KVM_EXEC_CMD_F_SET_ENTRY | KVM_EXEC_CMD_F_CONTINUE_ENTRY)))
		return;
	if (command->flags & KVM_EXEC_CMD_F_SET_ENTRY) {
		entry->executor_generation = command->executor_generation;
		entry->command_sequence = command->request_sequence;
		entry->applied_groups = 0;
	}
	entry->phase = KVM_EXEC_ENTRY_PHASE_PENDING;
	entry->error = 0;
	entry->authorized = true;
	capsule->portable->native_completion.entry_pending = true;
	kvm_exec_publish_entry(capsule);
	kvm_exec_publish_capsule_status(capsule);
}

static u64 kvm_exec_next_exit_sequence_locked(struct kvm_exec_capsule *capsule)
{
	u64 sequence;

	if (capsule->portable && capsule->next_exit_sequence == U64_MAX) {
		capsule->portable->blocked = true;
		return 0;
	}
	sequence = ++capsule->next_exit_sequence;

	if (!sequence)
		sequence = ++capsule->next_exit_sequence;
	return sequence;
}

static void kvm_exec_record_exit_locked(struct kvm_exec_capsule *capsule,
					struct kvm_exec_exit_state *exit)
{
	bool completion_pending = exit->completion_pending;

	exit->sequence = kvm_exec_next_exit_sequence_locked(capsule);
	exit->completion_pending = false;
	capsule->exit = *exit;
	WRITE_ONCE(capsule->exit.completion_pending, completion_pending);
	if (capsule->portable)
		kvm_exec_portable_capture(capsule);
}

static bool kvm_exec_async_pio_write(struct kvm_exec_domain *domain,
				     struct kvm_exec_exit_state *exit)
{
	return domain->negotiated_features & KVM_EXEC_FEATURE_ASYNC_PIO_WRITE &&
	       !exit->run_flags &&
	       exit->reason == KVM_EXIT_IO &&
	       exit->direction == KVM_EXIT_IO_OUT && exit->count == 1 &&
	       (exit->len == 1 || exit->len == 2 || exit->len == 4) &&
	       exit->completion_pending && exit->payload_valid &&
	       exit->data_offset >= PAGE_SIZE &&
	       exit->data_offset < 2 * PAGE_SIZE &&
	       exit->len <= 2 * PAGE_SIZE - exit->data_offset;
}

static bool kvm_exec_pending_exit_valid(struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_exit_state *exit = &capsule->exit;
	struct kvm_run *run = capsule->vcpu->run;

	if (!exit->completion_pending ||
	    !kvm_arch_vcpu_exec_completion_pending(capsule->vcpu) ||
	    run->exit_reason != exit->reason || run->flags != exit->run_flags)
		return false;
	if (exit->reason == KVM_EXIT_IO)
		return run->io.port == exit->address &&
		       run->io.data_offset == exit->data_offset &&
		       run->io.count == exit->count &&
		       run->io.size == exit->len &&
		       run->io.direction == exit->direction;
	if (exit->reason == KVM_EXIT_MMIO)
		return run->mmio.phys_addr == exit->address &&
		       run->mmio.len == exit->len &&
		       run->mmio.is_write == exit->direction;
	return true;
}

static int kvm_exec_async_ring_state(struct kvm_exec_executor *executor,
				     bool *request_full,
				     bool *has_completion)
{
	struct kvm_exec_dispatch_header *header =
		kvm_exec_dispatch_header(executor);
	u64 request_head, completion_tail;

	if (!kvm_exec_dispatch_header_valid(executor) ||
	    READ_ONCE(header->exit_request_tail) !=
			executor->exit_request_tail ||
	    READ_ONCE(header->exit_completion_head) !=
			executor->exit_completion_head)
		return kvm_exec_dispatch_corrupt(executor);

	/* Pairs with userspace's release consumption of an exit request. */
	request_head = smp_load_acquire(&header->exit_request_head);
	/* Pairs with userspace's release publication of an exit completion. */
	completion_tail = smp_load_acquire(&header->exit_completion_tail);
	if (executor->exit_request_tail - request_head >
			KVM_EXEC_DISPATCH_RING_ENTRIES ||
	    completion_tail - executor->exit_completion_head >
			KVM_EXEC_DISPATCH_RING_ENTRIES)
		return kvm_exec_dispatch_corrupt(executor);

	*request_full = executor->exit_request_tail - request_head ==
			KVM_EXEC_DISPATCH_RING_ENTRIES;
	*has_completion = completion_tail != executor->exit_completion_head;
	return 0;
}

static bool
kvm_exec_async_publish(struct kvm_exec_executor *executor,
		       struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_dispatch_header *header =
		kvm_exec_dispatch_header(executor);
	struct kvm_exec_exit_request request = {
		.size = sizeof(request),
		.type = capsule->exit.reason == KVM_EXIT_HLT ?
			KVM_EXEC_EXIT_REQUEST_HALT : KVM_EXEC_EXIT_REQUEST_PIO_WRITE,
		.domain_generation = executor->domain->generation,
		.executor_generation = executor->generation,
		.capsule_id = capsule->capsule_id,
		.lifecycle_generation = capsule->lifecycle_generation,
		.exit_sequence = capsule->exit.sequence,
		.executor_return_count = executor->return_count,
		.published_ns = kvm_exec_performance_ns(executor),
		.port = capsule->exit.address,
		.width = capsule->exit.len,
		.count = capsule->exit.count,
	};
	struct kvm_exec_exit_request *slot;
	bool request_full, has_completion;
	int ret;

	ret = kvm_exec_async_ring_state(executor, &request_full,
					&has_completion);
	/*
	 * Requests and responses have independent rings and capacity counters.
	 * A response for an older, detached source may legitimately remain queued
	 * while the current capsule reaches its next output-gated handoff.  Only
	 * request-ring pressure prevents publishing this new exit; the dispatcher
	 * consumes the older response at its next boundary.
	 */
	if (ret || request_full) {
		WRITE_ONCE(header->async_exit_fallback_count,
			   READ_ONCE(header->async_exit_fallback_count) + 1);
		return false;
	}

	memcpy(request.data, capsule->exit.data, capsule->exit.len);
	slot = &kvm_exec_exit_requests(executor)
		[executor->exit_request_tail % KVM_EXEC_DISPATCH_RING_ENTRIES];
	memcpy(slot, &request, sizeof(request));
	WRITE_ONCE(executor->mapped_boundary_return_kick_epoch,
		   atomic64_read(&executor->return_kick_epoch));
	capsule->exit.async_request_pending = true;
	capsule->exit.async_completion_ready = false;
	capsule->exit.async_entry_authorized = false;
	capsule->exit.async_reentry_required = true;
	capsule->exit.async_executor_generation = executor->generation;
	if (kvm_exec_tsc_timing_enabled(executor)) {
		struct kvm_exec_exit_timing *timing =
			kvm_exec_exit_timing(
				executor,
				executor->exit_request_tail %
					KVM_EXEC_DISPATCH_RING_ENTRIES);

		memset(timing, 0, sizeof(*timing));
		timing->exit_sequence = capsule->exit.sequence;
		timing->published_tsc = kvm_arch_exec_host_tsc();
	}
	executor->exit_request_tail++;
	/* The request and capsule state are visible before userspace sees tail. */
	smp_store_release(&header->exit_request_tail,
			  executor->exit_request_tail);
	WRITE_ONCE(header->async_exit_request_count,
		   READ_ONCE(header->async_exit_request_count) + 1);
	WRITE_ONCE(header->last_async_exit_sequence, capsule->exit.sequence);
	return true;
}

static int
kvm_exec_async_consume(struct kvm_exec_executor *executor,
		       struct kvm_exec_capsule **completed_capsule,
		       bool detached_only)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_dispatch_header *header =
		kvm_exec_dispatch_header(executor);
	struct kvm_exec_exit_completion response;
	struct kvm_exec_capsule *capsule;
	bool request_full, has_completion;
	bool valid;
	int ret;

	*completed_capsule = NULL;
	if (domain->control_region)
		return READ_ONCE(header->exit_completion_tail) ? -EPROTO : 0;
	ret = kvm_exec_async_ring_state(executor, &request_full,
					&has_completion);
	if (ret || !has_completion)
		return ret;

	memcpy(&response,
	       &kvm_exec_exit_completions(executor)
		[executor->exit_completion_head %
		 KVM_EXEC_DISPATCH_RING_ENTRIES],
	       sizeof(response));

	valid = response.size == sizeof(response) &&
		response.status == KVM_EXEC_EXIT_COMPLETE_OK &&
		!response.flags && response.completed_ns &&
		response.domain_generation == domain->generation &&
		response.executor_generation == executor->generation &&
		response.capsule_id && response.lifecycle_generation &&
		response.exit_sequence &&
		!memchr_inv(response.reserved, 0, sizeof(response.reserved));

	mutex_lock(&domain->lock);
	capsule = valid ? xa_load(&domain->capsules, response.capsule_id) : NULL;
	valid = valid && capsule && capsule->vcpu &&
		(!capsule->owner ||
		 (capsule->owner == executor &&
		  kvm_exec_current_capsule(executor) == capsule)) &&
		capsule->exit.async_executor_generation == executor->generation &&
		capsule->lifecycle_generation == response.lifecycle_generation &&
		capsule->exit.sequence == response.exit_sequence &&
		(capsule->exit.completion_pending ||
		 capsule->exit.reason == KVM_EXIT_HLT) &&
		capsule->exit.async_request_pending &&
		!capsule->exit.async_completion_ready;
	if (valid && detached_only && capsule->owner) {
		mutex_unlock(&domain->lock);
		return 0;
	}
	if (valid) {
		capsule->exit.async_request_pending = false;
		capsule->exit.async_completion_ready = true;
		capsule->exit.async_entry_authorized = false;
		*completed_capsule = capsule;
	}
	mutex_unlock(&domain->lock);
	executor->exit_completion_head++;
	/* Userspace may reuse the response slot after observing this head. */
	smp_store_release(&header->exit_completion_head,
			  executor->exit_completion_head);
	if (!valid)
		return -EINVAL;

	WRITE_ONCE(header->async_exit_completion_count,
		   READ_ONCE(header->async_exit_completion_count) + 1);
	return 1;
}

static int
kvm_exec_async_consume_detached(struct kvm_exec_executor *executor)
{
	struct kvm_exec_capsule *completed_capsule;
	int ret;

	do {
		completed_capsule = NULL;
		ret = kvm_exec_async_consume(executor, &completed_capsule, true);
	} while (ret > 0);

	return ret;
}

static void
kvm_exec_async_finish_completion_locked(struct kvm_exec_capsule *capsule)
{
	lockdep_assert_held(&capsule->domain->lock);

	WRITE_ONCE(capsule->exit.completion_pending, false);
	capsule->exit.async_request_pending = false;
	capsule->exit.async_completion_ready = false;
	capsule->exit.async_entry_authorized = false;
	capsule->exit.async_executor_generation = 0;
	atomic_cmpxchg(&capsule->block_reason, KVM_EXEC_BLOCK_VMM_EXIT,
		       KVM_EXEC_BLOCK_NONE);
}

static bool kvm_exec_async_blocks_entry(struct kvm_exec_capsule *capsule)
{
	if (capsule->portable)
		return capsule->portable->service_pending || capsule->portable->blocked ||
		       capsule->portable->at_consumed_output ||
		       (kvm_exec_entry_pending(capsule) && !capsule->portable->entry->authorized);
	return capsule->exit.async_request_pending ||
	       (capsule->exit.async_completion_ready &&
		!capsule->exit.async_entry_authorized) ||
	       capsule->exit.async_reentry_required;
}

static int
kvm_exec_async_apply_completion(struct kvm_exec_executor *executor,
				struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_domain *domain = executor->domain;
	u64 runtime_cycles;
	u32 cpu;
	u8 immediate_exit;
	bool pending;
	int run_ret;

	mutex_lock(&domain->lock);
	if (!capsule || !capsule->vcpu || capsule->running ||
	    (capsule->owner &&
	     (capsule->owner != executor ||
	      kvm_exec_current_capsule(executor) != capsule)) ||
	    capsule->exit.async_executor_generation != executor->generation ||
	    (!capsule->exit.completion_pending && capsule->exit.reason != KVM_EXIT_HLT) ||
	    !capsule->exit.async_completion_ready) {
		mutex_unlock(&domain->lock);
		return -EINVAL;
	}
	if (capsule->exit.reason == KVM_EXIT_HLT) {
		/* ACK retires observation only; exact selection still admits entry. */
		kvm_exec_async_finish_completion_locked(capsule);
		mutex_unlock(&domain->lock);
		wake_up_all(&domain->drain_wait);
		return 0;
	}
	WRITE_ONCE(capsule->running, true);
	capsule->exit.async_entry_authorized = true;
	mutex_unlock(&domain->lock);

	mutex_lock(&capsule->vcpu->mutex);
	immediate_exit = READ_ONCE(capsule->vcpu->run->immediate_exit);
	WRITE_ONCE(capsule->vcpu->run->immediate_exit, 1);
	run_ret = kvm_exec_vcpu_run(capsule, &runtime_cycles);
	WRITE_ONCE(capsule->vcpu->run->immediate_exit, immediate_exit);
	pending = kvm_arch_vcpu_exec_completion_pending(capsule->vcpu);
	cpu = get_cpu();
	put_cpu();
	kvm_exec_account_run(executor, capsule, cpu, runtime_cycles);
	mutex_unlock(&capsule->vcpu->mutex);

	mutex_lock(&domain->lock);
	WRITE_ONCE(capsule->running, false);
	if (!pending)
		kvm_exec_async_finish_completion_locked(capsule);
	mutex_unlock(&domain->lock);
	wake_up_all(&domain->drain_wait);

	if (pending)
		return -EIO;
	return run_ret == -EINTR ? 0 : -EPROTO;
}

static bool kvm_exec_exit_blocks_handoff(struct kvm_exec_capsule *capsule)
{
	return !capsule->portable && (capsule->exit.completion_pending ||
		capsule->exit.async_request_pending || capsule->exit.async_completion_ready);
}

static bool
kvm_exec_async_target_ready(struct kvm_exec_executor *executor,
			    struct kvm_exec_capsule *capsule)
{
	lockdep_assert_held(&executor->domain->lock);

	return capsule->exit.completion_pending &&
	       !capsule->exit.async_request_pending &&
	       capsule->exit.async_completion_ready &&
	       capsule->exit.async_reentry_required &&
	       capsule->exit.async_executor_generation == executor->generation;
}

static bool
kvm_exec_async_completion_inflight(struct kvm_exec_executor *executor,
				   struct kvm_exec_capsule *capsule)
{
	lockdep_assert_held(&executor->domain->lock);

	/* Portable admission authorizes completion on the actual current owner. */
	if (capsule->portable)
		return capsule->owner == executor && capsule->exit.completion_pending &&
		       !capsule->portable->service_pending && !capsule->portable->blocked;

	/*
	 * A synchronous response is applied by the KVM_RUN its capsule has
	 * entered, and the exit stays marked pending until the capsule's next
	 * exit is recorded.  The caller has established that the capsule is
	 * running, so that run retires the instruction before it delivers
	 * anything.
	 */
	if (capsule->exit.completion_pending &&
	    !capsule->exit.async_completion_ready &&
	    !capsule->exit.async_reentry_required)
		return true;

	/*
	 * Once a saved response has authorized entry, KVM_RUN first retires the
	 * completed PIO instruction and then resumes guest execution.  Keep the
	 * exit marked pending until the architecture confirms that retirement,
	 * but allow an exact interrupt while this exact capsule is already
	 * running.  Otherwise a compute-bound guest can neither reach another
	 * boundary nor accept the interrupt intended to create that boundary.
	 */
	return capsule->exit.completion_pending &&
	       !capsule->exit.async_request_pending &&
	       capsule->exit.async_completion_ready &&
	       capsule->exit.async_entry_authorized &&
	       !capsule->exit.async_reentry_required &&
	       capsule->exit.async_executor_generation == executor->generation;
}

static bool
kvm_exec_interrupt_in_service(struct kvm_exec_executor *executor,
			      struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_pending_interrupt interrupt = { };
	struct kvm_vcpu *vcpu;
	bool in_service;

	lockdep_assert_held(&executor->domain->lock);
	if (!kvm_exec_interrupt_snapshot(executor, &interrupt) ||
	    !kvm_exec_delivery_uses_local_apic(interrupt.delivery))
		return false;
	if (!capsule || !capsule->vcpu ||
	    capsule->capsule_id != interrupt.capsule_id ||
	    capsule->lifecycle_generation != interrupt.lifecycle_generation)
		return true;

	vcpu = capsule->vcpu;
	mutex_lock(&vcpu->mutex);
	in_service = kvm_arch_vcpu_exec_apic_in_service(vcpu, interrupt.vector);
	mutex_unlock(&vcpu->mutex);
	return in_service;
}

static void
kvm_exec_dispatch_finish(struct kvm_exec_executor *executor, u64 sequence,
			 u16 status)
{
	unsigned long flags;

	spin_lock_irqsave(&executor->dispatch_lock, flags);
	if (executor->inflight_sequence == sequence)
		executor->inflight_sequence = 0;
	if (executor->cancel_sequence == sequence)
		executor->cancel_sequence = 0;
	if (sequence >= executor->last_terminal_sequence) {
		executor->last_terminal_sequence = sequence;
		executor->last_terminal_status = status;
	}
	spin_unlock_irqrestore(&executor->dispatch_lock, flags);
}

static bool
kvm_exec_dispatch_begin(struct kvm_exec_executor *executor, u64 sequence,
			u16 *status)
{
	unsigned long flags;
	bool proceed = false;

	spin_lock_irqsave(&executor->dispatch_lock, flags);
	if (sequence <= executor->last_dispatch_sequence) {
		*status = KVM_EXEC_COMPLETE_REJECTED;
	} else {
		executor->last_dispatch_sequence = sequence;
		executor->inflight_sequence = sequence;
		if (executor->cancel_sequence < sequence)
			executor->cancel_sequence = 0;
		if (executor->cancel_sequence == sequence) {
			executor->cancel_sequence = 0;
			*status = KVM_EXEC_COMPLETE_CANCELLED_BEFORE_APPLY;
		} else {
			proceed = true;
		}
	}
	spin_unlock_irqrestore(&executor->dispatch_lock, flags);
	return proceed;
}

static bool kvm_exec_dispatch_cancelled(struct kvm_exec_executor *executor,
					u64 sequence)
{
	unsigned long flags;
	bool cancelled;

	spin_lock_irqsave(&executor->dispatch_lock, flags);
	cancelled = executor->cancel_sequence == sequence;
	spin_unlock_irqrestore(&executor->dispatch_lock, flags);
	return cancelled;
}

static void kvm_exec_dispatch_owner(struct kvm_exec_executor *executor,
				    struct kvm_exec_completion *completion)
{
	struct kvm_exec_capsule *current_capsule =
		kvm_exec_current_capsule(executor);

	if (!current_capsule)
		return;
	completion->owned_capsule_id = current_capsule->capsule_id;
	completion->owned_lifecycle_generation =
		current_capsule->lifecycle_generation;
}

static void
kvm_exec_dispatch_expect_entry(struct kvm_exec_executor *executor,
			       const struct kvm_exec_command *command,
			       const struct kvm_exec_capsule *capsule,
			       u32 timing_slot)
{
	if (!capsule) {
		executor->pending_entry_sequence = 0;
		executor->pending_entry_capsule_id = 0;
		executor->pending_entry_lifecycle_generation = 0;
		executor->pending_entry_timing_slot = 0;
		return;
	}

	executor->pending_entry_sequence = command->request_sequence;
	executor->pending_entry_capsule_id = capsule->capsule_id;
	executor->pending_entry_lifecycle_generation =
		capsule->lifecycle_generation;
	executor->pending_entry_timing_slot = timing_slot;
}

static void
kvm_exec_dispatch_expect_handoff_entry(
	struct kvm_exec_executor *executor,
	const struct kvm_exec_command *command,
	const struct kvm_exec_capsule *capsule,
	u32 timing_slot)
{
	if (!capsule) {
		executor->pending_handoff_entry_sequence = 0;
		executor->pending_handoff_entry_capsule_id = 0;
		executor->pending_handoff_entry_lifecycle_generation = 0;
		executor->pending_handoff_entry_timing_slot = 0;
		return;
	}

	executor->pending_handoff_entry_sequence = command->request_sequence;
	executor->pending_handoff_entry_capsule_id = capsule->capsule_id;
	executor->pending_handoff_entry_lifecycle_generation =
		capsule->lifecycle_generation;
	executor->pending_handoff_entry_timing_slot = timing_slot;
}

static u64
kvm_exec_dispatch_record_entry(struct kvm_exec_executor *executor,
			       struct kvm_exec_capsule *capsule,
			       struct kvm_exec_dispatch_header *header,
			       u64 *request_sequence)
{
	struct kvm_exec_tsc_timing_header *timing_header = NULL;
	struct kvm_exec_command_timing *timing;
	u64 entry_ns, sequence = executor->pending_entry_sequence;
	u64 handoff_sequence = executor->pending_handoff_entry_sequence;
	u64 entry_tsc = 0;

	if (!sequence && !handoff_sequence)
		return 0;
	entry_ns = kvm_exec_performance_ns(executor);
	if (kvm_exec_tsc_timing_enabled(executor)) {
		timing_header = kvm_exec_tsc_timing_header(executor);
		entry_tsc = kvm_arch_exec_host_tsc();
	}
	if (sequence &&
	    (executor->pending_entry_capsule_id != capsule->capsule_id ||
	     executor->pending_entry_lifecycle_generation !=
		     capsule->lifecycle_generation)) {
		kvm_exec_dispatch_expect_entry(executor, NULL, NULL, 0);
		sequence = 0;
	}
	if (sequence) {
		if (timing_header) {
			timing = kvm_exec_command_timing(
				executor, executor->pending_entry_timing_slot);
			if (READ_ONCE(timing->request_sequence) == sequence)
				WRITE_ONCE(timing->entry_attempt_tsc, entry_tsc);
			WRITE_ONCE(timing_header->last_entry_tsc, entry_tsc);
			/* Pairs with userspace's acquire load of the sequence. */
			smp_store_release(&timing_header->last_entry_sequence,
					  sequence);
		}
		WRITE_ONCE(header->last_entry_ns, entry_ns);
		/* Pairs with userspace's acquire load of the sequence. */
		smp_store_release(&header->last_entry_sequence, sequence);
		*request_sequence = sequence;
		kvm_exec_dispatch_expect_entry(executor, NULL, NULL, 0);
	}
	if (handoff_sequence &&
	    (executor->pending_handoff_entry_capsule_id != capsule->capsule_id ||
	     executor->pending_handoff_entry_lifecycle_generation !=
		     capsule->lifecycle_generation)) {
		kvm_exec_dispatch_expect_handoff_entry(executor, NULL, NULL, 0);
		handoff_sequence = 0;
	}
	if (handoff_sequence) {
		if (timing_header) {
			WRITE_ONCE(timing_header->last_handoff_entry_tsc,
				   entry_tsc);
			/* Pairs with userspace's acquire load of the sequence. */
			smp_store_release(
				&timing_header->last_handoff_entry_sequence,
				handoff_sequence);
		}
		WRITE_ONCE(header->last_handoff_entry_ns, entry_ns);
		/* Pairs with userspace's acquire load of the sequence. */
		smp_store_release(&header->last_handoff_entry_sequence,
				  handoff_sequence);
		kvm_exec_dispatch_expect_handoff_entry(executor, NULL, NULL, 0);
	}
	return entry_ns;
}

static void kvm_exec_dispatch_previous(struct kvm_exec_executor *executor,
				       struct kvm_exec_completion *completion)
{
	struct kvm_exec_capsule *current_capsule =
		kvm_exec_current_capsule(executor);

	if (!current_capsule)
		return;
	completion->previous_capsule_id = current_capsule->capsule_id;
	completion->previous_lifecycle_generation =
		current_capsule->lifecycle_generation;
}

/*
 * A gated command may only be applied at its source's matching output.  The
 * readiness check in kvm_exec_try_handoff() arms such a command and skips the
 * ordinary consumer, but a command can become visible after that check ran,
 * and the dispatcher iterates for unrelated reasons (kicks, interrupts,
 * signals) while the source keeps running.  Report whether the head command is
 * a valid gated command whose source is current and whose gate has not fired,
 * so the consumer leaves it at the head instead of applying it early.  Invalid,
 * cancelled, and mismatched commands still reach their terminal completions
 * exactly as before.
 */
static bool
kvm_exec_dispatch_gate_unsatisfied(struct kvm_exec_executor *executor,
				   struct kvm_exec_command *command)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_capsule *current_capsule;
	bool gated = command->flags & KVM_EXEC_CMD_F_PIO_WRITE_GATE;
	bool unsatisfied;

	if (!gated && !kvm_exec_consumed_output_negotiated(domain))
		return false;
	if (gated && !kvm_exec_consumed_output_negotiated(domain) &&
	    !(domain->negotiated_features & KVM_EXEC_FEATURE_PIO_WRITE_GATE))
		return false;
	if (!kvm_exec_dispatch_command_shape_valid(command) ||
	    !kvm_exec_entry_command_supported(domain, command) ||
	    command->domain_generation != domain->generation ||
	    command->executor_generation != executor->generation ||
	    ((command->flags & KVM_EXEC_CMD_F_GUARDED_TARGET) &&
	     !domain->control_region) ||
	    kvm_exec_dispatch_cancelled(executor, command->request_sequence))
		return false;

	mutex_lock(&domain->lock);
	current_capsule = kvm_exec_current_capsule(executor);
	if (gated)
		/*
		 * Held while the source has not reached the named output: not
		 * yet consumed, or not yet published.  An invalid gate is not
		 * held; the consumer rejects it.
		 */
		unsatisfied = current_capsule &&
			      current_capsule->capsule_id ==
				      command->expected_current_id &&
			      current_capsule->lifecycle_generation ==
				      command->expected_current_generation &&
			      kvm_exec_gate_waits(domain, current_capsule, command) &&
			      !kvm_exec_async_handoff_command(executor, current_capsule,
							      command);
	else
		unsatisfied = kvm_exec_entry_scope_holds(current_capsule, command);
	mutex_unlock(&domain->lock);
	return unsatisfied;
}

static int
kvm_exec_dispatch_consume(struct kvm_exec_executor *executor,
			  struct kvm_exec_completion *completion,
			  bool gate_checked)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_dispatch_header *header =
		kvm_exec_dispatch_header(executor);
	struct kvm_exec_command_timing *timing = NULL;
	struct kvm_exec_command command;
	struct kvm_exec_capsule *current_capsule, *target = NULL;
	struct kvm_exec_capsule *superseded_capsule = NULL;
	bool async_pio_handoff = false, ownership_changed = false;
	bool retained_slot;
	bool has_command, completion_full, supersede_interrupt = false;
	unsigned long flags;
	u32 timing_slot =
		executor->command_head % KVM_EXEC_DISPATCH_RING_ENTRIES;
	u16 status = KVM_EXEC_COMPLETE_REJECTED;
	int ret;

	ret = kvm_exec_dispatch_ring_state(executor, &has_command,
					   &completion_full);
	if (ret)
		return ret;
	if (!has_command)
		return 0;
	if (completion_full)
		return -ENOSPC;

	memcpy(&command,
	       &kvm_exec_dispatch_commands(executor)
		[executor->command_head % KVM_EXEC_DISPATCH_RING_ENTRIES],
	       sizeof(command));
	if (!gate_checked &&
	    kvm_exec_dispatch_gate_unsatisfied(executor, &command)) {
		WRITE_ONCE(executor->gated_command_waiting, true);
		return 0;
	}
	retained_slot = command.flags &
		(KVM_EXEC_CMD_F_SET_ENTRY | KVM_EXEC_CMD_F_CONTINUE_ENTRY);
	if (!retained_slot) {
		executor->command_head++;
		/* Pairs with userspace's acquire load before reusing this slot. */
		smp_store_release(&header->command_head, executor->command_head);
		WRITE_ONCE(header->last_consumed_sequence, command.request_sequence);
	}

	*completion = (struct kvm_exec_completion) {
		.size = sizeof(*completion),
		.request_sequence = command.request_sequence,
		.domain_generation = domain->generation,
		.executor_generation = executor->generation,
		.user_cookie = command.user_cookie,
		.consumed_ns = kvm_exec_performance_ns(executor),
		.executor_return_count = executor->return_count,
	};
	if (kvm_exec_tsc_timing_enabled(executor)) {
		timing = kvm_exec_command_timing(executor, timing_slot);
		memset(timing, 0, sizeof(*timing));
		timing->request_sequence = command.request_sequence;
		timing->consumed_tsc = kvm_arch_exec_host_tsc();
	}

	if (!kvm_exec_dispatch_begin(executor, command.request_sequence,
				     &status))
		goto terminal;
	if (!kvm_exec_dispatch_command_shape_valid(&command) ||
	    !kvm_exec_entry_command_supported(domain, &command) ||
	    command.domain_generation != domain->generation ||
	    command.executor_generation != executor->generation ||
	    ((command.flags & KVM_EXEC_CMD_F_GUARDED_TARGET) &&
	     !domain->control_region))
		goto terminal;

	mutex_lock(&domain->lock);
	current_capsule = kvm_exec_current_capsule(executor);
	kvm_exec_dispatch_previous(executor, completion);
	async_pio_handoff =
		kvm_exec_async_handoff_command(executor, current_capsule, &command);
	if ((!current_capsule && command.expected_current_id) ||
	    (current_capsule &&
	     (current_capsule->capsule_id != command.expected_current_id ||
	      current_capsule->lifecycle_generation !=
			command.expected_current_generation))) {
		status = KVM_EXEC_COMPLETE_CURRENT_MISMATCH;
		goto terminal_locked;
	}
	if ((command.flags & KVM_EXEC_CMD_F_SKIP_CONSUMED_OUTPUT) &&
	    !kvm_exec_consumed_registered(current_capsule)) {
		/* Only a capsule with registered outputs has a scope to skip. */
		status = KVM_EXEC_COMPLETE_REJECTED;
		goto terminal_locked;
	}
	if ((command.flags & KVM_EXEC_CMD_F_PIO_WRITE_GATE) &&
	    !kvm_exec_gate_applies(domain, current_capsule, &command)) {
		/* A consumed output not yet reached, or an invalid published gate. */
		status = KVM_EXEC_COMPLETE_REJECTED;
		goto terminal_locked;
	}
	if (current_capsule && !current_capsule->portable &&
	    current_capsule->exit.async_request_pending &&
	    !async_pio_handoff) {
		status = KVM_EXEC_COMPLETE_EXIT_PENDING;
		goto terminal_locked;
	}
	if (current_capsule && kvm_exec_exit_blocks_handoff(current_capsule) &&
	    !async_pio_handoff &&
	    (command.opcode != KVM_EXEC_CMD_SWITCH ||
	     command.target_capsule_id != current_capsule->capsule_id ||
	     command.target_lifecycle_generation !=
		current_capsule->lifecycle_generation)) {
		status = KVM_EXEC_COMPLETE_EXIT_PENDING;
		goto terminal_locked;
	}
	if (current_capsule &&
	    kvm_exec_interrupt_in_service(executor, current_capsule) &&
	    (command.opcode != KVM_EXEC_CMD_SWITCH ||
	     command.target_capsule_id != current_capsule->capsule_id ||
	     command.target_lifecycle_generation !=
		current_capsule->lifecycle_generation)) {
		status = KVM_EXEC_COMPLETE_INTERRUPT_PENDING;
		goto terminal_locked;
	}

	if (command.opcode == KVM_EXEC_CMD_SWITCH) {
		target = xa_load(&domain->capsules, command.target_capsule_id);
		if (!target || !target->vcpu) {
			status = KVM_EXEC_COMPLETE_TARGET_UNKNOWN;
			goto terminal_locked;
		}
		if (target->lifecycle_generation !=
				command.target_lifecycle_generation) {
			status = KVM_EXEC_COMPLETE_TARGET_STALE;
			goto terminal_locked;
		}
		if (command.flags & KVM_EXEC_CMD_F_RESUME_HALT) {
			if (!(domain->negotiated_features & KVM_EXEC_FEATURE_RESUME_HALT) ||
			    target->portable) {
				status = KVM_EXEC_COMPLETE_REJECTED;
				goto terminal_locked;
			}
			if (target->exit.sequence != command.reserved ||
			    target->exit.reason != KVM_EXIT_HLT || target->exit.run_flags) {
				status = KVM_EXEC_COMPLETE_TARGET_STALE;
				goto terminal_locked;
			}
		} else if ((domain->negotiated_features &
		     KVM_EXEC_FEATURE_LIFECYCLE_STATE) &&
		    atomic_read(&target->block_reason) == KVM_EXEC_BLOCK_HLT) {
			status = KVM_EXEC_COMPLETE_TARGET_BLOCKED;
			goto terminal_locked;
		}
		if (target != current_capsule &&
		    kvm_exec_exit_blocks_handoff(target) &&
		    !kvm_exec_async_target_ready(executor, target)) {
			status = KVM_EXEC_COMPLETE_EXIT_PENDING;
			goto terminal_locked;
		}
		if (current_capsule &&
		    current_capsule->vcpu->kvm != target->vcpu->kvm &&
		    !(domain->negotiated_features &
				KVM_EXEC_FEATURE_CROSS_VM_CHAIN)) {
			status = KVM_EXEC_COMPLETE_CROSS_VM_DISABLED;
			goto terminal_locked;
		}
		if ((target->owner &&
		     (target->owner != executor || target != current_capsule)) ||
		    target->running) {
			status = KVM_EXEC_COMPLETE_TARGET_BUSY;
			goto terminal_locked;
		}
		if (target->portable) {
			if ((command.flags & KVM_EXEC_CMD_F_GUARDED_TARGET) &&
			    command.reserved != target->portable->boundary_epoch) {
				status = KVM_EXEC_COMPLETE_TARGET_STALE;
				goto terminal_locked;
			}
			ret = kvm_exec_portable_preflight(target);
			if (!ret)
				ret = kvm_exec_entry_preflight(executor, target,
							 &command, timing_slot);
			if (ret) {
				status = ret == -EAGAIN ? KVM_EXEC_COMPLETE_EXIT_PENDING :
					 KVM_EXEC_COMPLETE_TARGET_BLOCKED;
				goto terminal_locked;
			}
		}
	}

	/* Cancellation and ownership replacement share one serialized apply point. */
	spin_lock_irqsave(&executor->dispatch_lock, flags);
	if (executor->cancel_sequence == command.request_sequence) {
		spin_unlock_irqrestore(&executor->dispatch_lock, flags);
		status = KVM_EXEC_COMPLETE_CANCELLED_BEFORE_APPLY;
		goto terminal_locked;
	}
	if (current_capsule && current_capsule->portable) {
		if (current_capsule->portable->at_consumed_output)
			completion->flags |= KVM_EXEC_COMPLETE_F_AT_CONSUMED_OUTPUT;
		/* The explicit end of an open entry scope, without a consumed output. */
		if (command.flags & KVM_EXEC_CMD_F_SKIP_CONSUMED_OUTPUT)
			current_capsule->portable->entry_scope_open = false;
	}
	if (command.opcode == KVM_EXEC_CMD_RELEASE) {
		completion->handoff_started_ns =
			kvm_exec_performance_ns(executor);
		if (timing)
			timing->handoff_started_tsc =
				kvm_arch_exec_host_tsc();
		supersede_interrupt = true;
		superseded_capsule = current_capsule;
		if (current_capsule) {
			current_capsule->exit.async_entry_authorized = false;
			current_capsule->exit.async_reentry_required = false;
			atomic_cmpxchg(&current_capsule->block_reason,
				       KVM_EXEC_BLOCK_VMM_EXIT,
				       KVM_EXEC_BLOCK_NONE);
			current_capsule->owner = NULL;
			kvm_exec_portable_release(current_capsule);
		}
		kvm_exec_set_current_capsule(executor, NULL);
		kvm_exec_dispatch_expect_entry(executor, &command, NULL, 0);
		kvm_exec_dispatch_expect_handoff_entry(
			executor, &command, NULL, 0);
		atomic64_inc(&executor->release_count);
		status = KVM_EXEC_COMPLETE_RETURNED;
	} else {
		completion->handoff_started_ns =
			kvm_exec_performance_ns(executor);
		if (timing)
			timing->handoff_started_tsc =
				kvm_arch_exec_host_tsc();
		if (command.flags & KVM_EXEC_CMD_F_RESUME_HALT) {
			/* HLT already advanced RIP and left architectural mp_state runnable.
			 * Explicit VMM admission wakes this exact software halt; it does
			 * not fabricate a guest interrupt or clear any other block reason.
			 */
			if (atomic_cmpxchg(&target->block_reason, KVM_EXEC_BLOCK_HLT,
					   KVM_EXEC_BLOCK_NONE) == KVM_EXEC_BLOCK_HLT)
				atomic64_inc(&target->wake_count);
		}
		ownership_changed = current_capsule != target;
		if (current_capsule != target) {
			supersede_interrupt = true;
			superseded_capsule = current_capsule;
			if (current_capsule) {
				current_capsule->exit.async_entry_authorized = false;
				if (!async_pio_handoff)
					current_capsule->exit.async_reentry_required =
						false;
				current_capsule->owner = NULL;
				kvm_exec_portable_release(current_capsule);
			}
			target->owner = executor;
			kvm_exec_set_current_capsule(executor, target);
			atomic64_inc(&executor->switch_count);
		}
		if (target->portable) {
			kvm_exec_portable_accept(target);
			kvm_exec_entry_admit(target, &command);
			/* A selection lifts an ended capsule's entry block. */
			target->portable->at_consumed_output = false;
			/* An entry scope opens when its supplied state is admitted. */
			if ((command.flags & KVM_EXEC_CMD_F_SET_ENTRY) &&
			    target->portable->consumed_registered &&
			    target->portable->consumed_entry_scoped)
				target->portable->entry_scope_open = true;
		}
		if (async_pio_handoff)
			completion->flags |=
				KVM_EXEC_COMPLETE_F_ASYNC_PIO_HANDOFF;
		atomic_cmpxchg(&target->block_reason, KVM_EXEC_BLOCK_VMM_EXIT,
			       KVM_EXEC_BLOCK_NONE);
		if (target->exit.async_completion_ready)
			target->exit.async_entry_authorized = true;
		target->exit.async_reentry_required = false;
		kvm_exec_dispatch_expect_entry(executor, &command, target,
					       timing_slot);
		if (ownership_changed)
			kvm_exec_dispatch_expect_handoff_entry(executor, &command,
						       target, timing_slot);
		status = KVM_EXEC_COMPLETE_APPLIED;
	}
	executor->inflight_sequence = 0;
	if (executor->cancel_sequence == command.request_sequence)
		executor->cancel_sequence = 0;
	executor->last_terminal_sequence = command.request_sequence;
	executor->last_terminal_status = status;
	spin_unlock_irqrestore(&executor->dispatch_lock, flags);
	completion->status = status;
	completion->applied_ns = kvm_exec_performance_ns(executor);
	if (timing)
		timing->applied_tsc = kvm_arch_exec_host_tsc();
	/*
	 * Ownership is now installed and cancellation must reconcile as APPLIED.
	 * Keep domain->lock across interrupt disarm so no new publication, capsule
	 * claim, or guest entry can race the old capsule.  Disarm outside the
	 * dispatch spinlock because the architecture path takes vcpu->mutex.
	 */
	if (supersede_interrupt)
		kvm_exec_interrupt_abort_capsule(executor, superseded_capsule, true);
	kvm_exec_dispatch_owner(executor, completion);
	mutex_unlock(&domain->lock);
	if (status == KVM_EXEC_COMPLETE_APPLIED ||
	    status == KVM_EXEC_COMPLETE_RETURNED)
		WRITE_ONCE(header->last_applied_sequence,
			   command.request_sequence);
	goto consumed;

terminal_locked:
	mutex_unlock(&domain->lock);
terminal:
	completion->status = status;
	if (status == KVM_EXEC_COMPLETE_CANCELLED_BEFORE_APPLY)
		atomic64_inc(&executor->cancelled_count);
	else
		atomic64_inc(&executor->rejected_count);
	mutex_lock(&domain->lock);
	if (!completion->previous_capsule_id)
		kvm_exec_dispatch_previous(executor, completion);
	kvm_exec_dispatch_owner(executor, completion);
	kvm_exec_notify_failed_selection(executor, &command, status);
	mutex_unlock(&domain->lock);
	kvm_exec_dispatch_finish(executor, command.request_sequence, status);
consumed:
	if (retained_slot) {
		executor->command_head++;
		/* The sidecar is private or rejected before its slot becomes reusable. */
		smp_store_release(&header->command_head, executor->command_head);
		WRITE_ONCE(header->last_consumed_sequence, command.request_sequence);
	}
	return 1;
}

static void
kvm_exec_dispatch_publish(struct kvm_exec_executor *executor,
			  struct kvm_exec_completion *completion)
{
	struct kvm_exec_dispatch_header *header =
		kvm_exec_dispatch_header(executor);
	struct kvm_exec_completion *slot =
		&kvm_exec_dispatch_completions(executor)
		 [executor->completion_tail % KVM_EXEC_DISPATCH_RING_ENTRIES];

	memcpy(slot, completion, sizeof(*completion));
	executor->completion_tail++;
	/* Pairs with userspace's acquire load before reading this completion. */
	smp_store_release(&header->completion_tail,
			  executor->completion_tail);
}

static int kvm_exec_try_handoff(struct kvm_exec_executor *executor,
				struct kvm_exec_completion *completion,
				bool completion_pending,
				int *readiness,
				bool *async_handoff_applied)
{
	int ret;

	*async_handoff_applied = false;
	*readiness = completion_pending ? KVM_EXEC_HANDOFF_NONE :
		kvm_exec_async_handoff_ready(executor);
	WRITE_ONCE(executor->gated_command_waiting,
		   *readiness == KVM_EXEC_HANDOFF_ARMED);
	if (*readiness < 0)
		return *readiness;
	if (*readiness != KVM_EXEC_HANDOFF_READY)
		return 0;

	memset(completion, 0, sizeof(*completion));
	ret = kvm_exec_dispatch_consume(executor, completion, true);
	if (ret <= 0)
		return ret;
	if (completion->status == KVM_EXEC_COMPLETE_APPLIED &&
	    completion->owned_capsule_id) {
		*async_handoff_applied =
			completion->flags &
			KVM_EXEC_COMPLETE_F_ASYNC_PIO_HANDOFF;
	} else {
		kvm_exec_dispatch_publish(executor, completion);
	}
	return ret;
}

/*
 * BOUNDARY_REQUEST: the user-written request counter, zero without the
 * feature.  Any value only causes a boundary return, which grants nothing.
 * A publisher stores it, fences and kicks only a dispatcher advertising sleep;
 * the dispatcher advertises sleep, fences and rereads it in kvm_exec_ready().
 */
static u64 kvm_exec_boundary_request(struct kvm_exec_executor *executor)
{
	if (!kvm_exec_boundary_request_negotiated(executor->domain))
		return 0;
	return READ_ONCE(kvm_exec_dispatch_header(executor)->boundary_return_request);
}

static bool kvm_exec_ready(struct kvm_exec_executor *executor, u64 kick_epoch,
			   bool boundary)
{
	struct kvm_exec_dispatch_header *header =
		kvm_exec_dispatch_header(executor);
	u64 command_tail, exit_completion_tail;

	/* Pairs with userspace's release publication of a command entry. */
	command_tail = smp_load_acquire(&header->command_tail);
	/* Pairs with userspace's release publication of an exit completion. */
	exit_completion_tail = smp_load_acquire(&header->exit_completion_tail);
	return READ_ONCE(executor->domain->paused) ||
	       READ_ONCE(executor->domain->stopping) ||
	       atomic64_read(&executor->kick_epoch) != kick_epoch ||
	       /* A boundary return changes only its own epoch or counter. */
	       (boundary &&
		(atomic64_read(&executor->boundary_return_epoch) !=
			executor->consumed_boundary_return_epoch ||
		 kvm_exec_boundary_request(executor) !=
			executor->consumed_boundary_request)) ||
	       (command_tail != executor->command_head &&
		!READ_ONCE(executor->gated_command_waiting)) ||
	       exit_completion_tail != executor->exit_completion_head;
}

/*
 * A boundary return is honored at a pass boundary where no selected entry
 * waits to enter, so it never leaves an entry interrupted.  Only consumed-output
 * domains accept the request.
 */
static bool kvm_exec_consume_boundary_return(struct kvm_exec_executor *executor,
					     struct kvm_exec_capsule *capsule)
{
	u64 epoch = atomic64_read(&executor->boundary_return_epoch);
	u64 request = kvm_exec_boundary_request(executor);

	if ((epoch == executor->consumed_boundary_return_epoch &&
	     request == executor->consumed_boundary_request) ||
	    (capsule && kvm_exec_entry_pending(capsule)))
		return false;
	executor->consumed_boundary_return_epoch = epoch;
	executor->consumed_boundary_request = request;
	return true;
}

static bool kvm_exec_consume_return_kick(struct kvm_exec_executor *executor)
{
	u64 epoch = atomic64_read(&executor->return_kick_epoch);

	if (epoch == executor->consumed_return_kick_epoch)
		return false;
	executor->consumed_return_kick_epoch = epoch;
	return READ_ONCE(executor->mapped_boundary_return_kick_epoch) < epoch;
}

/*
 * Missing an interrupt accepted concurrently with this unlocked check is the
 * same as accepting it just after a locked snapshot, which delivery already
 * tolerates: a direct kick follows acceptance, the dispatcher rechecks the kick
 * epoch before entry, and the kick stops a run that already entered.
 */
static bool kvm_exec_interrupt_idle(struct kvm_exec_executor *executor)
{
	return !READ_ONCE(executor->pending_interrupt_sequence);
}

static bool
kvm_exec_interrupt_snapshot(struct kvm_exec_executor *executor,
			    struct kvm_exec_pending_interrupt *interrupt)
{
	unsigned long flags;
	bool pending;

	if (kvm_exec_interrupt_idle(executor))
		return false;
	spin_lock_irqsave(&executor->interrupt_lock, flags);
	pending = executor->pending_interrupt_sequence != 0;
	if (pending && interrupt) {
		interrupt->sequence = executor->pending_interrupt_sequence;
		interrupt->capsule_id = executor->pending_interrupt_capsule_id;
		interrupt->lifecycle_generation =
			executor->pending_interrupt_lifecycle_generation;
		interrupt->vector = executor->pending_interrupt_vector;
		interrupt->flags = executor->pending_interrupt_flags;
		interrupt->delivery = executor->pending_interrupt_delivery;
	}
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);
	return pending;
}

static void
kvm_exec_interrupt_clear_locked(struct kvm_exec_executor *executor,
				bool applied)
{
	lockdep_assert_held(&executor->interrupt_lock);
	WRITE_ONCE(executor->pending_interrupt_sequence, 0);
	executor->pending_interrupt_capsule_id = 0;
	executor->pending_interrupt_lifecycle_generation = 0;
	executor->pending_interrupt_vector = 0;
	executor->pending_interrupt_flags = 0;
	executor->pending_interrupt_delivery = 0;
	executor->pending_interrupt_arch_queued = false;
	executor->pending_interrupt_handler_observed = false;
	if (applied)
		executor->interrupt_applied_count++;
}

static void
kvm_exec_interrupt_finish(struct kvm_exec_executor *executor, u64 sequence,
			  bool applied)
{
	unsigned long flags;

	spin_lock_irqsave(&executor->interrupt_lock, flags);
	if (executor->pending_interrupt_sequence == sequence)
		kvm_exec_interrupt_clear_locked(executor, applied);
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);
}

static void kvm_exec_interrupt_set_queued(struct kvm_exec_executor *executor,
					  u64 sequence)
{
	unsigned long flags;

	spin_lock_irqsave(&executor->interrupt_lock, flags);
	if (executor->pending_interrupt_sequence == sequence)
		executor->pending_interrupt_arch_queued = true;
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);
}

static void
kvm_exec_interrupt_retain_halt(struct kvm_exec_executor *executor,
			       const struct kvm_exec_pending_interrupt *interrupt)
{
	unsigned long flags;

	if (!(interrupt->flags & KVM_EXEC_INTERRUPT_F_RETAIN_HLT))
		return;
	spin_lock_irqsave(&executor->interrupt_lock, flags);
	WRITE_ONCE(executor->retained_halt_capsule_id, interrupt->capsule_id);
	executor->retained_halt_lifecycle_generation =
		interrupt->lifecycle_generation;
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);
}

static void kvm_exec_interrupt_clear_retained_halt(
	struct kvm_exec_executor *executor)
{
	unsigned long flags;

	/*
	 * Retention stores the capsule first. Missing a concurrent retention is
	 * the same as a locked clear that ran before it.
	 */
	if (!READ_ONCE(executor->retained_halt_capsule_id))
		return;
	spin_lock_irqsave(&executor->interrupt_lock, flags);
	WRITE_ONCE(executor->retained_halt_capsule_id, 0);
	executor->retained_halt_lifecycle_generation = 0;
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);
}

static bool kvm_exec_interrupt_retains_halt(struct kvm_exec_executor *executor,
					    struct kvm_exec_capsule *capsule)
{
	unsigned long flags;
	bool retain;

	spin_lock_irqsave(&executor->interrupt_lock, flags);
	retain = executor->retained_halt_capsule_id == capsule->capsule_id &&
		executor->retained_halt_lifecycle_generation ==
			capsule->lifecycle_generation;
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);
	return retain;
}

static bool kvm_exec_interrupt_consume_retained_halt(
	struct kvm_exec_executor *executor, struct kvm_exec_capsule *capsule)
{
	unsigned long flags;
	bool retain;

	spin_lock_irqsave(&executor->interrupt_lock, flags);
	retain = executor->retained_halt_capsule_id == capsule->capsule_id &&
		executor->retained_halt_lifecycle_generation ==
			capsule->lifecycle_generation;
	if (retain) {
		WRITE_ONCE(executor->retained_halt_capsule_id, 0);
		executor->retained_halt_lifecycle_generation = 0;
	}
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);
	return retain;
}

/*
 * WAIT_CONTINUE: a wait boundary is an exit by which the guest only waits for
 * the VMM to produce something, so it can complete without an answer.  A guest
 * HLT is the only one; an exit that a capsule registers as its wait would be
 * classified here and completed where a continued HLT re-enters.
 */
static bool kvm_exec_wait_boundary(struct kvm_exec_executor *executor,
				   struct kvm_exec_capsule *capsule,
				   const struct kvm_exec_exit_state *exit)
{
	return (executor->domain->negotiated_features &
		KVM_EXEC_FEATURE_WAIT_CONTINUE) &&
	       exit->reason == KVM_EXIT_HLT && !exit->run_flags;
}

/*
 * Before a wait boundary is reported, poll wait_wake_sequence for at most the
 * explicit halt-poll limit of the capsule's VM (KVM_CAP_HALT_POLL), as a
 * halting vCPU polls before it blocks; the module-wide default never applies.
 * This only delays the report: kvm_exec_wait_continues() decides, and a stale
 * wait_wake_seen merely ends the poll early or late.
 */
static void kvm_exec_wait_poll(struct kvm_exec_executor *executor,
			       struct kvm_exec_capsule *capsule, u64 kick_epoch)
{
	struct kvm_exec_dispatch_header *header = kvm_exec_dispatch_header(executor);
	struct kvm_vcpu *vcpu = capsule->vcpu;
	u64 seen = READ_ONCE(executor->wait_wake_seen);
	unsigned int limit_ns;
	ktime_t stop;

	if (!READ_ONCE(vcpu->kvm->override_halt_poll_ns))
		return;
	/* Pairs with the smp_wmb() of KVM_CAP_HALT_POLL. */
	smp_rmb();
	limit_ns = READ_ONCE(vcpu->kvm->max_halt_poll_ns);
	/* Pairs with the VMM's release advance, here and below. */
	if (!limit_ns || smp_load_acquire(&header->wait_wake_sequence) != seen)
		return;
	++vcpu->stat.generic.halt_attempted_poll;
	stop = ktime_add_ns(ktime_get(), limit_ns);
	do {
		if (kvm_exec_ready(executor, kick_epoch, true) ||
		    /* An exact interrupt publication waits for this boundary. */
		    READ_ONCE(executor->retained_halt_capsule_id) ||
		    signal_pending(current))
			return;
		cpu_relax();
		if (smp_load_acquire(&header->wait_wake_sequence) != seen) {
			++vcpu->stat.generic.halt_successful_poll;
			return;
		}
	} while (kvm_vcpu_can_poll(ktime_get(), stop));
}

/*
 * WAIT_CONTINUE: a wait boundary of the current capsule completes without a
 * report when the VMM advanced wait_wake_sequence since that capsule's
 * previous wait boundary (or its selection on this executor) and nothing waits
 * for the dispatcher. Work the VMM produced while the capsule waited at a
 * reported boundary therefore keeps it resident at its next one too. The
 * capsule never stops being current, so this changes no ownership, records no
 * exit and publishes no boundary. Each wait boundary consumes the advances
 * before it: one continuation per advance.
 */
static bool kvm_exec_wait_continues(struct kvm_exec_executor *executor,
				    struct kvm_exec_capsule *capsule,
				    u64 kick_epoch)
{
	struct kvm_exec_dispatch_header *header = kvm_exec_dispatch_header(executor);
	u64 sequence;
	bool advanced;

	sequence = smp_load_acquire(&header->wait_wake_sequence);
	advanced = sequence != executor->wait_wake_seen;
	WRITE_ONCE(executor->wait_wake_seen, sequence);
	if (!advanced || kvm_exec_ready(executor, kick_epoch, true) ||
	    /* An exact interrupt publication waits for this HLT as its boundary. */
	    kvm_exec_interrupt_retains_halt(executor, capsule))
		return false;
	WRITE_ONCE(header->wait_continue_count,
		   READ_ONCE(header->wait_continue_count) + 1);
	return true;
}

static void
kvm_exec_interrupt_abort_capsule(struct kvm_exec_executor *executor,
				 struct kvm_exec_capsule *capsule,
				 bool superseded)
{
	struct kvm_exec_pending_interrupt interrupt = { };
	struct kvm_vcpu *vcpu;

	lockdep_assert_held(&executor->domain->lock);
	lockdep_assert_not_held(&executor->dispatch_lock);
	if (kvm_exec_interrupt_snapshot(executor, &interrupt)) {
		if (interrupt.delivery ==
		    KVM_EXEC_INTERRUPT_DELIVERY_DIRECT_KICK) {
			if (capsule && capsule->vcpu &&
			    capsule->capsule_id == interrupt.capsule_id &&
			    capsule->lifecycle_generation ==
				interrupt.lifecycle_generation) {
				vcpu = capsule->vcpu;
				mutex_lock(&vcpu->mutex);
				kvm_arch_vcpu_exec_cancel_direct(vcpu, interrupt.vector);
				mutex_unlock(&vcpu->mutex);
			}
		} else if (kvm_exec_delivery_uses_local_apic(interrupt.delivery)) {
			if (capsule && capsule->vcpu &&
			    capsule->capsule_id == interrupt.capsule_id &&
			    capsule->lifecycle_generation ==
				interrupt.lifecycle_generation) {
				mutex_lock(&capsule->vcpu->mutex);
				kvm_arch_vcpu_exec_cancel_local_apic_interrupt(
					capsule->vcpu, interrupt.vector);
				mutex_unlock(&capsule->vcpu->mutex);
			}
			if (interrupt.delivery ==
			    KVM_EXEC_INTERRUPT_DELIVERY_POSTED) {
				unsigned long flags;

				spin_lock_irqsave(&executor->interrupt_lock, flags);
				if (superseded)
					executor->interrupt_posted_superseded_count++;
				else
					executor->interrupt_posted_disarmed_count++;
				spin_unlock_irqrestore(&executor->interrupt_lock, flags);
			}
		}
		kvm_exec_interrupt_finish(executor, interrupt.sequence, false);
	}
	kvm_exec_interrupt_clear_retained_halt(executor);
}

static void kvm_exec_interrupt_abort(struct kvm_exec_executor *executor,
				     bool superseded)
{
	kvm_exec_interrupt_abort_capsule(executor,
					 kvm_exec_current_capsule(executor),
					 superseded);
}

void kvm_exec_domain_apic_interrupt_delivered(struct kvm_vcpu *vcpu,
					       u32 vector)
{
	struct kvm_exec_capsule *capsule = READ_ONCE(vcpu->exec_capsule);
	struct kvm_exec_executor *executor;
	unsigned long flags;

	if (!capsule)
		return;
	executor = READ_ONCE(capsule->owner);
	if (!executor)
		return;

	spin_lock_irqsave(&executor->interrupt_lock, flags);
	if (executor->pending_interrupt_sequence &&
	    kvm_exec_delivery_uses_local_apic(
		executor->pending_interrupt_delivery) &&
	    executor->pending_interrupt_capsule_id == capsule->capsule_id &&
	    executor->pending_interrupt_lifecycle_generation ==
		capsule->lifecycle_generation &&
	    executor->pending_interrupt_vector == vector &&
	    !executor->pending_interrupt_handler_observed) {
		executor->pending_interrupt_handler_observed = true;
		executor->interrupt_handler_delivery_count++;
	}
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);
}

void kvm_exec_domain_apic_eoi(struct kvm_vcpu *vcpu, u32 vector)
{
	struct kvm_exec_capsule *capsule = READ_ONCE(vcpu->exec_capsule);
	struct kvm_exec_executor *executor;
	unsigned long flags;
	bool retired = false;

	if (!capsule)
		return;
	executor = READ_ONCE(capsule->owner);
	if (!executor)
		return;

	spin_lock_irqsave(&executor->interrupt_lock, flags);
	if (executor->pending_interrupt_sequence &&
	    kvm_exec_delivery_uses_local_apic(
		executor->pending_interrupt_delivery) &&
	    executor->pending_interrupt_capsule_id == capsule->capsule_id &&
	    executor->pending_interrupt_lifecycle_generation ==
		capsule->lifecycle_generation &&
	    executor->pending_interrupt_vector == vector &&
	    executor->pending_interrupt_handler_observed) {
		if (executor->pending_interrupt_delivery ==
		    KVM_EXEC_INTERRUPT_DELIVERY_POSTED) {
			u64 exits =
				kvm_arch_vcpu_exec_posted_notification_exits(vcpu);

			executor->interrupt_posted_target_exit_count +=
				exits -
				executor->interrupt_posted_target_exit_baseline;
			executor->interrupt_posted_target_exit_baseline = exits;
		}
		kvm_exec_interrupt_clear_locked(executor, true);
		executor->interrupt_eoi_count++;
		retired = true;
	}
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);
	if (retired)
		kvm_exec_notify_dispatcher(executor);
}

static void kvm_exec_refresh_interrupt(struct kvm_exec_executor *executor,
				       struct kvm_vcpu *vcpu)
{
	struct kvm_exec_capsule *capsule;
	unsigned long flags;
	u32 delivery;
	u32 vector;
	u64 exits;

	/* One accepted during this run is refreshed at the next boundary. */
	if (kvm_exec_interrupt_idle(executor))
		return;
	spin_lock_irqsave(&executor->interrupt_lock, flags);
	if (!executor->pending_interrupt_sequence)
		goto out;
	delivery = executor->pending_interrupt_delivery;
	vector = executor->pending_interrupt_vector;
	switch (delivery) {
	case KVM_EXEC_INTERRUPT_DELIVERY_DIRECT_KICK:
		if (!executor->pending_interrupt_arch_queued ||
		    kvm_arch_vcpu_exec_direct_pending(vcpu, vector))
			break;
		/*
		 * Keep the exact vector owned until this run boundary proves KVM no
		 * longer needs to inject or reinject it.  A replacement command can
		 * otherwise leak the vector into a later entry of the old capsule.
		 */
		kvm_exec_interrupt_clear_locked(executor, true);
		break;
	case KVM_EXEC_INTERRUPT_DELIVERY_POSTED:
		capsule = READ_ONCE(vcpu->exec_capsule);
		if (!capsule || READ_ONCE(capsule->owner) != executor ||
		    executor->pending_interrupt_capsule_id != capsule->capsule_id ||
		    executor->pending_interrupt_lifecycle_generation !=
			capsule->lifecycle_generation ||
		    kvm_arch_vcpu_exec_apic_interrupt_pending(vcpu, vector))
			break;

		/*
		 * Empty PIR/IRR/ISR state at this owned run boundary proves that APICv
		 * delivered the exact vector and the guest issued EOI.  Retire it in
		 * the same locked transaction that performs that revalidation.
		 */
		if (!executor->pending_interrupt_handler_observed) {
			executor->pending_interrupt_handler_observed = true;
			executor->interrupt_handler_delivery_count++;
		}
		exits = kvm_arch_vcpu_exec_posted_notification_exits(vcpu);
		executor->interrupt_posted_target_exit_count +=
			exits - executor->interrupt_posted_target_exit_baseline;
		executor->interrupt_posted_target_exit_baseline = exits;
		kvm_exec_interrupt_clear_locked(executor, true);
		executor->interrupt_eoi_count++;
		/* This function runs on the sole dispatcher; it cannot wake itself. */
		break;
	default:
		break;
	}
out:
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);
}

static bool kvm_exec_dispatch_failed(const struct kvm_exec_run_dispatch *run)
{
	if (run->return_reason == KVM_EXEC_RETURN_DISPATCH_EMPTY)
		return !(run->flags & KVM_EXEC_DISPATCH_F_RETURN_IF_EMPTY);

	return run->return_reason == KVM_EXEC_RETURN_CPU_MIGRATED ||
	       run->return_reason == KVM_EXEC_RETURN_WAIT_FAILED ||
	       run->return_reason == KVM_EXEC_RETURN_COMPLETION_FULL ||
	       run->return_reason == KVM_EXEC_RETURN_DISPATCH_CORRUPT ||
	       run->return_reason == KVM_EXEC_RETURN_INVALID_COMPLETION;
}

static void kvm_exec_dispatch_run_owner(struct kvm_exec_executor *executor,
					struct kvm_exec_run_dispatch *run)
{
	struct kvm_exec_capsule *capsule = kvm_exec_current_capsule(executor);

	if (!capsule)
		return;
	run->owned_capsule_id = capsule->capsule_id;
	run->owned_lifecycle_generation = capsule->lifecycle_generation;
	if (capsule->portable) {
		/* Publish completion progress even without a new architectural exit. */
		if (run->return_reason == KVM_EXEC_RETURN_SIGNAL ||
		    run->return_reason == KVM_EXEC_RETURN_DOMAIN_PAUSED) {
			if (!kvm_exec_consumed_settled(capsule))
				kvm_exec_portable_advance(capsule);
			kvm_exec_publish_capsule_status(capsule);
		}
		if (kvm_exec_entry_pending(capsule)) {
			struct kvm_exec_entry_record *entry = capsule->portable->entry;

			entry->authorized = false;
			if (entry->phase == KVM_EXEC_ENTRY_PHASE_PENDING) {
				entry->phase = KVM_EXEC_ENTRY_PHASE_INTERRUPTED;
				entry->error = run->run_result;
			}
			kvm_exec_publish_entry(capsule);
		}
		/* An interruption keeps the existing service identity, even without a callback. */
		run->exit_sequence = capsule->exit.sequence;
		if (capsule->exit.completion_pending)
			run->exit_flags = KVM_EXEC_EXIT_F_COMPLETION_PENDING;
		return;
	}
	if (!(executor->domain->negotiated_features &
	      KVM_EXEC_FEATURE_SYNC_EXITS))
		return;
	/*
	 * A forced return is a distinct userspace service boundary even when it
	 * does not replace capsule->exit.  Allocate its tag in the kernel so it
	 * cannot collide with the next architectural KVM exit.  A return while a
	 * read completion is still pending must retain the issuing exit's tag.
	 */
	if (run->return_reason != KVM_EXEC_RETURN_SIGNAL &&
	    (executor->domain->negotiated_features & KVM_EXEC_FEATURE_MAPPED_HALT) &&
	    capsule->exit.reason == KVM_EXIT_HLT && capsule->exit.async_reentry_required) {
		run->exit_sequence = capsule->exit.sequence;
		run->exit_flags = KVM_EXEC_EXIT_F_MAPPED_HALT;
		return;
	}
	if (run->return_reason == KVM_EXEC_RETURN_SIGNAL &&
	    !capsule->exit.completion_pending) {
		run->exit_sequence =
			kvm_exec_next_exit_sequence_locked(capsule);
		return;
	}
	if (capsule->exit.sequence) {
		run->exit_sequence = capsule->exit.sequence;
		if (capsule->exit.completion_pending)
			run->exit_flags =
				KVM_EXEC_EXIT_F_COMPLETION_PENDING;
	}
}

/* The dispatcher's return bookkeeping under the domain mutex. */
static void kvm_exec_dispatch_return_locked(struct kvm_exec_executor *executor,
					    struct kvm_exec_run_dispatch *run,
					    bool active)
{
	lockdep_assert_held(&executor->domain->lock);
	kvm_exec_interrupt_clear_retained_halt(executor);
	kvm_exec_dispatch_run_owner(executor, run);
	if (active)
		atomic_dec(&executor->domain->active_runs);
}

/*
 * Whether the capsule just recorded one of its registered outputs: a single,
 * fully snapshotted output PIO of exactly a registered port, width and value
 * whose completion is still pending.  An entry-scoped capsule consumes only
 * inside an open entry scope.  Remembers which registration matched.
 */
static bool kvm_exec_consumed_output_matches(struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_portable_state *portable = capsule->portable;
	struct kvm_exec_exit_state *exit = &capsule->exit;
	u32 value = 0;
	u8 i;

	lockdep_assert_held(&capsule->domain->lock);
	if (!kvm_exec_consumed_registered(capsule) ||
	    (portable->consumed_entry_scoped && !portable->entry_scope_open) ||
	    exit->run_flags ||
	    exit->reason != KVM_EXIT_IO || exit->direction != KVM_EXIT_IO_OUT ||
	    exit->count != 1 || !exit->payload_valid || !exit->completion_pending ||
	    exit->len > sizeof(value))
		return false;
	memcpy(&value, exit->data, exit->len);
	for (i = 0; i < portable->nr_consumed; i++) {
		if (portable->consumed[i].port == exit->address &&
		    portable->consumed[i].width == exit->len &&
		    portable->consumed[i].value == value) {
			portable->consumed_index = i;
			return true;
		}
	}
	return false;
}

/* Release consumed_sequence after every end-record word; then wake a waiter. */
static void kvm_exec_publish_consumed_output(struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_portable_state *portable = capsule->portable;
	struct kvm_exec_consumed_output_status *status = kvm_exec_consumed_status(capsule);

	lockdep_assert_held(&capsule->domain->lock);
	WRITE_ONCE(status->lifecycle_generation, capsule->lifecycle_generation);
	WRITE_ONCE(status->exit_sequence, capsule->exit.sequence);
	/* With several registrations the record names the one consumed. */
	WRITE_ONCE(status->port, portable->consumed[portable->consumed_index].port);
	WRITE_ONCE(status->width, portable->consumed[portable->consumed_index].width);
	WRITE_ONCE(status->value, portable->consumed[portable->consumed_index].value);
	/* Pairs with the reader's acquire; the run page was written before. */
	smp_store_release(&status->consumed_sequence, portable->consumed_sequence);
	/*
	 * Pairs with the waiter's fence between setting its word and rereading
	 * consumed_sequence: either it sees the new sequence or this sees its word.
	 */
	smp_mb();
	if (READ_ONCE(kvm_exec_consumed_waiter(capsule)->waiting)) {
		wake_up_all(&portable->consumed_wait);
		kvm_exec_wake_consumed_futex(capsule);
	} else if (wq_has_sleeper(&portable->consumed_wait)) {
		wake_up_all(&portable->consumed_wait);
	}
}

/*
 * CONSUMED_OUTPUT_FUTEX: a selection of a capsule with a registered end completed
 * without applying, so no end will come for it.  Name it in the end record
 * and wake the end waiter.  A cancellation before apply and a current
 * mismatch follow the VMM's own withdrawal, which it reports itself.
 */
static void kvm_exec_notify_failed_selection(struct kvm_exec_executor *executor,
					     const struct kvm_exec_command *command,
					     u32 status)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_consumed_output_status *end;
	struct kvm_exec_capsule *capsule;

	lockdep_assert_held(&domain->lock);
	if (!kvm_exec_consumed_futex_negotiated(domain) ||
	    !(command->flags & KVM_EXEC_CMD_F_SET_ENTRY) ||
	    status == KVM_EXEC_COMPLETE_APPLIED ||
	    status == KVM_EXEC_COMPLETE_RETURNED ||
	    status == KVM_EXEC_COMPLETE_CANCELLED_BEFORE_APPLY ||
	    status == KVM_EXEC_COMPLETE_CURRENT_MISMATCH ||
	    !command->target_capsule_id || command->target_capsule_id > ULONG_MAX)
		return;
	capsule = xa_load(&domain->capsules, command->target_capsule_id);
	if (!capsule || !capsule->vcpu || !kvm_exec_consumed_registered(capsule) ||
	    capsule->lifecycle_generation != command->target_lifecycle_generation)
		return;
	end = kvm_exec_consumed_status(capsule);
	WRITE_ONCE(end->failed_executor, executor->generation);
	WRITE_ONCE(end->failed_status, status);
	/* Pairs with the waiter's acquire after its wake. */
	smp_store_release(&end->failed_selection, command->request_sequence);
	smp_mb();
	if (READ_ONCE(kvm_exec_consumed_waiter(capsule)->waiting))
		kvm_exec_wake_consumed_futex(capsule);
}

/*
 * The current capsule executed its registered end output.  Answer it here:
 * retire the OUT on this CPU through the native completion, as KVM_RUN with an
 * unchanged RIP would, without executing another guest instruction.  The pass
 * stores the synchronized registers before the end is published, and nothing
 * remains owed: no service, no pending completion, no response expected.
 */
static int kvm_exec_consume_output(struct kvm_exec_executor *executor,
				      struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_portable_state *portable = capsule->portable;
	struct kvm_exec_native_completion *native = &portable->native_completion;
	u64 runtime_cycles = 0;
	bool pending;
	u32 cpu;
	int run_ret;

	mutex_lock(&domain->lock);
	kvm_exec_portable_advance(capsule);
	WRITE_ONCE(portable->service_pending, false);
	portable->accepted_sequence = capsule->exit.sequence;
	capsule->exit.async_entry_authorized = true;
	capsule->exit.async_reentry_required = false;
	WRITE_ONCE(capsule->running, true);
	mutex_unlock(&domain->lock);

	mutex_lock(&capsule->vcpu->mutex);
	native->output_completion_only = true;
	run_ret = kvm_exec_vcpu_complete_only(capsule, &runtime_cycles);
	native->output_completion_only = false;
	pending = kvm_arch_vcpu_exec_completion_pending(capsule->vcpu);
	cpu = get_cpu();
	put_cpu();
	kvm_exec_account_run(executor, capsule, cpu, runtime_cycles);
	mutex_unlock(&capsule->vcpu->mutex);

	mutex_lock(&domain->lock);
	WRITE_ONCE(capsule->running, false);
	if (pending || run_ret != -EINTR || !native->attempted || native->result < 0 ||
	    native->fault) {
		/* The native completion failed: the capsule needs recovery. */
		portable->blocked = true;
		kvm_exec_publish_capsule_status(capsule);
		mutex_unlock(&domain->lock);
		return -EIO;
	}
	kvm_exec_async_finish_completion_locked(capsule);
	portable->resolved_sequence = capsule->exit.sequence;
	portable->entry_scope_open = false;
	portable->at_consumed_output = true;
	portable->consumed_epoch = portable->boundary_epoch;
	if (portable->entry && portable->entry->phase == KVM_EXEC_ENTRY_PHASE_APPLIED) {
		portable->consumed_entry_executor = portable->entry->executor_generation;
		portable->consumed_entry_command = portable->entry->command_sequence;
	}
	WRITE_ONCE(portable->consumed_sequence, portable->consumed_sequence + 1);
	kvm_exec_publish_capsule_status(capsule);
	kvm_exec_publish_consumed_output(capsule);
	mutex_unlock(&domain->lock);
	wake_up_all(&domain->drain_wait);
	return 0;
}

struct kvm_exec_wait_timer {
	struct hrtimer timer;
	struct kvm_exec_executor *executor;
	bool expired;
};

static enum hrtimer_restart kvm_exec_wait_tick(struct hrtimer *timer)
{
	struct kvm_exec_wait_timer *wait = container_of(timer,
					struct kvm_exec_wait_timer, timer);

	WRITE_ONCE(wait->expired, true);
	/* A schedulable runner may have migrated away from this pinned timer.
	 * Wake its monitored line as well as interrupting this timer's CPU.
	 */
	kvm_exec_notify_dispatcher(wait->executor);
	return HRTIMER_NORESTART;
}

/* Remain TASK_RUNNING, but never suppress Linux scheduling, signals or IRQs.
 * A one-millisecond pinned hard timer bounds the interval before returning to
 * the dispatcher for its full lifecycle/ownership recheck. It grants no entry.
 * The run_lock retains the executor; no domain/vCPU mutex is held here.
 *
 * MONITOR arms the header's wake line before the readiness recheck. A wake-line
 * store that precedes the recheck is visible to it, and any later store, from
 * a userspace publisher or kvm_exec_notify_dispatcher(), ends MWAIT.
 */
/*
 * An armed output gate is the command that lets its source run to the gated
 * output.  A portable source that stops at some other exit first resumes once
 * its service owner has published that exit's response: the gate's executor
 * accepts the response itself, as it consumes an executor-bound source's exit
 * completion.  This is the wait condition; the dispatcher validates and
 * accepts under the domain lock.  A capsule is freed only with its domain.
 */
static bool kvm_exec_gated_response_published(struct kvm_exec_executor *executor,
					      struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_capsule_response *shared;

	if (!capsule || !capsule->portable ||
	    !READ_ONCE(executor->gated_command_waiting) ||
	    !READ_ONCE(capsule->portable->service_pending) ||
	    kvm_exec_entry_pending(capsule))
		return false;
	shared = (void *)(capsule->portable->control + 1);
	/* Pairs with the service owner's release publication. */
	return smp_load_acquire(&shared->sequence) ==
	       READ_ONCE(capsule->exit.sequence);
}

static bool kvm_exec_sleep_ready(struct kvm_exec_executor *executor,
				 u64 kick_epoch, bool boundary,
				 struct kvm_exec_capsule *capsule)
{
	return kvm_exec_ready(executor, kick_epoch, boundary) ||
	       kvm_exec_gated_response_published(executor, capsule);
}

static int kvm_exec_dispatch_hardware_wait(struct kvm_exec_executor *executor,
					 u64 kick_epoch, bool boundary,
					 struct kvm_exec_capsule *capsule)
{
	struct kvm_exec_dispatch_header *header = kvm_exec_dispatch_header(executor);
	struct kvm_exec_wait_timer wait = { .executor = executor };
	unsigned long flags;
	int ret = 0;

	hrtimer_init_on_stack(&wait.timer, CLOCK_MONOTONIC, HRTIMER_MODE_REL_HARD);
	wait.timer.function = kvm_exec_wait_tick;
	hrtimer_start(&wait.timer, ns_to_ktime(NSEC_PER_MSEC),
		      HRTIMER_MODE_REL_PINNED_HARD);
	for (;;) {
		/* No polling-task flag: reschedule IPIs must still reach this task. */
		cond_resched();
		preempt_disable();
		local_irq_save(flags);
		if ((executor->flags & KVM_EXECUTOR_F_STRICT_CPU) &&
		    smp_processor_id() != executor->requested_cpu) {
			ret = -EXDEV;
			goto unlock;
		}
		if (signal_pending(current)) {
			ret = -EINTR;
			goto unlock;
		}
		ret = kvm_arch_exec_monitor(&header->command_tail);
		if (ret)
			goto unlock;
		/* Readiness must be read after the monitor is armed. */
		smp_mb();
		if (READ_ONCE(wait.expired) ||
		    kvm_exec_sleep_ready(executor, kick_epoch, boundary, capsule))
			goto unlock;
		/* Interrupt-break covers an IRQ, IPI or the bounded timer. */
		if (!need_resched())
			kvm_arch_exec_mwait();
		local_irq_restore(flags);
		preempt_enable();
	}
unlock:
	local_irq_restore(flags);
	preempt_enable();
	hrtimer_cancel(&wait.timer);
	destroy_hrtimer_on_stack(&wait.timer);
	return ret;
}

static void kvm_exec_dispatch_wait_failure(struct kvm_exec_run_dispatch *run,
					 int error)
{
	if (error == -ERESTARTSYS || error == -EINTR) {
		run->return_reason = KVM_EXEC_RETURN_SIGNAL;
		run->run_result = -EINTR;
	} else {
		run->return_reason = error == -EXDEV ? KVM_EXEC_RETURN_CPU_MIGRATED :
						     KVM_EXEC_RETURN_WAIT_FAILED;
		run->run_result = error;
		run->current_cpu = get_cpu();
		put_cpu();
	}
}

/*
 * Wait for work.  With consumed outputs the dispatcher advertises its
 * sleep in the header: a publisher release-stores command_tail, fences and
 * kicks only when it sees the bit, and the wait condition rereads the tail
 * after the bit is visible, so one of them observes the other.
 */
static int kvm_exec_dispatch_sleep(struct kvm_exec_executor *executor,
				   u64 kick_epoch,
				   struct kvm_exec_capsule *capsule,
				   bool hardware_wait)
{
	struct kvm_exec_dispatch_header *header = kvm_exec_dispatch_header(executor);
	bool advertise = kvm_exec_sleep_state_negotiated(executor->domain);
	/* A deferred boundary return must not end the sleep it waits behind. */
	bool boundary = !capsule || !kvm_exec_entry_pending(capsule);
	int ret;

	if (advertise) {
		WRITE_ONCE(header->dispatcher_state, KVM_EXEC_DISPATCHER_F_SLEEPING |
			   (hardware_wait ? KVM_EXEC_DISPATCHER_F_HARDWARE_WAIT : 0));
		/* Pairs with the publisher's fence between its tail and this word. */
		smp_mb();
	}
	if (hardware_wait)
		ret = kvm_exec_dispatch_hardware_wait(executor, kick_epoch, boundary,
						      capsule);
	else
		ret = wait_event_interruptible(executor->dispatch_wait,
					       kvm_exec_sleep_ready(executor, kick_epoch,
								    boundary, capsule));
	if (advertise) {
		WRITE_ONCE(header->dispatcher_state, 0);
		/*
		 * A publisher that still saw the advertisement skipped its kick;
		 * pair with its fence so the next pass reads that publication.
		 */
		smp_mb();
	}
	return ret;
}

static long kvm_exec_run_dispatch(struct kvm_exec_executor *executor,
				  void __user *argp)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_dispatch_header *header;
	struct kvm_exec_completion completion;
	struct kvm_exec_capsule *capsule;
	struct kvm_exec_run_dispatch run;
	u64 seen_kick_epoch;
	u32 initial_cpu, final_cpu;
	bool active = false;
	bool completion_pending = false;
	bool wait_for_command, hardware_wait;
	/*
	 * locked: the preamble's domain critical section continues into the
	 * first pass. returned: the last pass did the return bookkeeping.
	 */
	bool locked = false, returned = false;
	int async_ret, command_ret, run_ret, ret;

	if (copy_from_user(&run, argp, sizeof(run)))
		return -EFAULT;
	if (run.size != sizeof(run) ||
	    run.flags & ~(KVM_EXEC_DISPATCH_F_RETURN_IF_EMPTY |
			  KVM_EXEC_DISPATCH_F_RESUME_SERVICED_EXIT |
			  KVM_EXEC_DISPATCH_F_COMPLETION_ONLY |
			  KVM_EXEC_DISPATCH_F_WAIT_FOR_COMMAND |
			  KVM_EXEC_DISPATCH_F_HARDWARE_WAIT) ||
	    (!(run.flags & KVM_EXEC_DISPATCH_F_RESUME_SERVICED_EXIT) &&
	     run.exit_sequence) || run.exit_flags || run.reserved0)
		return -EINVAL;
	ret = kvm_exec_domain_access(domain);
	if (ret)
		return ret;
	if (!(domain->negotiated_features & KVM_EXEC_FEATURE_DYNAMIC_DISPATCH))
		return -EOPNOTSUPP;
	hardware_wait = run.flags & KVM_EXEC_DISPATCH_F_HARDWARE_WAIT;
	if (hardware_wait &&
	    !(domain->negotiated_features & KVM_EXEC_FEATURE_HARDWARE_WAIT))
		return -EOPNOTSUPP;
	wait_for_command = run.flags & KVM_EXEC_DISPATCH_F_WAIT_FOR_COMMAND;
	if (wait_for_command &&
	    !(domain->negotiated_features & KVM_EXEC_FEATURE_COMMAND_WAIT))
		return -EOPNOTSUPP;
	if (wait_for_command &&
	    (run.flags & (KVM_EXEC_DISPATCH_F_RESUME_SERVICED_EXIT |
			  KVM_EXEC_DISPATCH_F_COMPLETION_ONLY)))
		return -EINVAL;
	if ((run.flags & KVM_EXEC_DISPATCH_F_COMPLETION_ONLY) &&
	    !(domain->negotiated_features & KVM_EXEC_FEATURE_PORTABLE_EXITS))
		return -EOPNOTSUPP;
	if (run.domain_generation != domain->generation ||
	    run.executor_generation != executor->generation)
		return -ESTALE;
	if (mutex_lock_killable(&executor->run_lock))
		return -EINTR;
	/* The unique runner names its last returned boundary. A stale caller
	 * must not turn an intervening selection into authorization to run.
	 */
	if (wait_for_command && run.command_head != executor->command_head) {
		ret = -ESTALE;
		goto out_executor;
	}

	initial_cpu = get_cpu();
	put_cpu();
	if ((executor->flags & KVM_EXECUTOR_F_STRICT_CPU) &&
	    initial_cpu != executor->requested_cpu) {
		ret = -EXDEV;
		goto out_executor;
	}

	mutex_lock(&domain->lock);
	if (domain->stopping) {
		ret = -ESHUTDOWN;
		goto out_domain;
	}
	if (domain->paused) {
		ret = -EBUSY;
		goto out_domain;
	}
	if (run.flags & KVM_EXEC_DISPATCH_F_RESUME_SERVICED_EXIT) {
		capsule = kvm_exec_current_capsule(executor);
		if (!domain->control_region) {
			ret = -EOPNOTSUPP;
			goto out_domain;
		}
		if (!capsule || capsule->running ||
		    run.owned_capsule_id != capsule->capsule_id ||
		    run.owned_lifecycle_generation != capsule->lifecycle_generation ||
		    !run.exit_sequence || run.exit_sequence != capsule->exit.sequence) {
			ret = -ESTALE;
			goto out_domain;
		}
		ret = kvm_exec_portable_preflight(capsule);
		if (!ret && kvm_exec_entry_pending(capsule))
			ret = -EINPROGRESS;
		if (ret)
			goto out_domain;
		kvm_exec_portable_accept(capsule);
		/* Like a selection, the accepted resume ends the VMM-exit block. */
		atomic_cmpxchg(&capsule->block_reason, KVM_EXEC_BLOCK_VMM_EXIT,
			       KVM_EXEC_BLOCK_NONE);
	}
	atomic_inc(&domain->active_runs);
	active = true;
	/* The first pass's checks continue this critical section. */
	locked = true;

	header = kvm_exec_dispatch_header(executor);
	seen_kick_epoch = atomic64_read(&executor->kick_epoch);
	run.return_reason = 0;
	run.run_result = 0;
	run.vcpu_exit_reason = 0;
	run.current_cpu = initial_cpu;
	run.owned_capsule_id = 0;
	run.owned_lifecycle_generation = 0;
	run.exit_sequence = 0;
	run.exit_flags = 0;
	run.reserved0 = 0;

	for (;;) {
		u64 kick_epoch = atomic64_read(&executor->kick_epoch);
		struct kvm_exec_exit_state observed_exit;
		u64 runtime_cycles = 0;
		struct kvm_exec_pending_interrupt pending_interrupt = { };
		struct kvm_exec_capsule *completed_capsule = NULL;
		bool attempted_kvm_run = false;
		bool async_completion_corrupt = false;
		bool async_handoff_applied = false;
		bool entry_allowed;
		bool invalid_completion = false;
		bool async_published = false;
		bool consumed_output = false;
		bool pending_after_run = false;
		bool valid_exit = false;
		bool interrupt_pending;
		bool interrupt_waiting = false;
		bool interrupt_failed = false;
		bool interrupt_window_exit = false;
		bool kick_pending;
		bool retained_halt_exit = false;
		bool wait_boundary, wait_continued;
		bool return_to_vmm;
		bool strict_migrated;
		u32 reported_exit_reason;
		int handoff_ready;
		int interrupt_ret = 0;

		/* Stop, kick and return-kick checks share one critical section. */
		if (!locked)
			mutex_lock(&domain->lock);
		locked = false;
		if (domain->stopping || domain->paused) {
			kvm_exec_interrupt_abort(executor, false);
			if (completion_pending) {
				kvm_exec_dispatch_publish(executor, &completion);
				completion_pending = false;
			}
			run.return_reason = domain->stopping ?
				KVM_EXEC_RETURN_DOMAIN_STOPPING :
				KVM_EXEC_RETURN_DOMAIN_PAUSED;
			run.run_result = -EINTR;
			mutex_unlock(&domain->lock);
			break;
		}

		if (kick_epoch != seen_kick_epoch) {
			capsule = kvm_exec_current_capsule(executor);
			if (capsule && !capsule->running)
				kvm_clear_request(KVM_REQ_EXEC_DOMAIN_EXIT,
						  capsule->vcpu);
			seen_kick_epoch = kick_epoch;
		}

		capsule = kvm_exec_current_capsule(executor);
		return_to_vmm = kvm_exec_consume_return_kick(executor) ||
				kvm_exec_consume_boundary_return(executor, capsule);
		if (return_to_vmm) {
			run.return_reason = KVM_EXEC_RETURN_SIGNAL;
			run.run_result = -EINTR;
			mutex_unlock(&domain->lock);
			break;
		}
		mutex_unlock(&domain->lock);

		/*
		 * Accept responses for previously detached capsules before an exact
		 * command can select one of them again.  A response for the current
		 * capsule stays queued: an output-gated command must install its
		 * recipient before the current instruction-completion callback runs.
		 */
		async_ret = kvm_exec_async_consume_detached(executor);
		if (async_ret == -EPROTO) {
			run.return_reason = KVM_EXEC_RETURN_DISPATCH_CORRUPT;
			run.run_result = -EPROTO;
			break;
		}
		if (async_ret < 0) {
			run.return_reason = KVM_EXEC_RETURN_INVALID_COMPLETION;
			run.run_result = async_ret;
			break;
		}

		/*
		 * A separately negotiated handoff command is allowed to replace a
		 * source only after that source's complete output PIO request is in
		 * the mapped ring.  Consume that exact command before a racing
		 * userspace completion so recipient entry is not serialized behind
		 * the old instruction-completion callback.
		 */
		command_ret = 0;
		command_ret = kvm_exec_try_handoff(executor, &completion,
						   completion_pending,
						   &handoff_ready,
						   &async_handoff_applied);
		if (handoff_ready == -EPROTO) {
			run.return_reason = KVM_EXEC_RETURN_DISPATCH_CORRUPT;
			run.run_result = -EPROTO;
			break;
		}
		if (handoff_ready == -ENOSPC) {
			run.return_reason = KVM_EXEC_RETURN_COMPLETION_FULL;
			run.run_result = -ENOSPC;
			break;
		}
		if (command_ret < 0) {
			run.return_reason = command_ret == -ENOSPC ?
				KVM_EXEC_RETURN_COMPLETION_FULL :
				KVM_EXEC_RETURN_DISPATCH_CORRUPT;
			run.run_result = command_ret;
			break;
		}
		if (command_ret > 0 &&
		    completion.status == KVM_EXEC_COMPLETE_APPLIED &&
		    completion.owned_capsule_id)
			completion_pending = true;

		async_ret = 0;
		if (!async_handoff_applied &&
		    domain->negotiated_features &
			    KVM_EXEC_FEATURE_ASYNC_PIO_WRITE) {
			async_ret = kvm_exec_async_consume(executor,
							   &completed_capsule,
							   false);
			async_completion_corrupt = async_ret == -EPROTO;
			if (async_ret > 0)
				async_ret =
					kvm_exec_async_apply_completion(
						executor, completed_capsule);
		}
		if (async_completion_corrupt) {
			run.return_reason = KVM_EXEC_RETURN_DISPATCH_CORRUPT;
			run.run_result = -EPROTO;
			break;
		}
		if (async_ret < 0) {
			run.return_reason = KVM_EXEC_RETURN_INVALID_COMPLETION;
			run.run_result = async_ret;
			break;
		}
		if (async_ret) {
			run.return_reason = KVM_EXEC_RETURN_INVALID_COMPLETION;
			run.run_result = async_ret;
			break;
		}

		/*
		 * A direct interrupt may wait indefinitely for an open guest
		 * window, so its ownership change remains consumable.  A queued
		 * local-APIC interrupt is rejected by command validation until the
		 * guest retires it with EOI.
		 */
		if (!completion_pending && !command_ret &&
		    handoff_ready != KVM_EXEC_HANDOFF_ARMED) {
			bool command_blocked = false;

			/* Only a negotiated asynchronous PIO write leaves one pending. */
			if (domain->negotiated_features &
			    KVM_EXEC_FEATURE_ASYNC_PIO_WRITE) {
				mutex_lock(&domain->lock);
				capsule = kvm_exec_current_capsule(executor);
				command_blocked = capsule && !capsule->portable &&
					capsule->exit.async_request_pending;
				mutex_unlock(&domain->lock);
			}
			if (command_blocked)
				goto command_done;
			memset(&completion, 0, sizeof(completion));
			command_ret = kvm_exec_dispatch_consume(executor,
								&completion,
								false);
			if (command_ret == -EPROTO) {
				run.return_reason =
					KVM_EXEC_RETURN_DISPATCH_CORRUPT;
				run.run_result = -EPROTO;
				break;
			}
			if (command_ret == -ENOSPC) {
				run.return_reason =
					KVM_EXEC_RETURN_COMPLETION_FULL;
				run.run_result = -ENOSPC;
				break;
			}
			if (command_ret > 0) {
				if (completion.status == KVM_EXEC_COMPLETE_APPLIED &&
				    completion.owned_capsule_id)
					completion_pending = true;
				else
					kvm_exec_dispatch_publish(executor,
								  &completion);
			}
		}
command_done:
		/*
		 * Only an applied selection leaves an entry completion pending.
		 * Include immediate output handoffs from the previous pass: their
		 * command_ret is no longer available here. Readiness changes and
		 * rejected/cancelled commands cannot independently grant entry.
		 */
		if (completion_pending)
			wait_for_command = false;
		interrupt_pending =
			kvm_exec_interrupt_snapshot(executor,
						    &pending_interrupt);
		mutex_lock(&domain->lock);
		if (domain->stopping) {
			kvm_exec_interrupt_abort(executor, false);
			if (completion_pending) {
				kvm_exec_dispatch_publish(executor, &completion);
				completion_pending = false;
			}
			run.return_reason = KVM_EXEC_RETURN_DOMAIN_STOPPING;
			run.run_result = -EINTR;
			mutex_unlock(&domain->lock);
			break;
		}
		if (domain->paused) {
			kvm_exec_interrupt_abort(executor, false);
			if (completion_pending) {
				kvm_exec_dispatch_publish(executor, &completion);
				completion_pending = false;
			}
			run.return_reason = KVM_EXEC_RETURN_DOMAIN_PAUSED;
			run.run_result = -EINTR;
			mutex_unlock(&domain->lock);
			break;
		}
		capsule = kvm_exec_current_capsule(executor);
		/* An armed exact gate already authorizes its current source to
		 * reach the requested output. Otherwise keep the selected capsule
		 * resident without entering it until a command admits progress.
		 */
		if (wait_for_command &&
		    !READ_ONCE(executor->gated_command_waiting)) {
			mutex_unlock(&domain->lock);
			if (command_ret > 0)
				continue;
			if (run.flags & KVM_EXEC_DISPATCH_F_RETURN_IF_EMPTY) {
				run.return_reason = KVM_EXEC_RETURN_DISPATCH_EMPTY;
				break;
			}
			ret = kvm_exec_dispatch_sleep(executor, seen_kick_epoch, capsule,
						      hardware_wait);
			if (ret) {
				kvm_exec_dispatch_wait_failure(&run, ret);
				break;
			}
			continue;
		}
		if (!capsule) {
			mutex_unlock(&domain->lock);
			/*
			 * Recheck the ring after publishing a terminal command.
			 * This lets RETURN_IF_EMPTY observe the now-empty ring and
			 * lets a queued batch advance without requiring one kick per
			 * rejected command.
			 */
			if (command_ret > 0)
				continue;
			if (run.flags & KVM_EXEC_DISPATCH_F_RETURN_IF_EMPTY) {
				run.return_reason =
					KVM_EXEC_RETURN_DISPATCH_EMPTY;
				break;
			}
			ret = kvm_exec_dispatch_sleep(executor, seen_kick_epoch, capsule,
						      hardware_wait);
			if (ret) {
				kvm_exec_dispatch_wait_failure(&run, ret);
				break;
			}
			continue;
		}
		/*
		 * An armed gate lets its source run to the gated output.  A
		 * portable source that stopped at some other exit continues once
		 * its service owner has published that exit's response; the
		 * executor-bound form of this rule follows the halt check.
		 */
		if (READ_ONCE(executor->gated_command_waiting) &&
		    capsule->owner == executor && capsule->portable &&
		    capsule->portable->service_pending &&
		    !kvm_exec_entry_pending(capsule)) {
			int accept_ret = kvm_exec_portable_preflight(capsule);

			if (!accept_ret) {
				kvm_exec_portable_accept(capsule);
				/* As a selection does, end the VMM-exit block. */
				atomic_cmpxchg(&capsule->block_reason,
					       KVM_EXEC_BLOCK_VMM_EXIT,
					       KVM_EXEC_BLOCK_NONE);
			} else if (accept_ret != -EAGAIN) {
				mutex_unlock(&domain->lock);
				run.return_reason =
					KVM_EXEC_RETURN_INVALID_COMPLETION;
				run.run_result = accept_ret;
				break;
			}
		}
		if ((domain->negotiated_features &
		     KVM_EXEC_FEATURE_LIFECYCLE_STATE) &&
		    atomic_read(&capsule->block_reason) ==
		    KVM_EXEC_BLOCK_HLT && !interrupt_pending) {
			mutex_unlock(&domain->lock);
			if (command_ret > 0)
				continue;
			if (run.flags & KVM_EXEC_DISPATCH_F_RETURN_IF_EMPTY) {
				run.return_reason =
					KVM_EXEC_RETURN_DISPATCH_EMPTY;
				break;
			}
			ret = kvm_exec_dispatch_sleep(executor, seen_kick_epoch, capsule,
						      hardware_wait);
			if (ret) {
				kvm_exec_dispatch_wait_failure(&run, ret);
				break;
			}
			continue;
		}
		/*
		 * An armed gate keeps its exact source selected until the matching
		 * output.  Retiring a nonmatching output must let that still-owned
		 * source continue, including when the gate appeared after the ACK.
		 * Detached sources and unretired outputs retain the exact-command
		 * reentry requirement.  Both gate readers validated the source and
		 * left the command at the head before setting the waiting flag.
		 */
		if (READ_ONCE(executor->gated_command_waiting) &&
		    capsule->owner == executor &&
		    !capsule->exit.completion_pending &&
		    !capsule->exit.async_request_pending &&
		    !capsule->exit.async_completion_ready)
			capsule->exit.async_reentry_required = false;
		/*
		 * An ended capsule stays current until a command moves the executor
		 * or selects it again; nothing is owed meanwhile.
		 */
		if (capsule->portable && capsule->portable->at_consumed_output) {
			mutex_unlock(&domain->lock);
			if (command_ret > 0)
				continue;
			if (run.flags & KVM_EXEC_DISPATCH_F_RETURN_IF_EMPTY) {
				run.return_reason = KVM_EXEC_RETURN_CONSUMED_OUTPUT;
				break;
			}
			ret = kvm_exec_dispatch_sleep(executor, seen_kick_epoch, capsule,
						      hardware_wait);
			if (ret) {
				kvm_exec_dispatch_wait_failure(&run, ret);
				break;
			}
			continue;
		}
		if (kvm_exec_async_blocks_entry(capsule)) {
			mutex_unlock(&domain->lock);
			if (capsule->portable &&
			    (run.flags & KVM_EXEC_DISPATCH_F_RETURN_IF_EMPTY)) {
				run.return_reason = KVM_EXEC_RETURN_DISPATCH_EMPTY;
				break;
			}
			ret = kvm_exec_dispatch_sleep(executor, seen_kick_epoch, capsule,
						      hardware_wait);
			if (ret) {
				kvm_exec_dispatch_wait_failure(&run, ret);
				break;
			}
			continue;
		}
		WRITE_ONCE(capsule->running, true);
		mutex_unlock(&domain->lock);

		if (mutex_lock_killable(&capsule->vcpu->mutex)) {
			if (completion_pending) {
				kvm_exec_dispatch_publish(executor, &completion);
				completion_pending = false;
			}
			mutex_lock(&domain->lock);
			WRITE_ONCE(capsule->running, false);
			mutex_unlock(&domain->lock);
			run.return_reason = KVM_EXEC_RETURN_SIGNAL;
			run.run_result = -EINTR;
			break;
		}
		/*
		 * A dispatcher kick can race with the transition between two
		 * kvm_vcpu_run() calls.  Remove any request left by a kick that the
		 * dispatcher has already observed, then order that removal before the
		 * final epoch check.  A later kick either changes the epoch and blocks
		 * entry or observes capsule->running and interrupts the new run.
		 */
		kvm_clear_request(KVM_REQ_EXEC_DOMAIN_EXIT, capsule->vcpu);
		/* Order the request removal before reading the writer's epoch. */
		smp_mb__after_atomic();
		kick_pending = atomic64_read(&executor->kick_epoch) !=
			       seen_kick_epoch;
		entry_allowed = !READ_ONCE(domain->stopping) &&
				!READ_ONCE(domain->paused) &&
				!kick_pending &&
				capsule->vcpu->exec_capsule == capsule &&
				kvm_arch_vcpu_exec_domain_supported(capsule->vcpu) &&
				!kvm_exec_async_blocks_entry(capsule);
		if (entry_allowed && capsule->exit.completion_pending &&
		    !kvm_exec_pending_exit_valid(capsule)) {
			entry_allowed = false;
			invalid_completion = true;
		}
		interrupt_pending =
			kvm_exec_interrupt_snapshot(executor,
						    &pending_interrupt);
		if (entry_allowed && interrupt_pending &&
		    kvm_exec_delivery_uses_local_apic(
			pending_interrupt.delivery)) {
			if (pending_interrupt.capsule_id != capsule->capsule_id ||
			    pending_interrupt.lifecycle_generation !=
				    capsule->lifecycle_generation) {
				interrupt_ret = -ESTALE;
				kvm_exec_interrupt_finish(
					executor, pending_interrupt.sequence, false);
				interrupt_failed = true;
				entry_allowed = false;
			}
		} else if (entry_allowed && interrupt_pending) {
			if (pending_interrupt.capsule_id != capsule->capsule_id ||
			    pending_interrupt.lifecycle_generation !=
				    capsule->lifecycle_generation) {
				interrupt_ret = -ESTALE;
			} else {
				interrupt_ret =
					kvm_arch_vcpu_exec_inject_interrupt(
						capsule->vcpu,
						pending_interrupt.vector);
			}
			if (!interrupt_ret) {
				kvm_exec_interrupt_set_queued(executor, pending_interrupt.sequence);
				kvm_exec_interrupt_retain_halt(
					executor, &pending_interrupt);
				if (atomic_cmpxchg(&capsule->block_reason,
						   KVM_EXEC_BLOCK_HLT,
						   KVM_EXEC_BLOCK_NONE) ==
				    KVM_EXEC_BLOCK_HLT)
					atomic64_inc(&capsule->wake_count);
			} else if (interrupt_ret == -EAGAIN) {
				interrupt_waiting = true;
			} else {
				kvm_exec_interrupt_finish(
					executor, pending_interrupt.sequence, false);
				interrupt_failed = true;
				entry_allowed = false;
			}
		}
		if (entry_allowed) {
			u64 entry_sequence = 0;
			u64 entry_ns;

			entry_ns =
				kvm_exec_dispatch_record_entry(executor, capsule,
							       header, &entry_sequence);
			if (completion_pending &&
			    entry_sequence == completion.request_sequence)
				completion.entry_attempt_ns = entry_ns;
		}
		if (completion_pending && !kick_pending) {
			kvm_exec_dispatch_publish(executor, &completion);
			completion_pending = false;
		}
		reported_exit_reason = capsule->vcpu->run->exit_reason;
		if (invalid_completion) {
			run_ret = -EINVAL;
			capsule->vcpu->run->exit_reason = capsule->exit.reason;
			reported_exit_reason = capsule->exit.reason;
		} else if (!entry_allowed) {
			run_ret = -EINTR;
			/*
			 * A kick may arrive after userspace supplied a synchronous
			 * response but before KVM has applied it.  The kvm_run page is
			 * still the capsule's authoritative completion state, so an
			 * interrupted entry attempt must not replace its exit metadata.
			 */
			reported_exit_reason = KVM_EXIT_INTR;
		} else {
			attempted_kvm_run = true;
			/*
			 * A capsule that enters is no longer stopped at a VMM
			 * exit, whichever rule admitted it: a source continued
			 * behind an armed gate is admitted by no selection.
			 */
			atomic_cmpxchg(&capsule->block_reason,
				       KVM_EXEC_BLOCK_VMM_EXIT,
				       KVM_EXEC_BLOCK_NONE);
			if (unlikely(run.flags & KVM_EXEC_DISPATCH_F_COMPLETION_ONLY))
				run_ret = kvm_exec_vcpu_complete_only(capsule, &runtime_cycles);
			else
				run_ret = kvm_exec_vcpu_run(capsule, &runtime_cycles);
			kvm_exec_refresh_interrupt(executor, capsule->vcpu);
			reported_exit_reason = capsule->vcpu->run->exit_reason;
			pending_after_run =
				kvm_arch_vcpu_exec_completion_pending(capsule->vcpu);
			valid_exit = !run_ret ||
				(capsule->portable &&
				 (run_ret == -EFAULT || run_ret == -EHWPOISON) &&
				 reported_exit_reason == KVM_EXIT_MEMORY_FAULT);
			if (capsule->portable && capsule->exit.completion_pending &&
			    !capsule->portable->native_completion.attempted && valid_exit) {
				/* A stop before completion must retain the old I/O request. */
				valid_exit = false;
				invalid_completion = true;
				run_ret = -EIO;
			}
			if (valid_exit)
				kvm_exec_snapshot_exit(capsule->vcpu,
						       reported_exit_reason, pending_after_run,
						       &observed_exit);
		}
		interrupt_window_exit =
			attempted_kvm_run && !run_ret && interrupt_waiting &&
			!observed_exit.run_flags &&
			reported_exit_reason == KVM_EXIT_IRQ_WINDOW_OPEN;
		final_cpu = get_cpu();
		put_cpu();
		if (attempted_kvm_run)
			kvm_exec_account_run(executor, capsule, final_cpu,
					     runtime_cycles);
		strict_migrated =
			(executor->flags & KVM_EXECUTOR_F_STRICT_CPU) &&
			final_cpu != executor->requested_cpu;
		run.run_result = run_ret;
		run.vcpu_exit_reason = reported_exit_reason;
		run.current_cpu = final_cpu;
		wait_boundary = valid_exit && !interrupt_window_exit &&
			!strict_migrated &&
			!(run.flags & KVM_EXEC_DISPATCH_F_COMPLETION_ONLY) &&
			kvm_exec_wait_boundary(executor, capsule, &observed_exit);
		if (wait_boundary)
			kvm_exec_wait_poll(executor, capsule, kick_epoch);
		mutex_unlock(&capsule->vcpu->mutex);

		mutex_lock(&domain->lock);
		WRITE_ONCE(capsule->running, false);
		if (invalid_completion) {
			if (capsule->portable) {
				capsule->portable->blocked = true;
				kvm_exec_entry_after_run(capsule, run_ret, false);
				kvm_exec_publish_capsule_status(capsule);
			}
			run.return_reason =
				KVM_EXEC_RETURN_INVALID_COMPLETION;
			mutex_unlock(&domain->lock);
			break;
		}
		if (interrupt_failed) {
			run.run_result = interrupt_ret;
			run.return_reason = KVM_EXEC_RETURN_INTERRUPT_FAILED;
			atomic64_inc(&executor->failure_count);
			mutex_unlock(&domain->lock);
			break;
		}
		if (capsule->portable && attempted_kvm_run &&
		    capsule->portable->native_completion.attempted &&
		    capsule->portable->native_completion.result >= 0)
			capsule->portable->resolved_sequence = capsule->exit.sequence;
		wait_continued = wait_boundary &&
			kvm_exec_wait_continues(executor, capsule, kick_epoch);
		if (valid_exit && !interrupt_window_exit && !wait_continued) {
			kvm_exec_account_exit(executor, capsule,
					      observed_exit.reason);
			kvm_exec_record_exit_locked(capsule, &observed_exit);
			if (!strict_migrated && !domain->stopping && !domain->paused &&
			    kvm_exec_consumed_output_matches(capsule))
				consumed_output = true;
			else if (!strict_migrated && !domain->stopping && !domain->paused &&
				 kvm_exec_async_pio_write(domain, &capsule->exit))
				async_published =
					kvm_exec_async_publish(executor, capsule);
			if (observed_exit.reason == KVM_EXIT_HLT && !observed_exit.run_flags)
				retained_halt_exit =
					kvm_exec_interrupt_consume_retained_halt(
						executor, capsule);
			if (!retained_halt_exit && !strict_migrated &&
			    !domain->stopping && !domain->paused &&
			    (domain->negotiated_features & KVM_EXEC_FEATURE_MAPPED_HALT) &&
			    observed_exit.reason == KVM_EXIT_HLT && !observed_exit.run_flags)
				async_published = kvm_exec_async_publish(executor, capsule);
			if (!async_published && observed_exit.reason != KVM_EXIT_HLT &&
			    observed_exit.reason != KVM_EXIT_DEBUG)
				kvm_exec_interrupt_clear_retained_halt(
					executor);
		} else if (attempted_kvm_run &&
			   capsule->exit.completion_pending &&
			   !pending_after_run) {
			WRITE_ONCE(capsule->exit.completion_pending, false);
			capsule->exit.async_request_pending = false;
			capsule->exit.async_completion_ready = false;
			capsule->exit.async_entry_authorized = false;
			capsule->exit.async_executor_generation = 0;
		}
		if (capsule->portable && attempted_kvm_run && !valid_exit &&
		    run_ret != -EINTR && run_ret != -EAGAIN &&
		    !(run_ret == -ECANCELED &&
		      capsule->portable->native_completion.entry_attempted)) {
			capsule->portable->blocked = true;
			kvm_exec_portable_advance(capsule);
			kvm_exec_publish_capsule_status(capsule);
		}
		if (attempted_kvm_run)
			kvm_exec_entry_after_run(capsule, run_ret, valid_exit);
		if (domain->stopping) {
			kvm_exec_interrupt_abort(executor, false);
			run.return_reason = KVM_EXEC_RETURN_DOMAIN_STOPPING;
			mutex_unlock(&domain->lock);
			break;
		}
		if (domain->paused) {
			kvm_exec_interrupt_abort(executor, false);
			run.return_reason = KVM_EXEC_RETURN_DOMAIN_PAUSED;
			mutex_unlock(&domain->lock);
			break;
		}
		/*
		 * An exit that returns to the caller now finishes the return
		 * bookkeeping in this pass. These are the conditions under which
		 * the code below would return VCPU_EXIT. A pending completion is
		 * published before active_runs drops, on the separate return path.
		 */
		if (!completion_pending && !strict_migrated &&
		    !retained_halt_exit && !interrupt_window_exit &&
		    !wait_continued &&
		    !async_published && !consumed_output && run_ret != -EINTR &&
		    (run_ret || run.vcpu_exit_reason != KVM_EXIT_DEBUG ||
		     capsule->portable || capsule->exit.run_flags)) {
			run.return_reason = KVM_EXEC_RETURN_VCPU_EXIT;
			kvm_exec_dispatch_return_locked(executor, &run, active);
			returned = true;
			mutex_unlock(&domain->lock);
			break;
		}
		mutex_unlock(&domain->lock);

		if (strict_migrated) {
			struct kvm_exec_pending_interrupt interrupt;

			mutex_lock(&domain->lock);
			if (kvm_exec_interrupt_snapshot(executor, &interrupt) &&
			    interrupt.delivery == KVM_EXEC_INTERRUPT_DELIVERY_POSTED)
				WRITE_ONCE(domain->stopping, true);
			kvm_exec_interrupt_abort(executor, false);
			mutex_unlock(&domain->lock);
			run.return_reason = KVM_EXEC_RETURN_CPU_MIGRATED;
			break;
		}
		if (retained_halt_exit || wait_continued)
			continue;
		if (interrupt_window_exit)
			continue;
		if (consumed_output) {
			/*
			 * The end answers itself.  The loop then applies the next
			 * command waiting for this end, or returns or sleeps.
			 */
			if (kvm_exec_consume_output(executor, capsule)) {
				run.return_reason = KVM_EXEC_RETURN_INVALID_COMPLETION;
				run.run_result = -EIO;
				break;
			}
			continue;
		}
		if (async_published) {
			/*
			 * A command or return kick published after this run must pass
			 * through the ordinary loop checks.  Otherwise, offer the
			 * just-published exact output to the same command validator and
			 * apply path without restarting the dispatcher first.
			 */
			if (atomic64_read(&executor->kick_epoch) == kick_epoch &&
			    atomic64_read(&executor->return_kick_epoch) ==
				READ_ONCE(executor->mapped_boundary_return_kick_epoch)) {
				/*
				 * A capsule used earlier by this executor can be the
				 * recipient of this handoff.  Apply any response queued
				 * while it was detached before checking target readiness.
				 */
				async_ret =
					kvm_exec_async_consume_detached(executor);
				if (async_ret == -EPROTO) {
					run.return_reason =
						KVM_EXEC_RETURN_DISPATCH_CORRUPT;
					run.run_result = -EPROTO;
					break;
				}
				if (async_ret < 0) {
					run.return_reason =
						KVM_EXEC_RETURN_INVALID_COMPLETION;
					run.run_result = async_ret;
					break;
				}
			}
			if (atomic64_read(&executor->kick_epoch) == kick_epoch &&
			    atomic64_read(&executor->return_kick_epoch) ==
				READ_ONCE(executor->mapped_boundary_return_kick_epoch)) {
				command_ret = kvm_exec_try_handoff(executor,
								   &completion,
								   completion_pending,
								   &handoff_ready,
								   &async_handoff_applied);
				if (command_ret < 0) {
					run.return_reason = command_ret == -ENOSPC ?
						KVM_EXEC_RETURN_COMPLETION_FULL :
						KVM_EXEC_RETURN_DISPATCH_CORRUPT;
					run.run_result = command_ret;
					break;
				}
				if (command_ret > 0 &&
				    completion.status == KVM_EXEC_COMPLETE_APPLIED &&
				    completion.owned_capsule_id)
					completion_pending = true;
			}
			continue;
		}
		if (run_ret == -EINTR) {
			if (atomic64_read(&executor->kick_epoch) !=
					seen_kick_epoch &&
			    !kvm_exec_entry_pending(capsule))
				continue;
			/*
			 * Entry interruption revokes its authorization.  Return the
			 * retained intent for explicit continuation even if a command
			 * kick caused the interruption; looping would wait forever on
			 * that intent without exposing the stop to its caller.
			 */
			run.return_reason = KVM_EXEC_RETURN_SIGNAL;
			break;
		}
		if (run_ret || run.vcpu_exit_reason != KVM_EXIT_DEBUG ||
		    capsule->portable || capsule->exit.run_flags) {
			run.return_reason = KVM_EXEC_RETURN_VCPU_EXIT;
			break;
		}
	}

	/*
	 * Ownership may be replaced before the selected capsule can attempt
	 * entry.  Preserve that APPLIED completion if a signal or return request
	 * ends this dispatcher call in the intervening window.  Otherwise
	 * userspace can observe last_applied_sequence without any corresponding
	 * completion and cannot reconcile the exact command after re-entry.
	 */
	if (!returned) {
		if (completion_pending) {
			kvm_exec_dispatch_publish(executor, &completion);
			completion_pending = false;
		}
		mutex_lock(&domain->lock);
		kvm_exec_dispatch_return_locked(executor, &run, active);
		mutex_unlock(&domain->lock);
	}
	/* Drain waiters recheck active_runs after queueing themselves. */
	if (wq_has_sleeper(&domain->drain_wait))
		wake_up_all(&domain->drain_wait);
	run.command_head = executor->command_head;
	run.completion_tail = executor->completion_tail;
	run.corruption_count = executor->corruption_count;
	run.reserved0 = 0;
	executor->return_count++;
	WRITE_ONCE(header->executor_return_count, executor->return_count);
	if (kvm_exec_dispatch_failed(&run))
		atomic64_inc(&executor->failure_count);
	ret = copy_to_user(argp, &run, sizeof(run)) ? -EFAULT : 0;
	goto out_executor;

out_domain:
	mutex_unlock(&domain->lock);
out_executor:
	mutex_unlock(&executor->run_lock);
	return ret;
}

static long kvm_exec_kick(struct kvm_exec_executor *executor,
			  void __user *argp)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_dispatch_header *header;
	struct kvm_exec_capsule *capsule;
	struct kvm_exec_kick kick;
	u64 epoch;
	int ret;

	if (copy_from_user(&kick, argp, sizeof(kick)))
		return -EFAULT;
	if (kick.size != sizeof(kick) ||
	    kick.flags & ~(KVM_EXEC_KICK_F_RETURN_TO_VMM |
			   KVM_EXEC_KICK_F_COMPLETION_AVAILABLE |
			   KVM_EXEC_KICK_F_RETURN_AT_BOUNDARY |
			   KVM_EXEC_KICK_F_WAKE_SLEEPING) ||
	    hweight32(kick.flags) > 1 ||
	    !kick.request_sequence ||
	    memchr_inv(kick.reserved, 0, sizeof(kick.reserved)))
		return -EINVAL;
	ret = kvm_exec_domain_access(domain);
	if (ret)
		return ret;
	if (!(domain->negotiated_features & KVM_EXEC_FEATURE_DYNAMIC_DISPATCH))
		return -EOPNOTSUPP;
	if ((kick.flags & KVM_EXEC_KICK_F_RETURN_TO_VMM) &&
	    !(domain->negotiated_features & KVM_EXEC_FEATURE_RETURN_KICK))
		return -EOPNOTSUPP;
	if ((kick.flags & KVM_EXEC_KICK_F_COMPLETION_AVAILABLE) &&
	    !(domain->negotiated_features &
	      KVM_EXEC_FEATURE_ASYNC_PIO_HANDOFF))
		return -EOPNOTSUPP;
	if ((kick.flags & KVM_EXEC_KICK_F_RETURN_AT_BOUNDARY) &&
	    (!(domain->negotiated_features & KVM_EXEC_FEATURE_RETURN_KICK) ||
	     !kvm_exec_consumed_output_negotiated(domain)))
		return -EOPNOTSUPP;
	if ((kick.flags & KVM_EXEC_KICK_F_WAKE_SLEEPING) &&
	    !kvm_exec_sleep_state_negotiated(domain))
		return -EOPNOTSUPP;
	if (kick.domain_generation != domain->generation ||
	    kick.executor_generation != executor->generation)
		return -ESTALE;

	/* Pair the userspace command publication with the runner's acquire load. */
	smp_mb();
	/*
	 * A completion or a published command is already visible to the
	 * dispatcher's wait condition: only wake it.  Unlike an ordinary kick
	 * this neither stops a running vCPU nor blocks a selected entry, so a
	 * wake that races a dispatcher that saw the command before it slept
	 * costs nothing.  Nothing here changes domain state, so no domain lock:
	 * a stopping domain's dispatcher returns on its own.
	 */
	if (kick.flags & (KVM_EXEC_KICK_F_COMPLETION_AVAILABLE |
			  KVM_EXEC_KICK_F_WAKE_SLEEPING)) {
		if (READ_ONCE(domain->stopping))
			return -ESHUTDOWN;
		kvm_exec_notify_dispatcher(executor);
		return 0;
	}
	if (kick.flags & KVM_EXEC_KICK_F_RETURN_AT_BOUNDARY) {
		/*
		 * Return at the dispatcher's next pass boundary: the running
		 * guest's next exit or end, or a sleep.  Neither the kick epoch
		 * nor a running vCPU is disturbed, so a selected entry is never
		 * left interrupted.  The wake covers a sleeping dispatcher; the
		 * epoch is atomic and read under the waitqueue's ordering.
		 */
		if (READ_ONCE(domain->stopping))
			return -ESHUTDOWN;
		atomic64_inc(&executor->boundary_return_epoch);
		kvm_exec_notify_dispatcher(executor);
		return 0;
	}
	mutex_lock(&domain->lock);
	if (domain->stopping) {
		mutex_unlock(&domain->lock);
		return -ESHUTDOWN;
	}
	epoch = atomic64_inc_return(&executor->kick_epoch);
	capsule = kvm_exec_current_capsule(executor);
	if (kick.flags & KVM_EXEC_KICK_F_RETURN_TO_VMM) {
		u64 return_epoch =
			atomic64_inc_return(&executor->return_kick_epoch);

		/*
		 * A mapped exit is already a userspace-visible service boundary.
		 * If the return request races behind its publication, satisfy the
		 * request at that boundary instead of forcing a redundant ioctl
		 * return before the next exact command. HLT observation is not
		 * a mutable control-service boundary; honor a fresh return for it.
		 */
		if (capsule && capsule->exit.async_request_pending &&
		    capsule->exit.reason != KVM_EXIT_HLT)
			WRITE_ONCE(executor->mapped_boundary_return_kick_epoch,
				   return_epoch);
	}
	header = kvm_exec_dispatch_header(executor);
	WRITE_ONCE(header->kernel_kick_count, epoch);
	WRITE_ONCE(header->last_kick_sequence, kick.request_sequence);
	WRITE_ONCE(header->last_kick_ns, ktime_get_ns());

	if (capsule && capsule->running) {
		kvm_make_request(KVM_REQ_EXEC_DOMAIN_EXIT, capsule->vcpu);
		kvm_make_request(KVM_REQ_UNBLOCK, capsule->vcpu);
		kvm_vcpu_kick(capsule->vcpu);
	}
	mutex_unlock(&domain->lock);
	kvm_exec_notify_dispatcher(executor);
	return 0;
}

#define KVM_EXEC_INTERRUPT_TRACE_ACCEPTED	1U
#define KVM_EXEC_INTERRUPT_TRACE_DELIVERED	2U

static int
kvm_exec_validate_interrupt_locked(struct kvm_exec_executor *executor,
				   const struct kvm_exec_interrupt_request *request,
				   struct kvm_exec_capsule **target,
				   struct kvm_exec_interrupt_outcome *outcome)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_capsule *capsule;

	lockdep_assert_held(&domain->lock);
	if (domain->stopping)
		return -ESHUTDOWN;
	if (domain->paused)
		return -EBUSY;

	capsule = kvm_exec_current_capsule(executor);
	if (!capsule) {
		outcome->status = KVM_EXEC_INTERRUPT_RESULT_NOT_RUNNING;
		return -EAGAIN;
	}
	if (capsule->capsule_id != request->capsule_id ||
	    capsule->lifecycle_generation != request->lifecycle_generation)
		return -ESTALE;
	if (!capsule->running) {
		outcome->status = KVM_EXEC_INTERRUPT_RESULT_NOT_RUNNING;
		return -EAGAIN;
	}
	if (capsule->exit.async_request_pending ||
	    (capsule->exit.completion_pending &&
	     !kvm_exec_async_completion_inflight(executor, capsule)))
		return -EAGAIN;

	*target = capsule;
	return 0;
}

static int
kvm_exec_accept_interrupt_locked(struct kvm_exec_executor *executor,
				 const struct kvm_exec_interrupt_request *request,
				 u64 *accepted_ns, u64 *accepted_tsc)
{
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&executor->interrupt_lock, flags);
	if (request->request_sequence <= executor->last_interrupt_sequence) {
		ret = -ESTALE;
	} else if (executor->pending_interrupt_sequence) {
		ret = -EBUSY;
	} else {
		*accepted_ns = kvm_exec_performance_ns(executor);
		*accepted_tsc = kvm_arch_exec_host_tsc();
		executor->last_interrupt_sequence = request->request_sequence;
		WRITE_ONCE(executor->pending_interrupt_sequence,
			   request->request_sequence);
		executor->pending_interrupt_capsule_id = request->capsule_id;
		executor->pending_interrupt_lifecycle_generation =
			request->lifecycle_generation;
		executor->pending_interrupt_vector = request->vector;
		executor->pending_interrupt_flags = request->flags;
		executor->pending_interrupt_delivery = request->requested_delivery;
		executor->pending_interrupt_arch_queued = false;
		executor->pending_interrupt_handler_observed = false;
		executor->interrupt_queued_count++;
		executor->last_interrupt_accepted_ns = *accepted_ns;
		executor->last_interrupt_accepted_tsc = *accepted_tsc;
		ret = 0;
	}
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);
	return ret;
}

static void
kvm_exec_deliver_interrupt_direct_kick_locked(
	struct kvm_exec_executor *executor,
	const struct kvm_exec_interrupt_request *request,
	struct kvm_exec_capsule *capsule,
	struct kvm_exec_interrupt_outcome *outcome)
{
	struct kvm_exec_dispatch_header *header;
	unsigned long flags;
	u64 delivered_ns;
	u64 delivered_tsc;
	u64 epoch;

	lockdep_assert_held(&executor->domain->lock);
	/* Record the causal start, before requests and the physical kick. */
	delivered_ns = kvm_exec_performance_ns(executor);
	delivered_tsc = kvm_arch_exec_host_tsc();
	outcome->publication_started_tsc = delivered_tsc;
	outcome->actual_delivery = KVM_EXEC_INTERRUPT_DELIVERY_DIRECT_KICK;
	epoch = atomic64_inc_return(&executor->kick_epoch);
	header = kvm_exec_dispatch_header(executor);
	WRITE_ONCE(header->kernel_kick_count, epoch);
	WRITE_ONCE(header->last_kick_sequence, request->request_sequence);
	WRITE_ONCE(header->last_kick_ns, delivered_ns);
	kvm_make_request(KVM_REQ_EXEC_DOMAIN_EXIT, capsule->vcpu);
	kvm_make_request(KVM_REQ_UNBLOCK, capsule->vcpu);
	kvm_vcpu_kick(capsule->vcpu);

	spin_lock_irqsave(&executor->interrupt_lock, flags);
	executor->interrupt_delivery_count++;
	executor->interrupt_forced_kick_count++;
	executor->last_interrupt_delivered_ns = delivered_ns;
	executor->last_interrupt_delivered_tsc = delivered_tsc;
	executor->last_interrupt_delivery =
		KVM_EXEC_INTERRUPT_DELIVERY_DIRECT_KICK;
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);

	trace_kvm_exec_interrupt_publication(
		executor->domain->generation, executor->generation,
		executor->cookie, request->capsule_id,
		request->lifecycle_generation, request->request_sequence,
		request->vector, KVM_EXEC_INTERRUPT_TRACE_DELIVERED,
		delivered_ns);
}

static int
kvm_exec_deliver_interrupt_local_apic_locked(
	struct kvm_exec_executor *executor,
	const struct kvm_exec_interrupt_request *request,
	struct kvm_exec_capsule *capsule,
	struct kvm_exec_interrupt_outcome *outcome)
{
	unsigned long flags;
	u64 delivered_ns;
	u64 delivered_tsc;
	bool coalesced = false;
	int ret;

	lockdep_assert_held(&executor->domain->lock);
	/*
	 * Capture the causal start of the delivery action.  The target can enter
	 * its handler before a cross-CPU queue-and-kick helper returns, especially
	 * with posted interrupts, so a timestamp taken after the helper would not
	 * be ordered before guest handler entry.
	 */
	delivered_ns = kvm_exec_performance_ns(executor);
	delivered_tsc = kvm_arch_exec_host_tsc();
	/*
	 * This ioctl intentionally runs concurrently with the persistent task's
	 * KVM_RUN.  Taking vcpu->mutex here would wait for that run to return,
	 * while the vector and kick below are what make it return.  The LAPIC
	 * injection path is already designed for cross-vCPU callers and provides
	 * its own atomic IRR synchronization.
	 */
	ret = kvm_arch_vcpu_exec_queue_local_apic_interrupt(
		capsule->vcpu, request->vector, &coalesced);
	if (ret) {
		outcome->publication_started_tsc = delivered_tsc;
		return ret;
	}
	outcome->publication_started_tsc = delivered_tsc;
	outcome->actual_delivery = coalesced ?
		KVM_EXEC_INTERRUPT_DELIVERY_COALESCED :
		KVM_EXEC_INTERRUPT_DELIVERY_LOCAL_APIC_KICK;
	if (atomic_cmpxchg(&capsule->block_reason, KVM_EXEC_BLOCK_HLT,
			   KVM_EXEC_BLOCK_NONE) == KVM_EXEC_BLOCK_HLT)
		atomic64_inc(&capsule->wake_count);
	kvm_exec_interrupt_retain_halt(
		executor,
		&(struct kvm_exec_pending_interrupt) {
			.sequence = request->request_sequence,
			.capsule_id = request->capsule_id,
			.lifecycle_generation = request->lifecycle_generation,
			.vector = request->vector,
			.flags = request->flags,
			.delivery = request->requested_delivery,
		});

	spin_lock_irqsave(&executor->interrupt_lock, flags);
	executor->interrupt_delivery_count++;
	executor->interrupt_vector_queued_count++;
	executor->interrupt_forced_kick_count++;
	if (coalesced)
		executor->interrupt_coalesced_count++;
	executor->last_interrupt_delivered_ns = delivered_ns;
	executor->last_interrupt_delivered_tsc = delivered_tsc;
	executor->last_interrupt_delivery = coalesced ?
		KVM_EXEC_INTERRUPT_DELIVERY_COALESCED :
		KVM_EXEC_INTERRUPT_DELIVERY_LOCAL_APIC_KICK;
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);

	trace_kvm_exec_interrupt_publication(
		executor->domain->generation, executor->generation,
		executor->cookie, request->capsule_id,
		request->lifecycle_generation, request->request_sequence,
		request->vector, KVM_EXEC_INTERRUPT_TRACE_DELIVERED,
		delivered_ns);
	return 0;
}

static int
kvm_exec_deliver_interrupt_posted_locked(
	struct kvm_exec_executor *executor,
	const struct kvm_exec_interrupt_request *request,
	struct kvm_exec_capsule *capsule,
	struct kvm_exec_interrupt_outcome *outcome)
{
	unsigned long flags;
	u64 delivered_ns;
	u64 delivered_tsc;
	bool coalesced = false;
	u32 notification_cpu;
	u64 target_exit_baseline;
	int ret;

	lockdep_assert_held(&executor->domain->lock);
	/*
	 * Strict posted delivery is attempted only while the exact capsule is in
	 * guest mode.  The architecture hook must not queue through the ordinary
	 * LAPIC path or kick a root-mode vCPU when that condition has changed.
	 */
	notification_cpu = READ_ONCE(capsule->vcpu->cpu);
	target_exit_baseline =
		kvm_arch_vcpu_exec_posted_notification_exits(capsule->vcpu);
	/*
	 * Record the start of publication before PIR is made visible.  The target
	 * may accept the notification and enter its handler before the posting
	 * helper returns to this CPU.
	 */
	delivered_ns = kvm_exec_performance_ns(executor);
	delivered_tsc = kvm_arch_exec_host_tsc();
	ret = kvm_arch_vcpu_exec_queue_posted_interrupt(
		capsule->vcpu, request->vector, &coalesced);
	if (ret) {
		outcome->publication_started_tsc = delivered_tsc;
		spin_lock_irqsave(&executor->interrupt_lock, flags);
		if (ret == -EAGAIN)
			executor->interrupt_posted_root_rejection_count++;
		else if (ret == -EOPNOTSUPP)
			executor->interrupt_posted_inactive_rejection_count++;
		spin_unlock_irqrestore(&executor->interrupt_lock, flags);
		return ret;
	}
	outcome->publication_started_tsc = delivered_tsc;
	outcome->actual_delivery = coalesced ?
		KVM_EXEC_INTERRUPT_DELIVERY_COALESCED :
		KVM_EXEC_INTERRUPT_DELIVERY_POSTED;

	if (atomic_cmpxchg(&capsule->block_reason, KVM_EXEC_BLOCK_HLT,
			   KVM_EXEC_BLOCK_NONE) == KVM_EXEC_BLOCK_HLT)
		atomic64_inc(&capsule->wake_count);
	kvm_exec_interrupt_retain_halt(
		executor,
		&(struct kvm_exec_pending_interrupt) {
			.sequence = request->request_sequence,
			.capsule_id = request->capsule_id,
			.lifecycle_generation = request->lifecycle_generation,
			.vector = request->vector,
			.flags = request->flags,
			.delivery = request->requested_delivery,
		});

	spin_lock_irqsave(&executor->interrupt_lock, flags);
	executor->interrupt_delivery_count++;
	executor->interrupt_vector_queued_count++;
	executor->interrupt_posted_count++;
	if (coalesced) {
		executor->interrupt_coalesced_count++;
		executor->interrupt_posted_coalesced_count++;
	}
	executor->last_interrupt_delivered_ns = delivered_ns;
	executor->last_interrupt_delivered_tsc = delivered_tsc;
	executor->last_interrupt_notification_cpu = notification_cpu;
	executor->interrupt_posted_target_exit_baseline =
		target_exit_baseline;
	executor->last_interrupt_delivery = coalesced ?
		KVM_EXEC_INTERRUPT_DELIVERY_COALESCED :
		KVM_EXEC_INTERRUPT_DELIVERY_POSTED;
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);

	trace_kvm_exec_interrupt_publication(
		executor->domain->generation, executor->generation,
		executor->cookie, request->capsule_id,
		request->lifecycle_generation, request->request_sequence,
		request->vector, KVM_EXEC_INTERRUPT_TRACE_DELIVERED,
		delivered_ns);
	return 0;
}

static int
kvm_exec_submit_interrupt(struct kvm_exec_executor *executor,
			  const struct kvm_exec_interrupt_request *request,
			  struct kvm_exec_interrupt_outcome *outcome)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_capsule *capsule;
	u64 accepted_ns = 0;
	u64 accepted_tsc = 0;
	bool boundary_state_rejection = false;
	int ret;

	memset(outcome, 0, sizeof(*outcome));
	ret = kvm_exec_domain_access(domain);
	if (ret) {
		kvm_exec_interrupt_outcome_finish(outcome, ret);
		return ret;
	}
	if (!(domain->negotiated_features & KVM_EXEC_FEATURE_EXACT_INTERRUPT)) {
		kvm_exec_interrupt_outcome_finish(outcome, -EOPNOTSUPP);
		return -EOPNOTSUPP;
	}
	if (request->domain_generation != domain->generation ||
	    request->executor_generation != executor->generation) {
		kvm_exec_interrupt_outcome_finish(outcome, -ESTALE);
		return -ESTALE;
	}
	if (request->requested_delivery != domain->interrupt_delivery) {
		kvm_exec_interrupt_outcome_finish(outcome, -EINVAL);
		return -EINVAL;
	}

	mutex_lock(&domain->lock);
	ret = kvm_exec_validate_interrupt_locked(executor, request, &capsule,
						 outcome);
	if (ret) {
		boundary_state_rejection = ret == -EAGAIN;
		goto out;
	}
	ret = kvm_exec_accept_interrupt_locked(executor, request, &accepted_ns,
					       &accepted_tsc);
	if (ret)
		goto out;
	outcome->accepted_tsc = accepted_tsc;

	trace_kvm_exec_interrupt_publication(
		domain->generation, executor->generation, executor->cookie,
		request->capsule_id, request->lifecycle_generation,
		request->request_sequence, request->vector,
		KVM_EXEC_INTERRUPT_TRACE_ACCEPTED, accepted_ns);
	if (request->requested_delivery ==
	    KVM_EXEC_INTERRUPT_DELIVERY_DIRECT_KICK) {
		kvm_exec_deliver_interrupt_direct_kick_locked(
			executor, request, capsule, outcome);
	} else if (request->requested_delivery ==
		   KVM_EXEC_INTERRUPT_DELIVERY_LOCAL_APIC_KICK) {
		ret = kvm_exec_deliver_interrupt_local_apic_locked(
			executor, request, capsule, outcome);
	} else if (request->requested_delivery ==
		   KVM_EXEC_INTERRUPT_DELIVERY_POSTED) {
		ret = kvm_exec_deliver_interrupt_posted_locked(
			executor, request, capsule, outcome);
	} else {
		ret = -EOPNOTSUPP;
	}
	if (ret)
		kvm_exec_interrupt_finish(
			executor, request->request_sequence, false);
out:
	if (ret) {
		unsigned long flags;

		spin_lock_irqsave(&executor->interrupt_lock, flags);
		executor->interrupt_rejection_count++;
		if (request->requested_delivery ==
			    KVM_EXEC_INTERRUPT_DELIVERY_POSTED &&
		    ret == -ESTALE)
			executor->interrupt_posted_stale_rejection_count++;
		if (request->requested_delivery ==
			    KVM_EXEC_INTERRUPT_DELIVERY_POSTED &&
		    boundary_state_rejection)
			executor->interrupt_posted_boundary_state_rejection_count++;
		spin_unlock_irqrestore(&executor->interrupt_lock, flags);
	}
	if (!ret)
		outcome->retain_halt_armed =
			request->flags & KVM_EXEC_INTERRUPT_F_RETAIN_HLT;
	mutex_unlock(&domain->lock);
	if (!ret)
		kvm_exec_notify_dispatcher(executor);
	kvm_exec_interrupt_outcome_finish(outcome, ret);
	return ret;
}

static struct kvm_exec_notification_header *
kvm_exec_notification_header(struct kvm_exec_notification_runner *runner)
{
	return runner->region;
}

static struct kvm_exec_notification_command *
kvm_exec_notification_commands(struct kvm_exec_notification_runner *runner)
{
	return runner->region + KVM_EXEC_NOTIFICATION_COMMAND_OFFSET;
}

static struct kvm_exec_notification_completion *
kvm_exec_notification_completions(struct kvm_exec_notification_runner *runner)
{
	return runner->region + KVM_EXEC_NOTIFICATION_COMPLETION_OFFSET;
}

static void
kvm_exec_notification_region_init(struct kvm_exec_notification_runner *runner)
{
	struct kvm_exec_notification_header *header =
		kvm_exec_notification_header(runner);

	header->abi_version = KVM_EXEC_NOTIFICATION_ABI_VERSION;
	header->region_size = KVM_EXEC_NOTIFICATION_MMAP_SIZE;
	header->command_offset = KVM_EXEC_NOTIFICATION_COMMAND_OFFSET;
	header->completion_offset = KVM_EXEC_NOTIFICATION_COMPLETION_OFFSET;
	header->command_entries = KVM_EXEC_NOTIFICATION_RING_ENTRIES;
	header->completion_entries = KVM_EXEC_NOTIFICATION_RING_ENTRIES;
	header->command_entry_size =
		sizeof(struct kvm_exec_notification_command);
	header->completion_entry_size =
		sizeof(struct kvm_exec_notification_completion);
}

static bool
kvm_exec_notification_header_valid(struct kvm_exec_notification_runner *runner)
{
	struct kvm_exec_notification_header *header =
		kvm_exec_notification_header(runner);

	return READ_ONCE(header->abi_version) ==
			KVM_EXEC_NOTIFICATION_ABI_VERSION &&
	       READ_ONCE(header->region_size) ==
			KVM_EXEC_NOTIFICATION_MMAP_SIZE &&
	       READ_ONCE(header->command_offset) ==
			KVM_EXEC_NOTIFICATION_COMMAND_OFFSET &&
	       READ_ONCE(header->completion_offset) ==
			KVM_EXEC_NOTIFICATION_COMPLETION_OFFSET &&
	       READ_ONCE(header->command_entries) ==
			KVM_EXEC_NOTIFICATION_RING_ENTRIES &&
	       READ_ONCE(header->completion_entries) ==
			KVM_EXEC_NOTIFICATION_RING_ENTRIES &&
	       READ_ONCE(header->command_entry_size) ==
			sizeof(struct kvm_exec_notification_command) &&
	       READ_ONCE(header->completion_entry_size) ==
			sizeof(struct kvm_exec_notification_completion) &&
	       !memchr_inv(header->reserved, 0, sizeof(header->reserved));
}

static u32 kvm_exec_notification_current_cpu(void)
{
	u32 cpu = get_cpu();

	put_cpu();
	return cpu;
}

static void kvm_exec_notification_update_hwm(struct kvm_exec_notification_runner *runner,
					     u64 occupancy)
{
	s64 desired = occupancy;
	s64 observed = atomic64_read(&runner->high_watermark);

	while (desired > observed &&
	       !atomic64_try_cmpxchg(&runner->high_watermark, &observed,
				     desired))
		cpu_relax();
}

static struct kvm_exec_executor *
kvm_exec_find_executor(struct kvm_exec_domain *domain, u64 generation,
		       u64 cookie)
{
	struct kvm_exec_executor *executor;

	mutex_lock(&domain->lock);
	list_for_each_entry(executor, &domain->executors, node) {
		if (executor->generation == generation &&
		    executor->cookie == cookie && executor->listed) {
			kref_get(&executor->kref);
			mutex_unlock(&domain->lock);
			return executor;
		}
	}
	mutex_unlock(&domain->lock);
	return NULL;
}

static u32 kvm_exec_notification_status(int ret)
{
	switch (ret) {
	case 0:
		return KVM_EXEC_NOTIFICATION_COMPLETE_DELIVERED;
	case -EAGAIN:
		return KVM_EXEC_NOTIFICATION_COMPLETE_RETRY;
	case -ESTALE:
	case -ENOENT:
		return KVM_EXEC_NOTIFICATION_COMPLETE_STALE;
	case -EBUSY:
		return KVM_EXEC_NOTIFICATION_COMPLETE_BUSY;
	case -EOPNOTSUPP:
		return KVM_EXEC_NOTIFICATION_COMPLETE_UNSUPPORTED;
	case -ESHUTDOWN:
		return KVM_EXEC_NOTIFICATION_COMPLETE_STOPPED;
	default:
		return KVM_EXEC_NOTIFICATION_COMPLETE_MALFORMED;
	}
}

static bool kvm_exec_notification_command_valid(struct kvm_exec_notification_runner *runner,
						const struct kvm_exec_notification_command *command)
{
	return command->size == sizeof(*command) &&
	       !(command->flags & ~KVM_EXEC_INTERRUPT_F_RETAIN_HLT) &&
	       command->domain_generation == runner->domain->generation &&
	       command->runner_generation == runner->generation &&
	       command->executor_generation && command->request_sequence &&
	       command->capsule_id && command->lifecycle_generation &&
	       command->vector <= U8_MAX &&
	       command->requested_delivery ==
			READ_ONCE(runner->domain->interrupt_delivery) &&
	       !memchr_inv(command->reserved, 0, sizeof(command->reserved));
}

static int
kvm_exec_notification_process(struct kvm_exec_notification_runner *runner,
			      const struct kvm_exec_notification_command *command,
			      struct kvm_exec_notification_completion *completion,
			      bool stopped)
{
	struct kvm_exec_interrupt_request request;
	struct kvm_exec_interrupt_outcome outcome;
	struct kvm_exec_executor *executor;
	u64 executor_generation;
	u64 executor_cookie;
	int ret;

	completion->size = sizeof(*completion);
	completion->domain_generation = runner->domain->generation;
	completion->runner_generation = runner->generation;
	completion->executor_generation = command->executor_generation;
	completion->request_sequence = command->request_sequence;
	completion->correlation_cookie = command->correlation_cookie;
	completion->consumed_ns = ktime_get_ns();

	if (stopped) {
		ret = -ESHUTDOWN;
		goto complete;
	}
	if (!kvm_exec_notification_command_valid(runner, command)) {
		ret = -EINVAL;
		goto complete;
	}

	executor_generation = command->executor_generation;
	executor_cookie = command->executor_cookie;
	executor = kvm_exec_find_executor(runner->domain, executor_generation,
					  executor_cookie);
	if (!executor) {
		ret = -ESTALE;
		goto complete;
	}

	request = (struct kvm_exec_interrupt_request) {
		.domain_generation = command->domain_generation,
		.executor_generation = command->executor_generation,
		.request_sequence = command->request_sequence,
		.capsule_id = command->capsule_id,
		.lifecycle_generation = command->lifecycle_generation,
		.correlation_cookie = command->correlation_cookie,
		.vector = command->vector,
		.flags = command->flags,
		.requested_delivery = command->requested_delivery,
	};
	ret = kvm_exec_submit_interrupt(executor, &request, &outcome);
	if (!ret) {
		completion->actual_delivery = outcome.actual_delivery;
		completion->accepted_tsc = outcome.accepted_tsc;
		completion->delivered_tsc = outcome.publication_started_tsc;
	}
	kref_put(&executor->kref, kvm_exec_executor_free);

complete:
	completion->result = ret;
	completion->status = kvm_exec_notification_status(ret);
	return ret;
}

static void kvm_exec_notification_publish(struct kvm_exec_notification_runner *runner,
					  const struct kvm_exec_notification_completion *completion,
					  u64 completion_tail)
{
	struct kvm_exec_notification_header *header =
		kvm_exec_notification_header(runner);
	struct kvm_exec_notification_completion *entries =
		kvm_exec_notification_completions(runner);

	entries[completion_tail &
		(KVM_EXEC_NOTIFICATION_RING_ENTRIES - 1)] = *completion;
	/* Publish the complete payload before userspace observes the new tail. */
	smp_store_release(&header->completion_tail, completion_tail + 1);
	WRITE_ONCE(header->last_completed_ns, ktime_get_ns());
}

static long
kvm_exec_run_notification(struct kvm_exec_notification_runner *runner,
			  void __user *argp)
{
	struct kvm_exec_notification_header *header =
		kvm_exec_notification_header(runner);
	struct kvm_exec_notification_command *commands =
		kvm_exec_notification_commands(runner);
	const struct kvm_exec_notification_command *command;
	struct kvm_exec_notification_completion completion;
	struct kvm_exec_run_notification run;
	unsigned long flags;
	u64 command_head, command_tail, completion_head, completion_tail;
	u64 command_occupancy, completion_occupancy;
	u64 iterations = 0;
	u64 heartbeat, return_count;
	u32 return_reason = 0;
	bool force_stop = false;
	int fatal_error = 0;
	int ret;

	ret = kvm_exec_domain_access(runner->domain);
	if (ret)
		return ret;
	if (copy_from_user(&run, argp, sizeof(run)))
		return -EFAULT;
	if (run.size != sizeof(run) || run.flags ||
	    run.domain_generation != runner->domain->generation ||
	    run.runner_generation != runner->generation || run.return_reason ||
	    run.run_result || run.current_cpu || run.reserved0 ||
	    run.consumed_count || run.completed_count ||
	    memchr_inv(run.reserved, 0, sizeof(run.reserved)))
		return -EINVAL;
	if (mutex_lock_killable(&runner->run_lock))
		return -EINTR;

	spin_lock_irqsave(&runner->state_lock, flags);
	if (runner->state != KVM_EXEC_NOTIFICATION_STATE_CREATED ||
	    runner->running) {
		spin_unlock_irqrestore(&runner->state_lock, flags);
		ret = -EBUSY;
		goto out_unlock;
	}
	atomic_set(&runner->observed_cpu,
		   kvm_exec_notification_current_cpu());
	if (atomic_read(&runner->observed_cpu) != runner->requested_cpu) {
		runner->state = KVM_EXEC_NOTIFICATION_STATE_FATAL;
		runner->last_error = -EXDEV;
		spin_unlock_irqrestore(&runner->state_lock, flags);
		ret = -EXDEV;
		goto out_unlock;
	}
	runner->state = KVM_EXEC_NOTIFICATION_STATE_RUNNING;
	runner->runner_tid = task_pid_nr(current);
	runner->running = true;
	spin_unlock_irqrestore(&runner->state_lock, flags);

	for (;;) {
		bool drain_requested, stop_requested;
		u32 cpu;

		if (unlikely(READ_ONCE(runner->domain->stopping))) {
			force_stop = true;
			return_reason =
				KVM_EXEC_NOTIFICATION_RETURN_DOMAIN_STOPPING;
		}
		if (unlikely(signal_pending(current))) {
			force_stop = true;
			return_reason = KVM_EXEC_NOTIFICATION_RETURN_SIGNAL;
		}
		cpu = kvm_exec_notification_current_cpu();
		if (unlikely(cpu != runner->requested_cpu)) {
			force_stop = true;
			return_reason =
				KVM_EXEC_NOTIFICATION_RETURN_CPU_MIGRATED;
			fatal_error = -EXDEV;
		}
		atomic_set(&runner->observed_cpu, cpu);

		spin_lock_irqsave(&runner->state_lock, flags);
		drain_requested = runner->drain_requested;
		stop_requested = runner->stop_requested;
		if (stop_requested)
			force_stop = true;
		spin_unlock_irqrestore(&runner->state_lock, flags);
		if (stop_requested && !return_reason)
			return_reason = KVM_EXEC_NOTIFICATION_RETURN_STOPPED;

		if (unlikely(!kvm_exec_notification_header_valid(runner))) {
			return_reason = KVM_EXEC_NOTIFICATION_RETURN_CORRUPT;
			fatal_error = -EPROTO;
			break;
		}

		command_head = READ_ONCE(header->command_head);
		/* Acquire the producer tail before reading its command payload. */
		command_tail = smp_load_acquire(&header->command_tail);
		/* Acquire userspace's release before reusing a completion slot. */
		completion_head = smp_load_acquire(&header->completion_head);
		completion_tail = READ_ONCE(header->completion_tail);
		command_occupancy = command_tail - command_head;
		completion_occupancy = completion_tail - completion_head;
		if (unlikely(command_occupancy >
			     KVM_EXEC_NOTIFICATION_RING_ENTRIES ||
		     completion_occupancy >
			     KVM_EXEC_NOTIFICATION_RING_ENTRIES)) {
			return_reason = KVM_EXEC_NOTIFICATION_RETURN_CORRUPT;
			fatal_error = -EPROTO;
			break;
		}
		kvm_exec_notification_update_hwm(runner, command_occupancy);

		if (!command_occupancy) {
			if (force_stop || drain_requested) {
				if (!return_reason)
					return_reason =
						KVM_EXEC_NOTIFICATION_RETURN_DRAINED;
				break;
			}
			cpu_relax();
			goto heartbeat;
		}
		if (completion_occupancy ==
		    KVM_EXEC_NOTIFICATION_RING_ENTRIES) {
			if (!runner->full_observed) {
				atomic64_inc(&runner->full_count);
				runner->full_observed = true;
			}
			/*
			 * A producer that stops consuming completions must not be
			 * able to pin domain teardown indefinitely.  Commands still
			 * in the ring were never accepted, so fail the runner instead
			 * of waiting for completion space that cannot be guaranteed.
			 */
			if (force_stop) {
				fatal_error = -ENOSPC;
				break;
			}
			cpu_relax();
			goto heartbeat;
		}
		runner->full_observed = false;

		memset(&completion, 0, sizeof(completion));
		command = &commands[command_head &
			(KVM_EXEC_NOTIFICATION_RING_ENTRIES - 1)];
		kvm_exec_notification_process(runner, command, &completion,
					      force_stop);
		/* Release the command slot only after its payload is consumed. */
		smp_store_release(&header->command_head, command_head + 1);
		WRITE_ONCE(header->last_consumed_ns, completion.consumed_ns);
		atomic64_inc(&runner->consumed_count);
		if (completion.status ==
		    KVM_EXEC_NOTIFICATION_COMPLETE_MALFORMED)
			atomic64_inc(&runner->malformed_count);
		if (completion.status == KVM_EXEC_NOTIFICATION_COMPLETE_STALE)
			atomic64_inc(&runner->stale_count);
		kvm_exec_notification_publish(runner, &completion,
					      completion_tail);
		/*
		 * Publish completion accounting after every preceding command-side
		 * update.  Queries acquire this counter before reading consumed_count
		 * so they cannot combine a new completion count with an older consumed
		 * count.
		 */
		atomic64_inc_return_release(&runner->completed_count);

heartbeat:
		heartbeat = atomic64_inc_return(&runner->heartbeat);
		if (!(heartbeat & 0xff))
			WRITE_ONCE(header->heartbeat, heartbeat);
		if (!(++iterations & 0xfff))
			cond_resched();
	}

	spin_lock_irqsave(&runner->state_lock, flags);
	runner->running = false;
	runner->last_error = fatal_error;
	runner->state = runner->last_error ?
		KVM_EXEC_NOTIFICATION_STATE_FATAL :
		KVM_EXEC_NOTIFICATION_STATE_STOPPED;
	run.current_cpu = atomic_read(&runner->observed_cpu);
	run.consumed_count = atomic64_read(&runner->consumed_count);
	run.completed_count = atomic64_read(&runner->completed_count);
	spin_unlock_irqrestore(&runner->state_lock, flags);
	return_count = atomic64_inc_return(&runner->return_count);
	run.return_reason = return_reason;
	run.run_result = fatal_error;
	WRITE_ONCE(header->heartbeat, atomic64_read(&runner->heartbeat));
	WRITE_ONCE(header->kernel_return_count, return_count);
	wake_up_all(&runner->wait);
	ret = copy_to_user(argp, &run, sizeof(run)) ? -EFAULT : 0;

out_unlock:
	mutex_unlock(&runner->run_lock);
	return ret;
}

static bool kvm_exec_notification_control_valid(struct kvm_exec_notification_runner *runner,
						const struct kvm_exec_notification_control *control)
{
	return control->size == sizeof(*control) && !control->flags &&
	       control->domain_generation == runner->domain->generation &&
	       control->runner_generation == runner->generation &&
	       !memchr_inv(control->reserved, 0, sizeof(control->reserved));
}

static long
kvm_exec_notification_control(struct kvm_exec_notification_runner *runner,
			      void __user *argp, bool stop)
{
	struct kvm_exec_notification_control control;
	unsigned long flags;
	int ret;

	ret = kvm_exec_domain_access(runner->domain);
	if (ret)
		return ret;
	if (copy_from_user(&control, argp, sizeof(control)))
		return -EFAULT;
	if (!kvm_exec_notification_control_valid(runner, &control))
		return -EINVAL;

	spin_lock_irqsave(&runner->state_lock, flags);
	if (!runner->running) {
		ret = -EALREADY;
	} else {
		runner->drain_requested = true;
		runner->stop_requested |= stop;
		runner->state = KVM_EXEC_NOTIFICATION_STATE_DRAINING;
		ret = 0;
	}
	spin_unlock_irqrestore(&runner->state_lock, flags);
	return ret;
}

static u64
kvm_exec_notification_query_occupancy(u64 *headp, u64 *tailp)
{
	u64 head, tail, occupancy;

	/*
	 * The producer and consumer update their cursors independently.  Read
	 * the producer first so a concurrently advancing consumer can only make
	 * this observation smaller.  If the consumer passes the sampled tail,
	 * the sampled prefix was drained during the query; report that transient
	 * empty point rather than an unsigned underflow as impossible occupancy.
	 * Stable cursors still produce the exact occupancy used by lifecycle
	 * reconciliation after drain.
	 */
	tail = smp_load_acquire(tailp);
	head = smp_load_acquire(headp);
	occupancy = tail - head;
	return occupancy <= KVM_EXEC_NOTIFICATION_RING_ENTRIES ? occupancy : 0;
}

static long
kvm_exec_query_notification(struct kvm_exec_notification_runner *runner,
			    void __user *argp)
{
	struct kvm_exec_notification_header *header =
		kvm_exec_notification_header(runner);
	struct kvm_exec_query_notification_runner query;
	unsigned long flags;
	int ret;

	ret = kvm_exec_domain_access(runner->domain);
	if (ret)
		return ret;
	if (copy_from_user(&query, argp, sizeof(query)))
		return -EFAULT;
	if (query.size != sizeof(query) || query.flags ||
	    query.domain_generation != runner->domain->generation ||
	    query.runner_generation != runner->generation ||
	    query.runner_cookie || query.requested_cpu || query.observed_cpu ||
	    query.state || query.last_error || query.runner_tid ||
	    query.heartbeat || query.consumed_count || query.completed_count ||
	    query.full_count || query.malformed_count || query.stale_count ||
	    query.high_watermark || query.command_occupancy ||
	    query.completion_occupancy || query.kernel_return_count ||
	    memchr_inv(query.reserved, 0, sizeof(query.reserved)))
		return -EINVAL;

	spin_lock_irqsave(&runner->state_lock, flags);
	query.runner_cookie = runner->cookie;
	query.requested_cpu = runner->requested_cpu;
	query.observed_cpu = atomic_read(&runner->observed_cpu);
	query.state = runner->state;
	query.last_error = runner->last_error;
	query.runner_tid = runner->runner_tid;
	query.heartbeat = atomic64_read(&runner->heartbeat);
	query.completed_count =
		atomic64_read_acquire(&runner->completed_count);
	query.consumed_count = atomic64_read(&runner->consumed_count);
	query.full_count = atomic64_read(&runner->full_count);
	query.malformed_count = atomic64_read(&runner->malformed_count);
	query.stale_count = atomic64_read(&runner->stale_count);
	query.high_watermark = atomic64_read(&runner->high_watermark);
	query.kernel_return_count = atomic64_read(&runner->return_count);
	spin_unlock_irqrestore(&runner->state_lock, flags);
	query.command_occupancy = kvm_exec_notification_query_occupancy(
		&header->command_head, &header->command_tail);
	query.completion_occupancy = kvm_exec_notification_query_occupancy(
		&header->completion_head, &header->completion_tail);
	memset(query.reserved, 0, sizeof(query.reserved));

	return copy_to_user(argp, &query, sizeof(query)) ? -EFAULT : 0;
}

static void
kvm_exec_notification_request_stop(struct kvm_exec_notification_runner *runner)
{
	unsigned long flags;

	spin_lock_irqsave(&runner->state_lock, flags);
	runner->drain_requested = true;
	runner->stop_requested = true;
	if (runner->running)
		runner->state = KVM_EXEC_NOTIFICATION_STATE_DRAINING;
	spin_unlock_irqrestore(&runner->state_lock, flags);
}

static void kvm_exec_notification_free(struct kref *kref)
{
	struct kvm_exec_notification_runner *runner =
		container_of(kref, struct kvm_exec_notification_runner, kref);

	if (runner->region)
		free_pages_exact(runner->region,
				 KVM_EXEC_NOTIFICATION_MMAP_SIZE);
	kref_put(&runner->domain->kref, kvm_exec_domain_free);
	kfree(runner);
}

static int kvm_exec_notification_flush(struct file *file, fl_owner_t id)
{
	struct kvm_exec_notification_runner *runner = file->private_data;

	/* A forked, wrong-mm descriptor must not stop the owning runner. */
	if (!kvm_exec_domain_access(runner->domain))
		kvm_exec_notification_request_stop(runner);
	return 0;
}

static int kvm_exec_notification_release(struct inode *inode, struct file *file)
{
	struct kvm_exec_notification_runner *runner = file->private_data;
	struct kvm_exec_domain *domain = runner->domain;

	kvm_exec_notification_request_stop(runner);
	wait_event(runner->wait, !READ_ONCE(runner->running));
	mutex_lock(&domain->lock);
	if (runner->listed) {
		WARN_ON_ONCE(domain->notification_runner != runner);
		domain->notification_runner = NULL;
		runner->listed = false;
	}
	mutex_unlock(&domain->lock);
	kref_put(&runner->kref, kvm_exec_notification_free);
	return 0;
}

static long kvm_exec_notification_ioctl(struct file *file,
					unsigned int ioctl, unsigned long arg)
{
	struct kvm_exec_notification_runner *runner = file->private_data;
	void __user *argp = (void __user *)arg;

	if (_IOC_TYPE(ioctl) != KVMIO)
		return -EINVAL;
	switch (ioctl) {
	case KVM_EXEC_RUN_NOTIFICATION:
		return kvm_exec_run_notification(runner, argp);
	case KVM_EXEC_DRAIN_NOTIFICATION:
		return kvm_exec_notification_control(runner, argp, false);
	case KVM_EXEC_STOP_NOTIFICATION:
		return kvm_exec_notification_control(runner, argp, true);
	case KVM_EXEC_QUERY_NOTIFICATION_RUNNER:
		return kvm_exec_query_notification(runner, argp);
	default:
		return -ENOTTY;
	}
}

static void kvm_exec_notification_vma_open(struct vm_area_struct *vma)
{
	struct kvm_exec_notification_runner *runner = vma->vm_private_data;

	kref_get(&runner->kref);
}

static void kvm_exec_notification_vma_close(struct vm_area_struct *vma)
{
	struct kvm_exec_notification_runner *runner = vma->vm_private_data;

	kref_put(&runner->kref, kvm_exec_notification_free);
}

static const struct vm_operations_struct kvm_exec_notification_vm_ops = {
	.open = kvm_exec_notification_vma_open,
	.close = kvm_exec_notification_vma_close,
};

static int kvm_exec_notification_mmap(struct file *file,
				      struct vm_area_struct *vma)
{
	struct kvm_exec_notification_runner *runner = file->private_data;
	unsigned long size = vma->vm_end - vma->vm_start;
	unsigned long pfn;
	int ret;

	ret = kvm_exec_domain_access(runner->domain);
	if (ret)
		return ret;
	if (vma->vm_pgoff || size != KVM_EXEC_NOTIFICATION_MMAP_SIZE ||
	    !(vma->vm_flags & VM_SHARED) || (vma->vm_flags & VM_EXEC))
		return -EINVAL;

	pfn = page_to_pfn(virt_to_page(runner->region));
	vm_flags_set(vma, VM_DONTCOPY | VM_DONTEXPAND | VM_DONTDUMP);
	vma->vm_ops = &kvm_exec_notification_vm_ops;
	vma->vm_private_data = runner;
	kvm_exec_notification_vma_open(vma);
	ret = remap_pfn_range(vma, vma->vm_start, pfn, size,
			      vma->vm_page_prot);
	if (ret)
		kvm_exec_notification_vma_close(vma);
	return ret;
}

static const struct file_operations kvm_exec_notification_fops = {
	.owner = THIS_MODULE,
	.flush = kvm_exec_notification_flush,
	.release = kvm_exec_notification_release,
	.unlocked_ioctl = kvm_exec_notification_ioctl,
	.mmap = kvm_exec_notification_mmap,
	.llseek = noop_llseek,
#ifdef CONFIG_COMPAT
	.compat_ioctl = kvm_exec_notification_ioctl,
#endif
};

static long
kvm_exec_create_notification_runner(struct kvm_exec_domain *domain,
				    void __user *argp)
{
	struct kvm_exec_create_notification_runner create;
	struct kvm_exec_notification_runner *runner;
	struct file *file;
	int fd, ret;

	if (!(domain->negotiated_features &
	      KVM_EXEC_FEATURE_NOTIFICATION_RING))
		return -EOPNOTSUPP;
	if (copy_from_user(&create, argp, sizeof(create)))
		return -EFAULT;
	if (create.size != sizeof(create) ||
	    create.flags != KVM_EXEC_NOTIFICATION_F_STRICT_CPU ||
	    create.domain_generation != domain->generation ||
	    create.requested_cpu >= nr_cpu_ids ||
	    !cpu_possible(create.requested_cpu) || create.reserved0 ||
	    create.runner_generation ||
	    memchr_inv(create.reserved, 0, sizeof(create.reserved)))
		return -EINVAL;

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0)
		return fd;
	runner = kzalloc(sizeof(*runner), GFP_KERNEL_ACCOUNT);
	if (!runner) {
		put_unused_fd(fd);
		return -ENOMEM;
	}
	runner->region = alloc_pages_exact(KVM_EXEC_NOTIFICATION_MMAP_SIZE,
					   GFP_KERNEL_ACCOUNT | __GFP_ZERO);
	if (!runner->region) {
		kfree(runner);
		put_unused_fd(fd);
		return -ENOMEM;
	}

	runner->domain = domain;
	runner->generation =
		kvm_exec_next_generation(&kvm_exec_notification_generation);
	runner->cookie = create.runner_cookie;
	runner->requested_cpu = create.requested_cpu;
	atomic_set(&runner->observed_cpu, KVM_EXEC_CPU_ANY);
	runner->state = KVM_EXEC_NOTIFICATION_STATE_CREATED;
	kref_init(&runner->kref);
	mutex_init(&runner->run_lock);
	spin_lock_init(&runner->state_lock);
	init_waitqueue_head(&runner->wait);
	atomic64_set(&runner->heartbeat, 0);
	atomic64_set(&runner->consumed_count, 0);
	atomic64_set(&runner->completed_count, 0);
	atomic64_set(&runner->full_count, 0);
	atomic64_set(&runner->malformed_count, 0);
	atomic64_set(&runner->stale_count, 0);
	atomic64_set(&runner->high_watermark, 0);
	atomic64_set(&runner->return_count, 0);
	kvm_exec_notification_region_init(runner);
	kref_get(&domain->kref);
	file = anon_inode_getfile("kvm-exec-notification",
				  &kvm_exec_notification_fops, runner, O_RDWR);
	if (IS_ERR(file)) {
		ret = PTR_ERR(file);
		kref_put(&runner->kref, kvm_exec_notification_free);
		put_unused_fd(fd);
		return ret;
	}

	mutex_lock(&domain->lock);
	if (domain->stopping) {
		ret = -ESHUTDOWN;
	} else if (domain->notification_runner) {
		ret = -EBUSY;
	} else {
		domain->notification_runner = runner;
		runner->listed = true;
		ret = 0;
	}
	mutex_unlock(&domain->lock);
	if (ret)
		goto out_file;

	create.runner_generation = runner->generation;
	if (copy_to_user(argp, &create, sizeof(create))) {
		ret = -EFAULT;
		goto out_file;
	}
	fd_install(fd, file);
	return fd;

out_file:
	fput(file);
	put_unused_fd(fd);
	return ret;
}

static long kvm_exec_interrupt(struct kvm_exec_executor *executor,
			       void __user *argp)
{
	struct kvm_exec_interrupt interrupt;
	struct kvm_exec_interrupt_request request;
	struct kvm_exec_interrupt_outcome outcome;

	if (copy_from_user(&interrupt, argp, sizeof(interrupt)))
		return -EFAULT;
	if (interrupt.size != sizeof(interrupt) ||
	    interrupt.flags & ~KVM_EXEC_INTERRUPT_F_RETAIN_HLT ||
	    !interrupt.request_sequence || interrupt.vector > U8_MAX ||
	    interrupt.reserved0 ||
	    memchr_inv(interrupt.reserved, 0, sizeof(interrupt.reserved)))
		return -EINVAL;

	request = (struct kvm_exec_interrupt_request) {
		.domain_generation = interrupt.domain_generation,
		.executor_generation = interrupt.executor_generation,
		.request_sequence = interrupt.request_sequence,
		.capsule_id = interrupt.capsule_id,
		.lifecycle_generation = interrupt.lifecycle_generation,
		.vector = interrupt.vector,
		.flags = interrupt.flags,
		.requested_delivery = READ_ONCE(executor->domain->interrupt_delivery),
	};
	return kvm_exec_submit_interrupt(executor, &request, &outcome);
}

static long kvm_exec_interrupt_result(struct kvm_exec_executor *executor,
				      void __user *argp)
{
	struct kvm_exec_interrupt_result result;
	struct kvm_exec_interrupt_request request;
	struct kvm_exec_interrupt_outcome outcome;

	if (copy_from_user(&result, argp, sizeof(result)))
		return -EFAULT;
	if (result.size != sizeof(result) ||
	    result.flags & ~KVM_EXEC_INTERRUPT_F_RETAIN_HLT ||
	    !result.request_sequence || !result.capsule_id ||
	    !result.lifecycle_generation || result.vector > U8_MAX ||
	    !result.requested_delivery || result.result || result.status ||
	    result.actual_delivery || result.retain_halt_armed ||
	    result.accepted_tsc || result.publication_started_tsc ||
	    memchr_inv(result.reserved, 0, sizeof(result.reserved)))
		return -EINVAL;
	if (!(executor->domain->negotiated_features &
	      KVM_EXEC_FEATURE_INTERRUPT_RESULT))
		return -EOPNOTSUPP;

	request = (struct kvm_exec_interrupt_request) {
		.domain_generation = result.domain_generation,
		.executor_generation = result.executor_generation,
		.request_sequence = result.request_sequence,
		.capsule_id = result.capsule_id,
		.lifecycle_generation = result.lifecycle_generation,
		.vector = result.vector,
		.flags = result.flags,
		.requested_delivery = result.requested_delivery,
	};
	kvm_exec_submit_interrupt(executor, &request, &outcome);
	result.result = outcome.result;
	result.status = outcome.status;
	result.actual_delivery = outcome.actual_delivery;
	result.retain_halt_armed = outcome.retain_halt_armed;
	result.accepted_tsc = outcome.accepted_tsc;
	result.publication_started_tsc = outcome.publication_started_tsc;

	return copy_to_user(argp, &result, sizeof(result)) ? -EFAULT : 0;
}

static long kvm_exec_cancel(struct kvm_exec_executor *executor,
			    void __user *argp)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_cancel cancel;
	unsigned long flags;
	int ret;

	if (copy_from_user(&cancel, argp, sizeof(cancel)))
		return -EFAULT;
	if (cancel.size != sizeof(cancel) || cancel.flags ||
	    !cancel.request_sequence || cancel.reserved0 ||
	    memchr_inv(cancel.reserved, 0, sizeof(cancel.reserved)))
		return -EINVAL;
	ret = kvm_exec_domain_access(domain);
	if (ret)
		return ret;
	if (!(domain->negotiated_features & KVM_EXEC_FEATURE_DYNAMIC_DISPATCH))
		return -EOPNOTSUPP;
	if (cancel.domain_generation != domain->generation ||
	    cancel.executor_generation != executor->generation)
		return -ESTALE;
	if (READ_ONCE(domain->stopping))
		return -ESHUTDOWN;

	spin_lock_irqsave(&executor->dispatch_lock, flags);
	if (cancel.request_sequence <= executor->last_terminal_sequence) {
		if (cancel.request_sequence == executor->last_terminal_sequence &&
		    executor->last_terminal_status ==
				KVM_EXEC_COMPLETE_CANCELLED_BEFORE_APPLY)
			cancel.status = KVM_EXEC_CANCEL_ALREADY_CANCELLED;
		else if (cancel.request_sequence ==
				 executor->last_terminal_sequence &&
			 (executor->last_terminal_status ==
					KVM_EXEC_COMPLETE_APPLIED ||
			  executor->last_terminal_status ==
					KVM_EXEC_COMPLETE_RETURNED))
			cancel.status = KVM_EXEC_CANCEL_APPLIED;
		else
			cancel.status = KVM_EXEC_CANCEL_STALE;
	} else if (executor->cancel_sequence &&
		   executor->cancel_sequence != cancel.request_sequence) {
		ret = -EBUSY;
		goto out_unlock;
	} else {
		executor->cancel_sequence = cancel.request_sequence;
		cancel.status = KVM_EXEC_CANCEL_ACCEPTED;
	}
	ret = 0;
out_unlock:
	spin_unlock_irqrestore(&executor->dispatch_lock, flags);
	if (ret)
		return ret;
	memset(cancel.reserved, 0, sizeof(cancel.reserved));
	return copy_to_user(argp, &cancel, sizeof(cancel)) ? -EFAULT : 0;
}

static long kvm_exec_query_executor(struct kvm_exec_executor *executor,
				    void __user *argp)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_query_executor query;
	struct kvm_exec_capsule *capsule;
	unsigned long flags;
	u32 block_reason;
	int ret;

	ret = kvm_exec_domain_access(domain);
	if (ret)
		return ret;
	if (!(domain->negotiated_features & KVM_EXEC_FEATURE_LIFECYCLE_STATE))
		return -EOPNOTSUPP;
	if (copy_from_user(&query, argp, sizeof(query)))
		return -EFAULT;
	if (query.size != sizeof(query) || query.flags ||
	    query.interrupt_queued_count || query.interrupt_applied_count ||
	    query.last_interrupt_sequence || query.pending_interrupt_sequence)
		return -EINVAL;
	if (query.domain_generation != domain->generation ||
	    query.executor_generation != executor->generation)
		return -ESTALE;

	mutex_lock(&domain->lock);
	query.executor_cookie = executor->cookie;
	query.state = KVM_EXEC_EXECUTOR_STATE_IDLE;
	query.current_cpu = READ_ONCE(executor->last_cpu);
	query.current_capsule_id = 0;
	query.current_lifecycle_generation = 0;
	capsule = kvm_exec_current_capsule(executor);
	if (capsule) {
		query.current_capsule_id = capsule->capsule_id;
		query.current_lifecycle_generation =
			capsule->lifecycle_generation;
	}
	if (domain->stopping) {
		query.state = KVM_EXEC_EXECUTOR_STATE_STOPPING;
	} else if (domain->paused) {
		query.state = KVM_EXEC_EXECUTOR_STATE_PAUSED;
	} else if (capsule) {
		block_reason = atomic_read(&capsule->block_reason);
		if (capsule->exit.completion_pending || capsule->exit.async_request_pending ||
		    capsule->exit.async_completion_ready)
			query.state =
				KVM_EXEC_EXECUTOR_STATE_COMPLETION_PENDING;
		else if (capsule->running)
			query.state = KVM_EXEC_EXECUTOR_STATE_RUNNING;
		else if (block_reason == KVM_EXEC_BLOCK_HLT)
			query.state = KVM_EXEC_EXECUTOR_STATE_BLOCKED_HLT;
		else if (block_reason == KVM_EXEC_BLOCK_VMM_EXIT)
			query.state = KVM_EXEC_EXECUTOR_STATE_BLOCKED_VMM;
	}
	query.run_count = READ_ONCE(executor->run_count);
	query.switch_count = atomic64_read(&executor->switch_count);
	query.release_count = atomic64_read(&executor->release_count);
	query.rejected_count = atomic64_read(&executor->rejected_count);
	query.cancelled_count = atomic64_read(&executor->cancelled_count);
	query.exit_count = atomic64_read(&executor->exit_count);
	query.failure_count = atomic64_read(&executor->failure_count);
	query.runtime_ns = kvm_arch_exec_tsc_delta_to_ns(
		READ_ONCE(executor->runtime_cycles));
	spin_lock_irqsave(&executor->interrupt_lock, flags);
	query.interrupt_queued_count = executor->interrupt_queued_count;
	query.interrupt_applied_count = executor->interrupt_applied_count;
	query.last_interrupt_sequence = executor->last_interrupt_sequence;
	query.pending_interrupt_sequence =
		executor->pending_interrupt_sequence;
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);
	mutex_unlock(&domain->lock);

	return copy_to_user(argp, &query, sizeof(query)) ? -EFAULT : 0;
}

static long
kvm_exec_query_interrupt_publication(struct kvm_exec_executor *executor,
				     void __user *argp)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_query_interrupt_publication query;
	unsigned long flags;
	int ret;

	ret = kvm_exec_domain_access(domain);
	if (ret)
		return ret;
	if (!(domain->negotiated_features &
	      KVM_EXEC_FEATURE_INTERRUPT_PUBLICATION))
		return -EOPNOTSUPP;
	if (copy_from_user(&query, argp, sizeof(query)))
		return -EFAULT;
	if (query.size != sizeof(query) || query.flags ||
	    query.accepted_count || query.delivered_count ||
	    query.last_request_sequence || query.accepted_ns ||
	    query.delivered_ns || query.actual_delivery || query.reserved0 ||
	    query.accepted_tsc || query.delivered_tsc ||
	    memchr_inv(query.reserved, 0, sizeof(query.reserved)))
		return -EINVAL;
	if (query.domain_generation != domain->generation ||
	    query.executor_generation != executor->generation)
		return -ESTALE;

	spin_lock_irqsave(&executor->interrupt_lock, flags);
	query.accepted_count = executor->interrupt_queued_count;
	query.delivered_count = executor->interrupt_delivery_count;
	query.last_request_sequence = executor->last_interrupt_sequence;
	query.accepted_ns = executor->last_interrupt_accepted_ns;
	query.delivered_ns = executor->last_interrupt_delivered_ns;
	query.accepted_tsc = executor->last_interrupt_accepted_tsc;
	query.delivered_tsc = executor->last_interrupt_delivered_tsc;
	query.actual_delivery = executor->last_interrupt_delivery;
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);

	return copy_to_user(argp, &query, sizeof(query)) ? -EFAULT : 0;
}

static long
kvm_exec_query_interrupt_delivery(struct kvm_exec_executor *executor,
				  void __user *argp)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_query_interrupt_delivery query;
	unsigned long flags;
	int ret;

	ret = kvm_exec_domain_access(domain);
	if (ret)
		return ret;
	if (!(domain->negotiated_features &
	      KVM_EXEC_FEATURE_INTERRUPT_PUBLICATION))
		return -EOPNOTSUPP;
	if (copy_from_user(&query, argp, sizeof(query)))
		return -EFAULT;
	if (query.size != sizeof(query) || query.flags ||
	    query.domain_generation != domain->generation ||
	    query.executor_generation != executor->generation ||
	    query.configured_delivery || query.apicv_inhibited ||
	    query.vector_queued_count || query.forced_kick_count ||
	    query.handler_delivery_count || query.eoi_count ||
	    query.coalesced_count || query.rejection_count ||
	    query.pending_sequence ||
	    memchr_inv(query.reserved, 0, sizeof(query.reserved)))
		return -EINVAL;

	spin_lock_irqsave(&executor->interrupt_lock, flags);
	query.configured_delivery = domain->interrupt_delivery;
	query.apicv_inhibited =
		domain->interrupt_delivery ==
		KVM_EXEC_INTERRUPT_DELIVERY_LOCAL_APIC_KICK &&
		READ_ONCE(domain->nr_attached);
	query.vector_queued_count = executor->interrupt_vector_queued_count;
	query.forced_kick_count = executor->interrupt_forced_kick_count;
	query.handler_delivery_count =
		executor->interrupt_handler_delivery_count;
	query.eoi_count = executor->interrupt_eoi_count;
	query.coalesced_count = executor->interrupt_coalesced_count;
	query.rejection_count = executor->interrupt_rejection_count;
	query.pending_sequence = executor->pending_interrupt_sequence;
	memset(query.reserved, 0, sizeof(query.reserved));
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);

	return copy_to_user(argp, &query, sizeof(query)) ? -EFAULT : 0;
}

static long
kvm_exec_query_posted_interrupt(struct kvm_exec_executor *executor,
				void __user *argp)
{
	struct kvm_exec_domain *domain = executor->domain;
	struct kvm_exec_query_posted_interrupt query;
	struct kvm_exec_capsule *capsule;
	unsigned long flags;
	int ret;

	ret = kvm_exec_domain_access(domain);
	if (ret)
		return ret;
	if (!(domain->negotiated_features &
	      KVM_EXEC_FEATURE_POSTED_INTERRUPT_DELIVERY))
		return -EOPNOTSUPP;
	if (copy_from_user(&query, argp, sizeof(query)))
		return -EFAULT;
	if (query.size != sizeof(query) || query.flags ||
	    query.domain_generation != domain->generation ||
	    query.executor_generation != executor->generation ||
	    query.posted_count || query.notification_coalesced_count ||
	    query.root_mode_rejection_count ||
	    query.inactive_rejection_count || query.stale_rejection_count ||
	    query.disarmed_count || query.superseded_count ||
	    query.target_notification_exit_count || query.pending_sequence ||
	    query.last_notification_cpu || query.last_delivery_tsc ||
	    query.apicv_active || query.strict_mode ||
	    query.boundary_state_rejection_count ||
	    memchr_inv(query.reserved, 0, sizeof(query.reserved)))
		return -EINVAL;

	mutex_lock(&domain->lock);
	spin_lock_irqsave(&executor->interrupt_lock, flags);
	capsule = kvm_exec_current_capsule(executor);
	query.posted_count = executor->interrupt_posted_count;
	query.notification_coalesced_count =
		executor->interrupt_posted_coalesced_count;
	query.root_mode_rejection_count =
		executor->interrupt_posted_root_rejection_count;
	query.boundary_state_rejection_count =
		executor->interrupt_posted_boundary_state_rejection_count;
	query.inactive_rejection_count =
		executor->interrupt_posted_inactive_rejection_count;
	query.stale_rejection_count =
		executor->interrupt_posted_stale_rejection_count;
	query.disarmed_count = executor->interrupt_posted_disarmed_count;
	query.superseded_count = executor->interrupt_posted_superseded_count;
	query.target_notification_exit_count =
		executor->interrupt_posted_target_exit_count;
	if (executor->pending_interrupt_delivery ==
	    KVM_EXEC_INTERRUPT_DELIVERY_POSTED && capsule && capsule->vcpu)
		query.target_notification_exit_count +=
			kvm_arch_vcpu_exec_posted_notification_exits(
				capsule->vcpu) -
			executor->interrupt_posted_target_exit_baseline;
	query.pending_sequence = executor->pending_interrupt_sequence;
	query.last_notification_cpu =
		executor->last_interrupt_notification_cpu;
	query.last_delivery_tsc = executor->last_interrupt_delivered_tsc;
	query.strict_mode = domain->interrupt_delivery ==
		KVM_EXEC_INTERRUPT_DELIVERY_POSTED;
	query.apicv_active = capsule && capsule->vcpu &&
		kvm_arch_vcpu_exec_posted_interrupt_active(capsule->vcpu);
	memset(query.reserved, 0, sizeof(query.reserved));
	spin_unlock_irqrestore(&executor->interrupt_lock, flags);
	mutex_unlock(&domain->lock);

	return copy_to_user(argp, &query, sizeof(query)) ? -EFAULT : 0;
}

static long kvm_exec_executor_ioctl(struct file *file, unsigned int ioctl,
				    unsigned long arg)
{
	struct kvm_exec_executor *executor = file->private_data;

	if (_IOC_TYPE(ioctl) != KVMIO)
		return -EINVAL;
	if (ioctl == KVM_EXEC_RUN)
		return kvm_exec_run(executor, (void __user *)arg);
	if (ioctl == KVM_EXEC_RUN_TRACE)
		return kvm_exec_run_trace(executor, (void __user *)arg);
	if (ioctl == KVM_EXEC_RUN_DISPATCH)
		return kvm_exec_run_dispatch(executor, (void __user *)arg);
	if (ioctl == KVM_EXEC_KICK)
		return kvm_exec_kick(executor, (void __user *)arg);
	if (ioctl == KVM_EXEC_INTERRUPT)
		return kvm_exec_interrupt(executor, (void __user *)arg);
	if (ioctl == KVM_EXEC_INTERRUPT_RESULT)
		return kvm_exec_interrupt_result(executor, (void __user *)arg);
	if (ioctl == KVM_EXEC_CANCEL)
		return kvm_exec_cancel(executor, (void __user *)arg);
	if (ioctl == KVM_EXEC_QUERY_EXECUTOR)
		return kvm_exec_query_executor(executor, (void __user *)arg);
	if (ioctl == KVM_EXEC_QUERY_INTERRUPT_PUBLICATION)
		return kvm_exec_query_interrupt_publication(
			executor, (void __user *)arg);
	if (ioctl == KVM_EXEC_QUERY_INTERRUPT_DELIVERY)
		return kvm_exec_query_interrupt_delivery(
			executor, (void __user *)arg);
	if (ioctl == KVM_EXEC_QUERY_POSTED_INTERRUPT)
		return kvm_exec_query_posted_interrupt(
			executor, (void __user *)arg);
	return -ENOTTY;
}

static void kvm_exec_executor_vma_open(struct vm_area_struct *vma)
{
	struct kvm_exec_executor *executor = vma->vm_private_data;

	kref_get(&executor->kref);
}

static void kvm_exec_executor_vma_close(struct vm_area_struct *vma)
{
	struct kvm_exec_executor *executor = vma->vm_private_data;

	kref_put(&executor->kref, kvm_exec_executor_free);
}

static const struct vm_operations_struct kvm_exec_executor_vm_ops = {
	.open = kvm_exec_executor_vma_open,
	.close = kvm_exec_executor_vma_close,
};

static int kvm_exec_executor_mmap(struct file *file,
				  struct vm_area_struct *vma)
{
	struct kvm_exec_executor *executor = file->private_data;
	unsigned long size = vma->vm_end - vma->vm_start;
	unsigned long pfn;
	int ret;

	ret = kvm_exec_domain_access(executor->domain);
	if (ret)
		return ret;
	if (!executor->dispatch_region)
		return -EOPNOTSUPP;
	if (vma->vm_pgoff ||
	    size != kvm_exec_dispatch_region_size(executor) ||
	    !(vma->vm_flags & VM_SHARED) || (vma->vm_flags & VM_EXEC))
		return -EINVAL;

	pfn = page_to_pfn(virt_to_page(executor->dispatch_region));
	vm_flags_set(vma, VM_DONTCOPY | VM_DONTEXPAND | VM_DONTDUMP);
	if (executor->domain->negotiated_features & KVM_EXEC_FEATURE_ENTRY_STATE_X86)
		vm_flags_clear(vma, VM_MAYEXEC);
	vma->vm_ops = &kvm_exec_executor_vm_ops;
	vma->vm_private_data = executor;
	kvm_exec_executor_vma_open(vma);
	ret = remap_pfn_range(vma, vma->vm_start, pfn, size,
			      vma->vm_page_prot);
	if (ret)
		kvm_exec_executor_vma_close(vma);
	return ret;
}

static const struct file_operations kvm_exec_executor_fops = {
	.owner = THIS_MODULE,
	.release = kvm_exec_executor_release,
	.unlocked_ioctl = kvm_exec_executor_ioctl,
	.mmap = kvm_exec_executor_mmap,
	.llseek = noop_llseek,
#ifdef CONFIG_COMPAT
	.compat_ioctl = kvm_exec_executor_ioctl,
#endif
};

static void kvm_exec_domain_stop(struct kvm_exec_domain *domain)
{
	struct kvm_exec_notification_runner *runner = NULL;
	struct kvm_exec_capsule *capsule;
	struct file *vcpu_file;
	unsigned long index;

	mutex_lock(&domain->lock);
	WRITE_ONCE(domain->stopping, true);
	domain->paused = true;
	if (domain->notification_runner) {
		runner = domain->notification_runner;
		kref_get(&runner->kref);
	}
	kvm_exec_kick_running_locked(domain);
	mutex_unlock(&domain->lock);
	if (runner) {
		kvm_exec_notification_request_stop(runner);
		wait_event(runner->wait, !READ_ONCE(runner->running));
		kref_put(&runner->kref, kvm_exec_notification_free);
	}

	wait_event(domain->drain_wait, !atomic_read(&domain->active_runs));

	mutex_lock(&domain->lock);
	kvm_exec_release_ownership_locked(domain);
	xa_for_each(&domain->capsules, index, capsule) {
		if (!capsule->vcpu)
			continue;
		kvm_exec_cancel_consumed_waiters(capsule);
		mutex_lock(&capsule->vcpu->mutex);
		if (kvm_exec_delivery_uses_local_apic(
			    domain->interrupt_delivery))
			kvm_arch_vcpu_exec_configure_interrupt_delivery(
				capsule->vcpu, domain->interrupt_delivery, false);
		capsule->vcpu->exec_capsule = NULL;
		capsule->vcpu->exec_native_completion = NULL;
		mutex_unlock(&capsule->vcpu->mutex);
		vcpu_file = capsule->vcpu_file;
		capsule->vcpu_file = NULL;
		capsule->vcpu = NULL;
		domain->nr_attached--;
		fput(vcpu_file);
	}
	mutex_unlock(&domain->lock);
}

static int kvm_exec_domain_release(struct inode *inode, struct file *file)
{
	struct kvm_exec_domain *domain = file->private_data;

	kvm_exec_domain_stop(domain);
	kref_put(&domain->kref, kvm_exec_domain_free);
	return 0;
}

static long kvm_exec_configure_interrupt_delivery(
	struct kvm_exec_domain *domain, void __user *argp)
{
	struct kvm_exec_interrupt_delivery_config config;
	int ret = 0;

	if (copy_from_user(&config, argp, sizeof(config)))
		return -EFAULT;
	if (config.size != sizeof(config) || config.flags ||
	    config.reserved0 ||
	    memchr_inv(config.reserved, 0, sizeof(config.reserved)))
		return -EINVAL;
	if (config.domain_generation != domain->generation)
		return -ESTALE;
	if (config.delivery != KVM_EXEC_INTERRUPT_DELIVERY_DIRECT_KICK &&
	    config.delivery !=
		KVM_EXEC_INTERRUPT_DELIVERY_LOCAL_APIC_KICK &&
	    config.delivery != KVM_EXEC_INTERRUPT_DELIVERY_POSTED)
		return -EOPNOTSUPP;
	if (config.delivery ==
		KVM_EXEC_INTERRUPT_DELIVERY_LOCAL_APIC_KICK &&
	    !(domain->negotiated_features &
	      KVM_EXEC_FEATURE_LOCAL_APIC_DELIVERY))
		return -EOPNOTSUPP;
	if (config.delivery == KVM_EXEC_INTERRUPT_DELIVERY_POSTED &&
	    !(domain->negotiated_features &
	      KVM_EXEC_FEATURE_POSTED_INTERRUPT_DELIVERY))
		return -EOPNOTSUPP;

	mutex_lock(&domain->lock);
	if (domain->stopping) {
		ret = -ESHUTDOWN;
	} else if (domain->interrupt_delivery_configured ||
		   domain->nr_attached || domain->nr_executors ||
		   domain->notification_runner) {
		ret = -EBUSY;
	} else {
		domain->interrupt_delivery = config.delivery;
		domain->interrupt_delivery_configured = true;
	}
	mutex_unlock(&domain->lock);
	return ret;
}

static long kvm_exec_discard_entry(struct kvm_exec_domain *domain, void __user *argp)
{
	struct kvm_exec_discard_entry discard;
	struct kvm_exec_entry_record *entry;
	struct kvm_exec_capsule *capsule;
	int ret = 0;

	if (!(domain->negotiated_features & KVM_EXEC_FEATURE_ENTRY_STATE_X86))
		return -EOPNOTSUPP;
	if (copy_from_user(&discard, argp, sizeof(discard)))
		return -EFAULT;
	if (discard.size != sizeof(discard) || discard.flags || discard.phase ||
	    discard.reserved0 || discard.reserved ||
	    discard.domain_generation != domain->generation ||
	    !discard.capsule_id || discard.capsule_id > ULONG_MAX ||
	    !discard.lifecycle_generation || !discard.executor_generation ||
	    !discard.command_sequence)
		return -EINVAL;
	mutex_lock(&domain->lock);
	capsule = xa_load(&domain->capsules, discard.capsule_id);
	if (!capsule || !capsule->vcpu ||
	    capsule->lifecycle_generation != discard.lifecycle_generation) {
		ret = -ESTALE;
		goto out;
	}
	if (capsule->running || !mutex_trylock(&capsule->vcpu->mutex)) {
		ret = -EBUSY;
		goto out;
	}
	entry = capsule->portable->entry;
	if (entry->executor_generation != discard.executor_generation ||
	    entry->command_sequence != discard.command_sequence) {
		ret = -ESTALE;
	} else if (entry->revision > U64_MAX - 4) {
		ret = -EOVERFLOW;
	} else {
		if (kvm_exec_entry_pending(capsule)) {
			entry->phase = KVM_EXEC_ENTRY_PHASE_CANCELLED;
			entry->error = 0;
			entry->authorized = false;
			capsule->portable->native_completion.entry_pending = false;
			/* The entry never ran; its scope closes without a consumed-output record. */
			capsule->portable->entry_scope_open = false;
			kvm_exec_portable_advance(capsule);
			kvm_exec_publish_entry(capsule);
			kvm_exec_publish_capsule_status(capsule);
		}
		discard.phase = entry->phase;
	}
	mutex_unlock(&capsule->vcpu->mutex);
out:
	mutex_unlock(&domain->lock);
	if (ret)
		return ret;
	return copy_to_user(argp, &discard, sizeof(discard)) ? -EFAULT : 0;
}

/*
 * Register or remove an output that KVM consumes for a capsule.  Cold and
 * exact: the capsule is attached, current on no executor, and owes nothing.
 * ENABLE adds one output to the capsule's table.  DISABLE removes the named
 * output, or every output when none is named (zero width).  All registrations
 * of a capsule share the ENTRY_SCOPED policy.
 */
static long kvm_exec_set_consumed_output(struct kvm_exec_domain *domain,
					void __user *argp)
{
	struct kvm_exec_consumed_output request;
	struct kvm_exec_consumed_output_status *status;
	struct kvm_exec_portable_state *portable;
	struct kvm_exec_capsule *capsule;
	bool enable, scoped, named;
	long ret = 0;
	u8 i;

	if (!kvm_exec_consumed_output_negotiated(domain))
		return -EOPNOTSUPP;
	if (copy_from_user(&request, argp, sizeof(request)))
		return -EFAULT;
	scoped = request.flags & KVM_EXEC_CONSUMED_OUTPUT_ENTRY_SCOPED;
	enable = (request.flags & ~KVM_EXEC_CONSUMED_OUTPUT_ENTRY_SCOPED) ==
		 KVM_EXEC_CONSUMED_OUTPUT_ENABLE;
	named = request.width;
	if ((!enable && request.flags != KVM_EXEC_CONSUMED_OUTPUT_DISABLE) ||
	    request.reserved[0] || request.reserved[1] ||
	    !request.capsule_id || request.capsule_id > ULONG_MAX ||
	    !request.lifecycle_generation)
		return -EINVAL;
	if (named ? (request.width != 1 && request.width != 2 && request.width != 4) ||
		    (request.width < 4 && request.value >> (request.width * 8)) :
		    enable || request.port || request.value)
		return -EINVAL;
	/* An entry scope exists only where commands can supply entry state. */
	if (scoped && !(domain->negotiated_features & KVM_EXEC_FEATURE_ENTRY_STATE_X86))
		return -EINVAL;

	mutex_lock(&domain->lock);
	capsule = xa_load(&domain->capsules, request.capsule_id);
	if (!capsule || !capsule->vcpu || !capsule->portable ||
	    capsule->lifecycle_generation != request.lifecycle_generation) {
		ret = -ESTALE;
		goto out;
	}
	portable = capsule->portable;
	if (capsule->owner || capsule->running || capsule->trace_refs ||
	    portable->service_pending || capsule->exit.completion_pending ||
	    kvm_exec_entry_pending(capsule) || portable->entry_scope_open) {
		ret = -EBUSY;
		goto out;
	}
	for (i = 0; named && i < portable->nr_consumed; i++) {
		if (portable->consumed[i].port == request.port &&
		    portable->consumed[i].width == request.width &&
		    portable->consumed[i].value == request.value)
			break;
	}
	if (enable) {
		if (i < portable->nr_consumed) {
			ret = -EEXIST;
			goto out;
		}
		if (portable->nr_consumed && scoped != portable->consumed_entry_scoped) {
			ret = -EINVAL;
			goto out;
		}
		if (portable->nr_consumed == KVM_EXEC_CONSUMED_OUTPUTS_MAX) {
			ret = -ENOSPC;
			goto out;
		}
		portable->consumed[i].port = request.port;
		portable->consumed[i].width = request.width;
		portable->consumed[i].value = request.value;
		portable->nr_consumed++;
		portable->consumed_entry_scoped = scoped;
	} else if (!named) {
		portable->nr_consumed = 0;
	} else if (i == portable->nr_consumed) {
		ret = -ENOENT;
		goto out;
	} else {
		portable->nr_consumed--;
		memmove(&portable->consumed[i], &portable->consumed[i + 1],
			(portable->nr_consumed - i) * sizeof(portable->consumed[0]));
	}
	portable->consumed_registered = portable->nr_consumed;
	if (!portable->nr_consumed)
		portable->consumed_entry_scoped = false;
	portable->consumed_index = 0;
	portable->at_consumed_output = false;
	/* The record shows the output this call named until one is consumed. */
	status = kvm_exec_consumed_status(capsule);
	WRITE_ONCE(status->lifecycle_generation, capsule->lifecycle_generation);
	WRITE_ONCE(status->port, enable ? request.port : 0);
	WRITE_ONCE(status->width, enable ? request.width : 0);
	WRITE_ONCE(status->value, enable ? request.value : 0);
	smp_store_release(&status->flags,
			  portable->nr_consumed ?
			  KVM_EXEC_CONSUMED_STATUS_F_REGISTERED : 0);
out:
	mutex_unlock(&domain->lock);
	return ret;
}

/*
 * Ended, woken from user space, cancelled, or no longer the waiter's
 * lifecycle (detached or reattached).
 */
static bool kvm_exec_consumed_waitable(struct kvm_exec_capsule *capsule,
				  const struct kvm_exec_wait_consumed_output *wait,
				  bool wakeable)
{
	struct kvm_exec_portable_state *portable = capsule->portable;

	return READ_ONCE(capsule->lifecycle_generation) != wait->lifecycle_generation ||
	       READ_ONCE(portable->consumed_cancelled) ||
	       READ_ONCE(portable->consumed_sequence) > wait->after_sequence ||
	       (wakeable && READ_ONCE(portable->wake_sequence) > wait->after_wake);
}

/*
 * Wait until a capsule's consumed_sequence passes after_sequence or, with
 * KVM_EXEC_FEATURE_CONSUMED_OUTPUT_WAKE, its wake_sequence passes after_wake.  A
 * waiter reads wake_sequence, sets its waiter word, fences and rereads
 * consumed_sequence and its own state before calling this.  The capsule outlives
 * the call: capsule memory is freed only with the domain, whose reference the
 * caller's fd holds.
 */
static long kvm_exec_wait_consumed_output(struct kvm_exec_domain *domain,
					 void __user *argp)
{
	struct kvm_exec_wait_consumed_output wait;
	struct kvm_exec_portable_state *portable;
	struct kvm_exec_capsule *capsule;
	bool wakeable = kvm_exec_consumed_wake_negotiated(domain);
	bool woken;
	long ret;

	if (!kvm_exec_consumed_output_negotiated(domain))
		return -EOPNOTSUPP;
	if (copy_from_user(&wait, argp, sizeof(wait)))
		return -EFAULT;
	if ((!wakeable && wait.after_wake) || wait.wake_sequence ||
	    wait.consumed_sequence ||
	    !wait.capsule_id || wait.capsule_id > ULONG_MAX ||
	    !wait.lifecycle_generation)
		return -EINVAL;
	mutex_lock(&domain->lock);
	capsule = xa_load(&domain->capsules, wait.capsule_id);
	if (!capsule || !capsule->vcpu || !capsule->portable ||
	    capsule->lifecycle_generation != wait.lifecycle_generation ||
	    !capsule->portable->consumed_registered || domain->stopping) {
		mutex_unlock(&domain->lock);
		return -ESTALE;
	}
	portable = capsule->portable;
	mutex_unlock(&domain->lock);

	if (wait.timeout_ns)
		ret = wait_event_interruptible_hrtimeout(portable->consumed_wait,
			kvm_exec_consumed_waitable(capsule, &wait, wakeable),
			ns_to_ktime(min_t(u64, wait.timeout_ns, KTIME_MAX)));
	else
		ret = wait_event_interruptible(portable->consumed_wait,
			kvm_exec_consumed_waitable(capsule, &wait, wakeable));
	wait.consumed_sequence = READ_ONCE(portable->consumed_sequence);
	if (wakeable)
		wait.wake_sequence = READ_ONCE(portable->wake_sequence);
	woken = wakeable && wait.wake_sequence > wait.after_wake;
	if (ret == -ERESTARTSYS)
		return -EINTR;
	if (ret == -ETIME)
		ret = -ETIMEDOUT;
	/* Without an end or a wake of the waiter's lifecycle, the wait is stale. */
	if (!ret && (READ_ONCE(capsule->lifecycle_generation) != wait.lifecycle_generation ||
		     (wait.consumed_sequence <= wait.after_sequence && !woken))) {
		wait.consumed_sequence = 0;
		wait.wake_sequence = 0;
		ret = -ESTALE;
	}
	if (copy_to_user(argp, &wait, sizeof(wait)))
		return -EFAULT;
	return ret;
}

/*
 * Wake a capsule's end waiter from user space: a thread that recorded work
 * for the waiter (a service boundary, a requeue) wakes it without an end.
 * The waker checks the waiter word first, as a publisher checks the
 * dispatcher's sleeping bit; the sequence makes the wake lossless whichever
 * side runs first.
 */
static long kvm_exec_wake_consumed_output_waiter(struct kvm_exec_domain *domain,
					    void __user *argp)
{
	struct kvm_exec_wake_consumed_output_waiter wake;
	struct kvm_exec_portable_state *portable;
	struct kvm_exec_capsule *capsule;

	if (!kvm_exec_consumed_wake_negotiated(domain))
		return -EOPNOTSUPP;
	if (copy_from_user(&wake, argp, sizeof(wake)))
		return -EFAULT;
	if (wake.reserved || wake.wake_sequence ||
	    !wake.capsule_id || wake.capsule_id > ULONG_MAX ||
	    !wake.lifecycle_generation)
		return -EINVAL;
	mutex_lock(&domain->lock);
	capsule = xa_load(&domain->capsules, wake.capsule_id);
	if (!capsule || !capsule->vcpu || !capsule->portable ||
	    capsule->lifecycle_generation != wake.lifecycle_generation ||
	    !capsule->portable->consumed_registered || domain->stopping) {
		mutex_unlock(&domain->lock);
		return -ESTALE;
	}
	portable = capsule->portable;
	if (portable->wake_sequence == U64_MAX) {
		mutex_unlock(&domain->lock);
		return -EOVERFLOW;
	}
	WRITE_ONCE(portable->wake_sequence, portable->wake_sequence + 1);
	wake.wake_sequence = portable->wake_sequence;
	smp_store_release(&kvm_exec_consumed_status(capsule)->wake_sequence,
			  wake.wake_sequence);
	mutex_unlock(&domain->lock);
	/* Pairs with the waiter's condition, which rereads wake_sequence. */
	wake_up_all(&portable->consumed_wait);
	if (copy_to_user(argp, &wake, sizeof(wake)))
		return -EFAULT;
	return 0;
}

/*
 * Register a capsule's legacy FPU image for SET_ENTRY commands naming
 * ENTRY_GROUP_REGISTERED_FPU.  The image is validated as a supplied group
 * would be and kept in private memory, so admission copies it without reading
 * shared memory.  A capsule with an admitted entry keeps its registration.
 */
static long kvm_exec_register_entry_fpu(struct kvm_exec_domain *domain,
					void __user *argp)
{
	struct kvm_exec_register_entry_fpu reg;
	struct kvm_exec_entry_state *state;
	struct kvm_exec_entry_record *entry;
	struct kvm_exec_capsule *capsule;
	long ret;

	if (!(domain->negotiated_features & KVM_EXEC_FEATURE_REGISTERED_ENTRY_FPU))
		return -EOPNOTSUPP;
	if (copy_from_user(&reg, argp, sizeof(reg)))
		return -EFAULT;
	if (memchr_inv(reg.reserved, 0, sizeof(reg.reserved)) ||
	    !reg.capsule_id || reg.capsule_id > ULONG_MAX || !reg.lifecycle_generation)
		return -EINVAL;
	state = kzalloc(sizeof(*state), GFP_KERNEL_ACCOUNT);
	if (!state)
		return -ENOMEM;
	state->groups = KVM_EXEC_ENTRY_GROUP_LEGACY_FPU;
	memcpy(state->legacy_fpu, reg.legacy_fpu, sizeof(state->legacy_fpu));
	mutex_lock(&domain->lock);
	capsule = xa_load(&domain->capsules, reg.capsule_id);
	if (!capsule || !capsule->vcpu || !capsule->portable ||
	    !capsule->portable->entry ||
	    capsule->lifecycle_generation != reg.lifecycle_generation || domain->stopping) {
		ret = -ESTALE;
		goto out;
	}
	entry = capsule->portable->entry;
	if (kvm_exec_entry_pending(capsule) || kvm_exec_entry_unobserved(capsule)) {
		ret = -EBUSY;
		goto out;
	}
	ret = kvm_arch_vcpu_exec_validate_entry(capsule->vcpu, state);
	if (ret)
		goto out;
	memcpy(entry->registered_fpu, state->legacy_fpu, sizeof(entry->registered_fpu));
	entry->fpu_registered = true;
out:
	mutex_unlock(&domain->lock);
	kfree(state);
	return ret;
}

static long kvm_exec_domain_ioctl(struct file *file, unsigned int ioctl,
				  unsigned long arg)
{
	struct kvm_exec_domain *domain = file->private_data;
	struct kvm_exec_domain_control control;
	void __user *argp = (void __user *)arg;
	int ret;

	if (_IOC_TYPE(ioctl) != KVMIO)
		return -EINVAL;
	ret = kvm_exec_domain_access(domain);
	if (ret)
		return ret;

	switch (ioctl) {
	case KVM_EXEC_SET_CONSUMED_OUTPUT:
		return kvm_exec_set_consumed_output(domain, argp);
	case KVM_EXEC_WAIT_CONSUMED_OUTPUT:
		return kvm_exec_wait_consumed_output(domain, argp);
	case KVM_EXEC_REGISTER_ENTRY_FPU:
		return kvm_exec_register_entry_fpu(domain, argp);
	case KVM_EXEC_WAKE_CONSUMED_OUTPUT_WAITER:
		return kvm_exec_wake_consumed_output_waiter(domain, argp);
	case KVM_EXEC_DISCARD_ENTRY:
		return kvm_exec_discard_entry(domain, argp);
	case KVM_EXEC_CONFIGURE_INTERRUPT_DELIVERY:
		return kvm_exec_configure_interrupt_delivery(domain, argp);
	case KVM_EXEC_ATTACH_VCPU:
		return kvm_exec_attach_vcpu(domain, argp);
	case KVM_EXEC_DETACH_VCPU:
		return kvm_exec_detach_vcpu(domain, argp);
	case KVM_EXEC_CREATE_EXECUTOR:
		return kvm_exec_create_executor(domain, argp);
	case KVM_EXEC_CREATE_NOTIFICATION_RUNNER:
		return kvm_exec_create_notification_runner(domain, argp);
	case KVM_EXEC_QUERY_CAPSULE:
		return kvm_exec_query_capsule(domain, argp);
	case KVM_EXEC_PAUSE:
	case KVM_EXEC_RESUME:
	case KVM_EXEC_DRAIN:
		if (copy_from_user(&control, argp, sizeof(control)))
			return -EFAULT;
		if (!kvm_exec_control_valid(&control))
			return -EINVAL;
		if (ioctl == KVM_EXEC_PAUSE)
			return kvm_exec_domain_pause(domain);
		if (ioctl == KVM_EXEC_RESUME)
			return kvm_exec_domain_resume(domain);
		return kvm_exec_domain_drain(domain);
	default:
		return -ENOTTY;
	}
}

static void kvm_exec_domain_vma_open(struct vm_area_struct *vma)
{
	struct kvm_exec_domain *domain = vma->vm_private_data;

	kref_get(&domain->kref);
}

static void kvm_exec_domain_vma_close(struct vm_area_struct *vma)
{
	struct kvm_exec_domain *domain = vma->vm_private_data;

	kref_put(&domain->kref, kvm_exec_domain_free);
}

static const struct vm_operations_struct kvm_exec_domain_vm_ops = {
	.open = kvm_exec_domain_vma_open,
	.close = kvm_exec_domain_vma_close,
};

static int kvm_exec_domain_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct kvm_exec_domain *domain = file->private_data;
	int ret;

	ret = kvm_exec_domain_access(domain);
	if (ret)
		return ret;
	if (!domain->control_region)
		return -EOPNOTSUPP;
	if (vma->vm_pgoff ||
	    vma->vm_end - vma->vm_start != domain->control_region_size ||
	    !(vma->vm_flags & VM_SHARED) || (vma->vm_flags & VM_EXEC))
		return -EINVAL;

	vm_flags_set(vma, VM_DONTCOPY | VM_DONTEXPAND | VM_DONTDUMP);
	vm_flags_clear(vma, VM_MAYEXEC);
	ret = remap_vmalloc_range(vma, domain->control_region, 0);
	if (ret)
		return ret;
	vma->vm_ops = &kvm_exec_domain_vm_ops;
	vma->vm_private_data = domain;
	kvm_exec_domain_vma_open(vma);
	return 0;
}

static const struct file_operations kvm_exec_domain_fops = {
	.owner = THIS_MODULE,
	.release = kvm_exec_domain_release,
	.unlocked_ioctl = kvm_exec_domain_ioctl,
	.mmap = kvm_exec_domain_mmap,
	.llseek = noop_llseek,
#ifdef CONFIG_COMPAT
	.compat_ioctl = kvm_exec_domain_ioctl,
#endif
};

int kvm_dev_ioctl_create_exec_domain(void __user *argp)
{
	struct kvm_exec_domain_create create;
	struct kvm_exec_domain *domain;
	struct file *file;
	u64 supported_features;
	int fd;

	if (!IS_ENABLED(CONFIG_X86_64))
		return -EOPNOTSUPP;
	if (copy_from_user(&create, argp, sizeof(create)))
		return -EFAULT;
	supported_features = kvm_exec_supported_features();
	if (create.size != sizeof(create) || create.flags ||
	    create.control_mmap_size || create.control_stride ||
	    create.portable_abi_version ||
	    !create.max_capsules || !create.max_executors ||
	    create.max_capsules > U16_MAX || create.max_executors > U16_MAX ||
	    !(create.requested_features & KVM_EXEC_FEATURE_BASE_OBJECTS) ||
	    create.requested_features & ~supported_features ||
	    ((create.requested_features & KVM_EXEC_FEATURE_CONSUMED_OUTPUT) &&
	     (create.requested_features & KVM_EXEC_CONSUMED_OUTPUT_REQUIRED) !=
	     KVM_EXEC_CONSUMED_OUTPUT_REQUIRED) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_CONSUMED_OUTPUT_WAKE) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_CONSUMED_OUTPUT)) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_CONSUMED_OUTPUT_FUTEX) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_CONSUMED_OUTPUT_WAKE)) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_BOUNDARY_REQUEST) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_CONSUMED_OUTPUT)) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_REGISTERED_ENTRY_FPU) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_ENTRY_STATE_X86)) ||
	    ((create.requested_features & (KVM_EXEC_FEATURE_COMMAND_WAIT |
				  KVM_EXEC_FEATURE_HARDWARE_WAIT |
				  KVM_EXEC_FEATURE_WAIT_CONTINUE)) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_DYNAMIC_DISPATCH)) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_MAPPED_HALT) &&
	     ((create.requested_features & (KVM_EXEC_FEATURE_ASYNC_PIO_WRITE |
		KVM_EXEC_FEATURE_COMMAND_WAIT | KVM_EXEC_FEATURE_LIFECYCLE_STATE)) !=
	      (KVM_EXEC_FEATURE_ASYNC_PIO_WRITE | KVM_EXEC_FEATURE_COMMAND_WAIT |
		KVM_EXEC_FEATURE_LIFECYCLE_STATE) ||
	      (create.requested_features & KVM_EXEC_FEATURE_PORTABLE_EXITS))) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_RESUME_HALT) &&
	     (create.requested_features & (KVM_EXEC_FEATURE_DYNAMIC_DISPATCH |
					  KVM_EXEC_FEATURE_LIFECYCLE_STATE)) !=
	     (KVM_EXEC_FEATURE_DYNAMIC_DISPATCH | KVM_EXEC_FEATURE_LIFECYCLE_STATE)) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_CROSS_VM_CHAIN) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_INTRA_VM_CHAIN)) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_SYNC_EXITS) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_DYNAMIC_DISPATCH)) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_ASYNC_PIO_WRITE) &&
	     (create.requested_features &
	      (KVM_EXEC_FEATURE_DYNAMIC_DISPATCH |
	       KVM_EXEC_FEATURE_SYNC_EXITS)) !=
	     (KVM_EXEC_FEATURE_DYNAMIC_DISPATCH |
	      KVM_EXEC_FEATURE_SYNC_EXITS)) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_ASYNC_PIO_HANDOFF) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_ASYNC_PIO_WRITE)) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_PIO_WRITE_GATE) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_ASYNC_PIO_HANDOFF)) ||
	    ((create.requested_features &
	      KVM_EXEC_FEATURE_HANDOFF_ENTRY_OBSERVATION) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_DYNAMIC_DISPATCH)) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_TSC_TIMING) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_DYNAMIC_DISPATCH)) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_RETURN_KICK) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_DYNAMIC_DISPATCH)) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_EXACT_INTERRUPT) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_DYNAMIC_DISPATCH)) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_INTERRUPT_RESULT) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_EXACT_INTERRUPT)) ||
	    ((create.requested_features &
	      KVM_EXEC_FEATURE_INTERRUPT_PUBLICATION) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_EXACT_INTERRUPT)) ||
	    ((create.requested_features &
	      KVM_EXEC_FEATURE_LOCAL_APIC_DELIVERY) &&
	     (create.requested_features &
	      (KVM_EXEC_FEATURE_EXACT_INTERRUPT |
	       KVM_EXEC_FEATURE_INTERRUPT_PUBLICATION)) !=
	     (KVM_EXEC_FEATURE_EXACT_INTERRUPT |
	      KVM_EXEC_FEATURE_INTERRUPT_PUBLICATION)) ||
	    ((create.requested_features &
	      KVM_EXEC_FEATURE_POSTED_INTERRUPT_DELIVERY) &&
	     (create.requested_features &
	      (KVM_EXEC_FEATURE_LOCAL_APIC_DELIVERY |
	       KVM_EXEC_FEATURE_EXACT_INTERRUPT |
	       KVM_EXEC_FEATURE_INTERRUPT_PUBLICATION)) !=
	     (KVM_EXEC_FEATURE_LOCAL_APIC_DELIVERY |
	      KVM_EXEC_FEATURE_EXACT_INTERRUPT |
	      KVM_EXEC_FEATURE_INTERRUPT_PUBLICATION)) ||
	    ((create.requested_features &
	      KVM_EXEC_FEATURE_NOTIFICATION_RING) &&
	     (create.requested_features &
	      (KVM_EXEC_FEATURE_EXACT_INTERRUPT |
	       KVM_EXEC_FEATURE_INTERRUPT_PUBLICATION)) !=
	     (KVM_EXEC_FEATURE_EXACT_INTERRUPT |
	      KVM_EXEC_FEATURE_INTERRUPT_PUBLICATION)) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_LIFECYCLE_STATE) &&
	     (create.requested_features &
	      (KVM_EXEC_FEATURE_DYNAMIC_DISPATCH |
	       KVM_EXEC_FEATURE_SYNC_EXITS)) !=
	     (KVM_EXEC_FEATURE_DYNAMIC_DISPATCH |
	      KVM_EXEC_FEATURE_SYNC_EXITS)) ||
	    ((create.requested_features & KVM_EXEC_FEATURE_PORTABLE_EXITS) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_LIFECYCLE_STATE)) ||
	    ((create.requested_features & (KVM_EXEC_FEATURE_ENTRY_STATE_X86 |
					   KVM_EXEC_FEATURE_INSPECTION_X86)) &&
	     !(create.requested_features & KVM_EXEC_FEATURE_PORTABLE_EXITS)))
		return -EINVAL;

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0)
		return fd;
	domain = kzalloc(sizeof(*domain), GFP_KERNEL_ACCOUNT);
	if (!domain) {
		put_unused_fd(fd);
		return -ENOMEM;
	}

	kref_init(&domain->kref);
	domain->mm = current->mm;
	mmgrab(domain->mm);
	domain->cred = get_current_cred();
	mutex_init(&domain->lock);
	xa_init(&domain->capsules);
	INIT_LIST_HEAD(&domain->executors);
	init_waitqueue_head(&domain->drain_wait);
	atomic_set(&domain->active_runs, 0);
	domain->generation =
		kvm_exec_next_generation(&kvm_exec_domain_generation);
	domain->negotiated_features = create.requested_features;
	domain->interrupt_delivery =
		KVM_EXEC_INTERRUPT_DELIVERY_DIRECT_KICK;
	domain->max_capsules = create.max_capsules;
	domain->max_executors = create.max_executors;
	if (create.requested_features & KVM_EXEC_FEATURE_PORTABLE_EXITS) {
		domain->control_stride = create.requested_features &
			KVM_EXEC_FEATURE_CONSUMED_OUTPUT ?
			KVM_EXEC_CAPSULE_CONSUMED_CONTROL_SIZE :
			create.requested_features &
			KVM_EXEC_FEATURE_ENTRY_STATE_X86 ?
			KVM_EXEC_CAPSULE_ENTRY_CONTROL_SIZE :
			KVM_EXEC_CAPSULE_CONTROL_SIZE;
		/* max_capsules is at most U16_MAX; the product cannot overflow. */
		domain->control_region_size = PAGE_ALIGN(
			(size_t)domain->max_capsules * domain->control_stride);
		domain->control_region = vmalloc_user(domain->control_region_size);
		if (!domain->control_region) {
			kref_put(&domain->kref, kvm_exec_domain_free);
			put_unused_fd(fd);
			return -ENOMEM;
		}
	}

	file = anon_inode_getfile("kvm-exec-domain", &kvm_exec_domain_fops,
				  domain, O_RDWR);
	if (IS_ERR(file)) {
		int ret = PTR_ERR(file);

		kref_put(&domain->kref, kvm_exec_domain_free);
		put_unused_fd(fd);
		return ret;
	}

	create.negotiated_features = domain->negotiated_features;
	create.domain_generation = domain->generation;
	create.control_mmap_size = domain->control_region_size;
	create.control_stride = domain->control_stride;
	create.portable_abi_version = domain->control_region ?
		KVM_EXEC_PORTABLE_ABI_VERSION : 0;
	if (copy_to_user(argp, &create, sizeof(create))) {
		fput(file);
		put_unused_fd(fd);
		return -EFAULT;
	}

	fd_install(fd, file);
	return fd;
}

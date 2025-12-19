// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2025, Intel Corporation.
 *
 * Test timer expiration conversion and exercise various LVTT mode.
 */

#include "test_util.h"
#include "kvm_util.h"
#include "processor.h"
#include "vmx.h"

#include <string.h>
#include <sys/ioctl.h>
#include <stdatomic.h>

#include <linux/math64.h>

#define GUEST_WARN(_condition)	\
		  __GUEST_WARN(_condition, #_condition)
#define __GUEST_WARN(_condition, _exp)					\
	do {								\
		if (!(_condition)) {					\
			GUEST_PRINTF("WARN: %s:%d %s\n", __FILE__, __LINE__, _exp); \
		}							\
	} while (0)

#undef GUEST_ASSERT
#define GUEST_ASSERT	GUEST_WARN

/* Any value [32, 255] for timer vector is okay. */
#define TIMER_VECTOR   0xec

static atomic_int timer_interrupted;

static void guest_timer_interrupt_handler(struct ex_regs *regs)
{
	atomic_fetch_add(&timer_interrupted, 1);
	x2apic_write_reg(APIC_EOI, 0);
}

static void reap_interrupt(void)
{
	GUEST_ASSERT(!wrmsr_safe(MSR_IA32_TSC_DEADLINE, 0));
	sti_nop_cli();
}

static void deadline_write_read_test(uint64_t deadlines[], size_t nr_deadlines)
{
	int i;

	sti();

	GUEST_PRINTF("===\n %s line:%d nr_deadlines %ld\n",
		     __func__, __LINE__, nr_deadlines);
	for (i = 0; i < nr_deadlines; i++) {
		uint64_t deadline = deadlines[i];
		uint64_t val0, val1;

		GUEST_PRINTF("%d i %d deadline 0x%lx tsc 0x%lx\n",
			     __LINE__, i, deadline, rdtsc());

		GUEST_ASSERT(!wrmsr_safe(MSR_IA32_TSC_DEADLINE, deadline));
		GUEST_ASSERT(!rdmsr_safe(MSR_IA32_TSC_DEADLINE, &val0));
		serialize ();
		GUEST_ASSERT(!rdmsr_safe(MSR_IA32_TSC_DEADLINE, &val1));

		GUEST_PRINTF ("%d deadline 0x%lx val0 0x%lx val 0x%lx tsc 0x%lx interrupted %d\n",
			      __LINE__, deadline, val0, val1, rdtsc(), atomic_load(&timer_interrupted));

		GUEST_ASSERT(val1 == deadline);
	}
}

static void deadline_int_test(void)
{
	uint64_t tsc = rdtsc();
	uint64_t deadlines[] = {
		0ull,
		1ull,
		2ull,
		/* 1 msec past. tsc /2 is to avoid underflow. */
		min(tsc - guest_tsc_khz, tsc / 2 + 1),
		tsc,
		2 * tsc,
	};

	deadline_write_read_test(deadlines, ARRAY_SIZE(deadlines));
}

static void deadline_write_hlt_test(uint64_t deadlines[], size_t nr_deadlines)
{
	int i;

	GUEST_PRINTF("====\n %s line %d %s nr_deadlines %ld\n",
		     __func__, __LINE__, __func__, nr_deadlines);

	for (i = 0; i < nr_deadlines; i++) {
		uint64_t deadline = deadlines[i];
		uint64_t val0, val1, val;

		GUEST_PRINTF("%d i %d deadline 0x%lx tsc 0x%lx\n",
			     __LINE__, i, deadline, rdtsc());

		reap_interrupt();

		GUEST_ASSERT(deadline);

		atomic_store(&timer_interrupted, 0);
		GUEST_ASSERT(!wrmsr_safe(MSR_IA32_TSC_DEADLINE, deadline));

		GUEST_ASSERT(!rdmsr_safe(MSR_IA32_TSC_DEADLINE, &val0));
		serialize();
		GUEST_ASSERT(!rdmsr_safe(MSR_IA32_TSC_DEADLINE, &val1));
		GUEST_ASSERT(val0 == deadline);
		GUEST_ASSERT(!atomic_load(&timer_interrupted));

		asm volatile ("sti; hlt; nop; cli"
			      : : : "cc", "memory");

		GUEST_ASSERT(!rdmsr_safe(MSR_IA32_TSC_DEADLINE, &val));
		GUEST_PRINTF("%d deadline 0x%lx val0 0x%lx val1 0x%lx val 0x%lx tsc 0x%lx interrupted %d\n",
			     __LINE__, deadline, val0, val1, val, rdtsc(), atomic_load(&timer_interrupted));

		GUEST_ASSERT(val == 0);
		GUEST_ASSERT(atomic_load(&timer_interrupted) == 1);
	}
}

static void deadline_hlt_test(void)
{
	uint64_t tsc_khz = guest_tsc_khz;
	uint64_t tsc = rdtsc();
	/* 1 msec future. */
	uint64_t future = tsc + tsc_khz + 1;
	uint64_t deadlines[] = {
		1ull,
		2ull,
		/* pick a positive value between [0, tsc]. */
		tsc > tsc_khz ? tsc - tsc_khz : tsc / 2 + 1,
		tsc,
		/* If overflow, pick near future value > tsc. */
		future > tsc ? future : ~0ull / 2 + tsc / 2,
		2 * tsc,
	};

	deadline_write_hlt_test(deadlines, ARRAY_SIZE(deadlines));
}

static void guest_code(void)
{
	x2apic_enable();

	x2apic_write_reg(APIC_LVTT, APIC_LVT_TIMER_TSCDEADLINE | TIMER_VECTOR);
	GUEST_PRINTF("line %d\n", __LINE__);
	deadline_int_test();
	GUEST_PRINTF("line %d\n", __LINE__);
	deadline_hlt_test();
	GUEST_PRINTF("line %d\n", __LINE__);

	GUEST_DONE();
}

static void run_vcpu(struct kvm_vcpu *vcpu)
{
	bool done = false;

	while (!done) {
		struct ucall uc;

		vcpu_run(vcpu);
		TEST_ASSERT_KVM_EXIT_REASON(vcpu, KVM_EXIT_IO);

		switch (get_ucall(vcpu, &uc)) {
		case UCALL_ABORT:
			REPORT_GUEST_ASSERT(uc);
			/* NOT REACHED */
		case UCALL_SYNC:
			break;
		case UCALL_PRINTF:
			pr_info("%s", uc.buffer);
			break;
		case UCALL_DONE:
			done = true;
			break;
		default:
			TEST_FAIL("Unknown ucall %lu", uc.cmd);
		}
	}
}

static int test_tsc_deadline(void)
{
	struct kvm_vcpu *vcpu;
	struct kvm_vm *vm;

	vm = vm_create_with_one_vcpu(&vcpu, guest_code);

	vcpu_set_cpuid_feature(vcpu, X86_FEATURE_TSC_DEADLINE_TIMER);
	vm_install_exception_handler(vm, TIMER_VECTOR,
				     guest_timer_interrupt_handler);

	run_vcpu(vcpu);

	kvm_vm_free(vm);
	return 0;
}

int main(int argc, char *argv[])
{
	TEST_REQUIRE(kvm_cpu_has(X86_FEATURE_X2APIC));
	TEST_REQUIRE(kvm_has_cap(KVM_CAP_TSC_CONTROL));

	test_tsc_deadline();

	return 0;
}

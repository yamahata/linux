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

#include <stdatomic.h>

/* Any value [32, 255] for timer vector is okay. */
#define TIMER_VECTOR   0xec

static atomic_int timer_interrupted;

static void guest_timer_interrupt_handler(struct ex_regs *regs)
{
	atomic_fetch_add(&timer_interrupted, 1);
	x2apic_write_reg(APIC_EOI, 0);
}

static void deadline_hlt_test(void)
{
	uint64_t val;

	atomic_store(&timer_interrupted, 0);
	//GUEST_ASSERT(!wrmsr_safe(MSR_IA32_TSC_DEADLINE, 1));
	//GUEST_ASSERT(!wrmsr_safe(MSR_IA32_TSC_DEADLINE, 2));
	GUEST_ASSERT(!wrmsr_safe(MSR_IA32_TSC_DEADLINE, rdtsc() - 1));
	//GUEST_ASSERT(!wrmsr_safe(MSR_IA32_TSC_DEADLINE, rdtsc()));

	/*
	 * the host VMM handler checks if !!GUEST_DEADLINE == !!GUEST_DEADLINE_SHADOW.
	 * both > 0 or both = 0.
	 */
	asm volatile("sti; hlt; serialize; cli");

	GUEST_ASSERT(!rdmsr_safe(MSR_IA32_TSC_DEADLINE, &val));
	GUEST_ASSERT(val == 0);
	GUEST_ASSERT(atomic_load(&timer_interrupted) == 1);
}

static void guest_code(void)
{
	x2apic_enable();
	x2apic_write_reg(APIC_LVTT, APIC_LVT_TIMER_TSCDEADLINE | TIMER_VECTOR);

	while (true)
		deadline_hlt_test();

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
			TEST_ASSERT(false, "Unknown ucall %lu", uc.cmd);
		}
	}
}

int main(int argc, char *argv[])
{
	struct kvm_vcpu *vcpu;
	struct kvm_vm *vm;

	TEST_REQUIRE(kvm_cpu_has(X86_FEATURE_X2APIC));
	TEST_REQUIRE(kvm_has_cap(KVM_CAP_TSC_CONTROL));

	vm = vm_create_with_one_vcpu(&vcpu, guest_code);
	vcpu_set_cpuid_feature(vcpu, X86_FEATURE_TSC_DEADLINE_TIMER);
	vm_install_exception_handler(vm, TIMER_VECTOR,
				     guest_timer_interrupt_handler);

	run_vcpu(vcpu);

	kvm_vm_free(vm);

	return 0;
}

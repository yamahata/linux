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

#define L2_GUEST_STACK_SIZE 256
static unsigned long l2_guest_stack[L2_GUEST_STACK_SIZE];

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

	while (true) {
		atomic_store(&timer_interrupted, 0);

		/*
		 * the host VMM handler checks if !!GUEST_DEADLINE == !!GUEST_DEADLINE_SHADOW.
		 * both > 0 or both = 0.
		 */
		GUEST_ASSERT(!wrmsr_safe(MSR_IA32_TSC_DEADLINE, rdtsc() - 1));
		asm volatile("sti; hlt; serialize; cli");

		GUEST_ASSERT(!rdmsr_safe(MSR_IA32_TSC_DEADLINE, &val));
		GUEST_ASSERT(val == 0);
		GUEST_ASSERT(atomic_load(&timer_interrupted) == 1);
	}
}

static void l2_guest_code(void)
{
	cli();
	x2apic_enable();
	wrmsr(MSR_IA32_TSC_DEADLINE, 0);
	x2apic_write_reg(APIC_LVTT, APIC_LVT_TIMER_TSCDEADLINE | TIMER_VECTOR);

	sti();
	serialize();
	cli();
	atomic_store(&timer_interrupted, 0);

	vmcall();

	deadline_hlt_test();

	GUEST_DONE();
}

static void setup_l2(struct vmx_pages *vmx_pages)
{
	uint64_t ctls;

	GUEST_ASSERT(prepare_for_vmx_operation(vmx_pages));
	GUEST_ASSERT(load_vmcs(vmx_pages));
	prepare_vmcs(vmx_pages, l2_guest_code,
		     &l2_guest_stack[L2_GUEST_STACK_SIZE]);

	GUEST_ASSERT(!vmread(PIN_BASED_VM_EXEC_CONTROL, &ctls));
	ctls |= PIN_BASED_EXT_INTR_MASK;
	GUEST_ASSERT(!vmwrite(PIN_BASED_VM_EXEC_CONTROL, ctls));

	GUEST_ASSERT(!vmread(CPU_BASED_VM_EXEC_CONTROL, &ctls));
	ctls |= CPU_BASED_USE_MSR_BITMAPS | CPU_BASED_TPR_SHADOW |
		CPU_BASED_ACTIVATE_SECONDARY_CONTROLS;
	ctls |= CPU_BASED_ACTIVATE_TERTIARY_CONTROLS;
	GUEST_ASSERT(!vmwrite(CPU_BASED_VM_EXEC_CONTROL, ctls));

	GUEST_ASSERT(!vmread(SECONDARY_VM_EXEC_CONTROL, &ctls));
	ctls |= SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE |
		SECONDARY_EXEC_APIC_REGISTER_VIRT |
		SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY;
	GUEST_ASSERT(!vmwrite(SECONDARY_VM_EXEC_CONTROL, ctls));

	GUEST_ASSERT(!vmread(TERTIARY_VM_EXEC_CONTROL, &ctls));
	ctls |= TERTIARY_EXEC_GUEST_APIC_TIMER;
	GUEST_ASSERT(!vmwrite(TERTIARY_VM_EXEC_CONTROL, ctls));

	GUEST_ASSERT(!vmwrite(GUEST_APIC_TIMER_VECTOR, TIMER_VECTOR));
}

static void skip_guest_instruction(void)
{
	uint64_t guest_rip, length;

	GUEST_ASSERT(!vmread(GUEST_RIP, &guest_rip));
	GUEST_ASSERT(!vmread(VM_EXIT_INSTRUCTION_LEN, &length));

	GUEST_ASSERT(!vmwrite(GUEST_RIP, guest_rip + length));
	GUEST_ASSERT(!vmwrite(VM_EXIT_INSTRUCTION_LEN, 0));
}

static void l2_load_vmlaunch(struct vmx_pages *vmx_pages)
{
	GUEST_ASSERT(load_vmcs(vmx_pages));
	skip_guest_instruction();
	GUEST_ASSERT(!vmlaunch());
	GUEST_ASSERT(vmreadz(VM_EXIT_REASON) == EXIT_REASON_VMCALL);
}

static void l1_guest_code(struct vmx_pages *vmx_pages)
{
	bool done;

	setup_l2(vmx_pages);
	l2_load_vmlaunch(vmx_pages);

	/* launch L2 */
	done = false;
	while (!done) {
		uint64_t reason;

		GUEST_ASSERT(!vmresume());

		GUEST_ASSERT(!vmread(VM_EXIT_REASON, &reason));

		switch (reason) {
		case EXIT_REASON_HLT: {
			uint64_t phy, tsc;

			skip_guest_instruction();
			GUEST_ASSERT(!vmread(GUEST_DEADLINE_PHY, &phy));

			/* Don't wait for more than 1 sec. */
			tsc = rdtsc();
			if (tsc < phy && tsc < ~0ULL - guest_tsc_khz)
				GUEST_ASSERT(tsc + guest_tsc_khz * 1000 >= tsc);

			while (tsc <= phy)
				tsc = rdtsc();
			break;
		}
		case EXIT_REASON_VMCALL:
			done = true;
			break;
		default:
			GUEST_FAIL("unexpected exit reason 0x%lx", reason);
			break;
		}
	}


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


static void test(void)
{
	vm_vaddr_t vmx_pages_gva;

	struct kvm_vcpu *vcpu;
	struct kvm_vm *vm;
	uint64_t ctls, ctls3;

	TEST_REQUIRE(kvm_cpu_has(X86_FEATURE_VMX));

	vm = vm_create_with_one_vcpu(&vcpu, l1_guest_code);
	vcpu_alloc_vmx(vm, &vmx_pages_gva);
	vcpu_args_set(vcpu, 1, vmx_pages_gva);

	vcpu_set_cpuid_feature(vcpu, X86_FEATURE_TSC_DEADLINE_TIMER);

	ctls = vcpu_get_msr(vcpu, MSR_IA32_VMX_TRUE_PROCBASED_CTLS);
	ctls |= (uint64_t)CPU_BASED_ACTIVATE_TERTIARY_CONTROLS << 32;
	vcpu_set_msr(vcpu, MSR_IA32_VMX_TRUE_PROCBASED_CTLS, ctls);

	ctls3 = vcpu_get_msr(vcpu, MSR_IA32_VMX_PROCBASED_CTLS3);
	ctls3 |= TERTIARY_EXEC_GUEST_APIC_TIMER;
	vcpu_set_msr(vcpu, MSR_IA32_VMX_PROCBASED_CTLS3, ctls3);

	/* For L2. */
	vm_install_exception_handler(vm, TIMER_VECTOR,
				     guest_timer_interrupt_handler);

	run_vcpu(vcpu);

	kvm_vm_free(vm);
}

int main(int argc, char *argv[])
{
	TEST_REQUIRE(kvm_cpu_has(X86_FEATURE_X2APIC));
	TEST_REQUIRE(kvm_has_cap(KVM_CAP_TSC_CONTROL));

	test();

	return 0;
}

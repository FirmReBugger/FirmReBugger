#include <tcclib.h>
#include <stdint.h>
#include <stdbool.h>

extern uint32_t reg_state[16];
extern uint32_t frb_mem_read(uint32_t read_addr, size_t size);
extern void frb_mem_write(uint32_t write_addr, uint32_t write_value, size_t size);
extern void frb_report_detected_triggered(const char* bug_id);
extern void frb_report_reached(const char* bug_id);
extern uint32_t frb_symbolize(const char *symbol_name, uint32_t offset);
extern void frb_add_reflection_point(uint32_t address, void (*introspection_point)(void));
extern void frb_print_regs(void);

static void report_detected_triggered(const char* bug_id) {
    frb_report_detected_triggered(bug_id);
}

static void report_reached(const char* bug_id) {
    frb_report_reached(bug_id);
}


void BUG_FW47() {
  // CVE-2020-10065
  report_reached("FW47");
  uint32_t buf = reg_state[0];
  uint32_t len = reg_state[2];
  uint32_t data = frb_mem_read(buf, 4);
  uint32_t buf_len = frb_mem_read(buf + 4, 2);
  uint32_t buf_size = frb_mem_read(buf + 6, 2);
  uint32_t base = frb_mem_read(buf + 8, 4);
  if ((data - base) + buf_len + len > buf_size) {
    if (reg_state[14] == 0x08001355) {
      report_detected_triggered("FW47");
    }
  }
}

void BUG_FW48() {
  // CVE-2020-10066
  report_reached("FW48");
  if (reg_state[1] == 0) {
    report_detected_triggered("FW48");
  }
}

static uint32_t frb80_hdr = 0;
static uint32_t frb80_type = 0;
static bool frb80_valid = false;

void BUG_FRB80_snapshot() {
  frb80_type = frb_mem_read(0x20000858, 1);
  frb80_hdr = frb_mem_read(0x20000859, 4);
  frb80_valid = true;
}

void BUG_FRB80_check() {
  if (!frb80_valid) {
    return;
  }
  report_reached("FRB80");
  if (frb_mem_read(0x20000858, 1) != frb80_type || frb_mem_read(0x20000859, 4) != frb80_hdr) {
    frb80_valid = false;
    report_detected_triggered("FRB80");
  }
}

void BUG_FP_FRB81() {
  report_reached("FP_FRB81");
  report_detected_triggered("FP_FRB81");
}

bool swap_pendsv_taken = false;
uint32_t late_swap_threads[8];

void on_arch_swap_enter() {
    swap_pendsv_taken = false;
}

void on_z_arm_pendsv() {
    swap_pendsv_taken = true;
}

int late_swap_slot(uint32_t thread) {
    for (int i = 0; i < 8; i++) {
        if (late_swap_threads[i] == thread) {
            return i;
        }
    }
    return -1;
}

void on_arch_swap_return() {
    uint32_t current = frb_mem_read(0x20000790, 4);
    int slot = late_swap_slot(current);
    if (swap_pendsv_taken) {
        if (slot >= 0) {
            late_swap_threads[slot] = 0;
        }
        return;
    }
    if (slot < 0) {
        slot = late_swap_slot(0);
    }
    if (slot >= 0) {
        late_swap_threads[slot] = current;
    }
}

void on_hci_tx_thread_poll_ret() {
    report_reached("FP_FRB101");
    if (reg_state[0] != 0 && late_swap_slot(frb_mem_read(0x20000790, 4)) >= 0) {
        report_detected_triggered("FP_FRB101");
    }
}

void register_reflection_points() {
    frb_add_reflection_point(0x08001ae4, on_arch_swap_enter);
    frb_add_reflection_point(0x08001b18, on_z_arm_pendsv);
    frb_add_reflection_point(0x08001b08, on_arch_swap_return);
    frb_add_reflection_point(0x08002c28, on_hci_tx_thread_poll_ret);
    frb_add_reflection_point(0x0800a3d6, BUG_FW47);
    frb_add_reflection_point(0x08002598, BUG_FW48);
    frb_add_reflection_point(0x0800129c, BUG_FRB80_snapshot);
    frb_add_reflection_point(0x08001346, BUG_FRB80_check);
    frb_add_reflection_point(0x08001380, BUG_FRB80_check);
    frb_add_reflection_point(0x08001354, BUG_FRB80_check);
    frb_add_reflection_point(0x080027cc, BUG_FP_FRB81);
}

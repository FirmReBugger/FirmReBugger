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

void BUG_H31() {
    // CVE-2022-3806
    report_reached("H31");
    if (reg_state[4] != 0) {
        report_detected_triggered("H31");
    }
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
    uint32_t current = frb_mem_read(0x2000110c, 4);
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

void on_net_buf_alloc_forever_get() {
    if (reg_state[8] != 0xffffffffu || reg_state[9] != 0xffffffffu) {
        return;
    }
    report_reached("FP_FRB101");
    if (reg_state[0] == 0 && late_swap_slot(frb_mem_read(0x2000110c, 4)) >= 0) {
        report_detected_triggered("FP_FRB101");
    }
}

void register_reflection_points() {
    frb_add_reflection_point(0x08001454, on_arch_swap_enter);
    frb_add_reflection_point(0x08001488, on_z_arm_pendsv);
    frb_add_reflection_point(0x08001478, on_arch_swap_return);
    frb_add_reflection_point(0x08005a4e, on_net_buf_alloc_forever_get);
    frb_add_reflection_point(0x08006b14, BUG_H31);
    // FRB44/FRB45 were downstream crash-site checks. Live proof showed both
    // manifestations originate from H31's premature error-path net_buf_unref.
}
